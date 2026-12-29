"""Build exact per-worker prefix hints inside a trusted tokenizer.

Use the exact input token IDs sent to the engine, including chat template and
special tokens. Populate ``ResidentPrefix`` from an engine plugin that confirms
a contiguous, resident prefix from token zero. Bind its scope to the verified
tenant, exact model, and deployment revision. Copy the worker socket spelling
from the gateway config and use the exporter process start time as its epoch.
The confirmation timestamp and current time come from the same monotonic clock.

Pass the returned dict to the tokenizer service's JSON response writer. Bind
``request_id`` to the gateway request ID supplied to the trusted tokenizer.
Keep gateway and tokenizer block sizes and maximum hint ages in sync.

>>> prefix = ResidentPrefix("team-a", "example/chat", "release-1", "127.0.0.1:8000",
...                         123.125, (11, 22, 33, 44), 1_000_000_000)
>>> response = tokenizer_response([11, 22, 33, 44, 55], tenant="team-a",
...     model="example/chat", revision="release-1", request_id="request-1",
...     resident_prefixes=[prefix], block_tokens=2, now_ns=1_001_000_000)
>>> response["input_tokens"]
5
>>> response["kv"]["workers"][0]["cached_tokens"]
4
"""

from collections.abc import Iterable
from dataclasses import dataclass
import ipaddress
import math
import re
import time


MAX_WORKERS = 32
MAX_SNAPSHOTS = 128
MAX_PREFIX_TOKENS = 65_536
MAX_TOTAL_PREFIX_TOKENS = 1_048_576
IDENTIFIER = re.compile(r"[A-Za-z0-9_.-]+\Z")
MODEL_ID = re.compile(r"[A-Za-z0-9_.:/@-]+\Z")
MILLISECOND_NS = 1_000_000


@dataclass(frozen=True, slots=True, repr=False)
class ResidentPrefix:
    """Engine-confirmed token IDs for a contiguous resident full prefix."""

    tenant: str
    model: str
    revision: str
    endpoint: str
    process_start_time_seconds: float
    token_ids: tuple[int, ...]
    confirmed_at_ns: int


def _identifier(value, limit, pattern=IDENTIFIER):
    return type(value) is str and len(value) <= limit and pattern.fullmatch(value) is not None


def _worker_socket(endpoint):
    if type(endpoint) is not str or len(endpoint) > 64 or "%" in endpoint:
        return None
    host, colon, port = endpoint.rpartition(":")
    if not colon or not port.isascii() or not port.isdecimal() or len(port) > 5:
        return None
    number = int(port)
    if not 1 <= number <= 65_535:
        return None
    bracketed = host.startswith("[") and host.endswith("]")
    try:
        address = ipaddress.ip_address(host[1:-1] if bracketed else host)
    except ValueError:
        return None
    if (address.version == 6) != bracketed:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    return (address if mapped is None else mapped), number


def _valid_epoch(epoch):
    return type(epoch) in (int, float) and 0 < epoch <= 2**53 and math.isfinite(epoch)


def _token_id(token):
    return type(token) is int and 0 <= token <= 2**32 - 1


def _cached_tokens(input_token_ids, resident, block_tokens):
    matching = 0
    for expected, present in zip(input_token_ids, resident):
        if matching == len(input_token_ids) - 1 or not _token_id(present) or expected != present:
            break
        matching += 1
    return matching - matching % block_tokens


def tokenizer_response(
    input_token_ids: list[int] | tuple[int, ...],
    *,
    tenant: str,
    model: str,
    revision: str,
    request_id: str,
    resident_prefixes: Iterable[ResidentPrefix] = (),
    block_tokens: int = 16,
    max_age_ms: int = 500,
    now_ns: int | None = None,
) -> dict:
    """Return the token count and, when available, scoped worker-local prefix evidence."""
    if type(input_token_ids) not in (list, tuple):
        raise TypeError("input_token_ids must be the tokenizer's exact list or tuple of token IDs")
    count = len(input_token_ids)
    response = {"input_tokens": count}
    if (
        not _identifier(tenant, 256)
        or not _identifier(model, 256, MODEL_ID)
        or not _identifier(revision, 128)
        or not _identifier(request_id, 256)
        or type(block_tokens) is not int
        or not 1 <= block_tokens <= 4096
        or type(max_age_ms) is not int
        or not 1 <= max_age_ms <= 300_000
        or not block_tokens < count <= MAX_PREFIX_TOKENS
        or not all(map(_token_id, input_token_ids))
    ):
        return response

    now = time.monotonic_ns() if now_ns is None else now_ns
    if type(now) is not int or not 0 <= now < 2**63:
        return response
    scope = (tenant, model, revision)
    identities = {}
    ambiguous = set()
    best = {}
    token_budget = MAX_TOTAL_PREFIX_TOKENS
    for number, prefix in enumerate(resident_prefixes, start=1):
        if number > MAX_SNAPSHOTS:
            return response
        if type(prefix) is not ResidentPrefix:
            continue
        prefix_scope = (prefix.tenant, prefix.model, prefix.revision)
        if any(type(field) is not str for field in prefix_scope) or prefix_scope != scope:
            continue
        socket = _worker_socket(prefix.endpoint)
        if socket is None:
            continue
        epoch = prefix.process_start_time_seconds
        if not _valid_epoch(epoch):
            ambiguous.add(socket)
            continue
        identity = (prefix.endpoint, epoch)
        if identities.setdefault(socket, identity) != identity:
            ambiguous.add(socket)
        if len(identities) > MAX_WORKERS:
            return response
        confirmed = prefix.confirmed_at_ns
        if type(confirmed) is not int or not 0 <= confirmed <= now:
            continue
        age_ms = (now - confirmed + MILLISECOND_NS - 1) // MILLISECOND_NS
        if age_ms >= max_age_ms or socket in ambiguous or type(prefix.token_ids) is not tuple:
            continue
        token_budget -= len(prefix.token_ids)
        if len(prefix.token_ids) > MAX_PREFIX_TOKENS or token_budget < 0:
            return response
        cached = _cached_tokens(input_token_ids, prefix.token_ids, block_tokens)
        if cached == 0:
            continue
        prior = best.get(socket)
        if prior is None or (cached, -age_ms) > (prior["cached_tokens"], -prior["age_ms"]):
            best[socket] = {
                "endpoint": prefix.endpoint,
                "process_start_time_seconds": epoch,
                "cached_tokens": cached,
                "age_ms": age_ms,
            }

    workers = [hint for socket, hint in best.items() if socket not in ambiguous]
    if workers:
        response["kv"] = {
            "tenant": tenant,
            "revision": revision,
            "request_id": request_id,
            "workers": sorted(workers, key=lambda hint: hint["endpoint"]),
        }
    return response
