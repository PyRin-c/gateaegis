"""Gateway API HTTPRoute translation with a deliberately small fail-closed subset.

The operator accepts only the Gateway API v1 fields that can be represented without
guessing GateAegis behaviour.  Unsupported matches, filters, backend kinds, and
cross-namespace references are rejected before any generated configuration is
written.  This module has no Kubernetes dependency, which keeps translation tests
deterministic and makes the safety boundary explicit.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from typing import Any, Mapping


GATEWAY_API_GROUP = "gateway.networking.k8s.io"
GATEWAY_API_VERSION = "v1"
HTTPROUTE_KIND = "HTTPRoute"
CONTROLLER_NAME = "gateaegis.io/gateway-controller"
MAX_RULES = 128
MAX_MATCHES_PER_RULE = 64
MAX_BACKENDS_PER_RULE = 64

_DNS_LABEL = re.compile(r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$")
_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"}


class TranslationError(ValueError):
    """A route cannot be represented safely by this controller."""

    def __init__(self, reason: str, message: str, *, condition_type: str = "Accepted") -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.condition_type = condition_type


@dataclass(frozen=True)
class ParentRef:
    """A validated Gateway parent reference."""

    name: str
    namespace: str
    section_name: str | None = None

    def as_dict(self) -> dict[str, str]:
        value = {"group": GATEWAY_API_GROUP, "kind": "Gateway", "name": self.name, "namespace": self.namespace}
        if self.section_name is not None:
            value["sectionName"] = self.section_name
        return value


@dataclass(frozen=True)
class BackendRef:
    """A same-namespace Kubernetes Service backend."""

    name: str
    namespace: str
    port: int
    weight: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "group": "",
            "kind": "Service",
            "name": self.name,
            "namespace": self.namespace,
            "port": self.port,
            "weight": self.weight,
        }


@dataclass(frozen=True)
class RouteMatch:
    """A path/method match understood by GateAegis."""

    path_type: str
    path_value: str
    method: str | None

    def as_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {"path": {"type": self.path_type, "value": self.path_value}}
        if self.method is not None:
            value["method"] = self.method
        return value


@dataclass(frozen=True)
class RouteRule:
    """A translated HTTPRoute rule."""

    name: str
    matches: tuple[RouteMatch, ...]
    backend_refs: tuple[BackendRef, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "matches": [match.as_dict() for match in self.matches],
            "backendRefs": [backend.as_dict() for backend in self.backend_refs],
        }


@dataclass(frozen=True)
class RouteTranslation:
    """A complete, deterministic artifact produced from one HTTPRoute."""

    namespace: str
    name: str
    uid: str
    generation: int
    hostnames: tuple[str, ...]
    parent_refs: tuple[ParentRef, ...]
    rules: tuple[RouteRule, ...]

    @property
    def configmap_name(self) -> str:
        """Return a DNS-safe, bounded ConfigMap name for the generated artifact."""

        return route_configmap_name(self.namespace, self.name)

    def as_document(self) -> dict[str, Any]:
        """Return the ConfigMap JSON payload, without credentials or socket data."""

        return {
            "apiVersion": "gateaegis.io/v1alpha1",
            "kind": "GateAegisHTTPRoute",
            "metadata": {
                "namespace": self.namespace,
                "name": self.name,
                "uid": self.uid,
                "generation": self.generation,
            },
            "hostnames": list(self.hostnames),
            "parentRefs": [parent.as_dict() for parent in self.parent_refs],
            "rules": [rule.as_dict() for rule in self.rules],
        }


def route_configmap_name(namespace: str, name: str) -> str:
    """Return the generated ConfigMap name for a route identity."""

    base = f"gateaegis-httproute-{name.lower()}"
    safe = re.sub(r"[^a-z0-9-]", "-", base).strip("-") or "gateaegis-httproute"
    digest = hashlib.sha256(f"{namespace}/{name}".encode("utf-8")).hexdigest()[:10]
    return f"{safe[:52].rstrip('-')}-{digest}"


def _require_mapping(value: Any, context: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TranslationError("InvalidValue", f"{context} must be an object")
    return value


def _require_string(value: Any, context: str, *, non_empty: bool = True) -> str:
    if not isinstance(value, str) or (non_empty and not value):
        raise TranslationError("InvalidValue", f"{context} must be a non-empty string")
    return value


def _dns_name(value: Any, context: str) -> str:
    name = _require_string(value, context).lower()
    if len(name) > 253 or any(not _DNS_LABEL.fullmatch(label) for label in name.split(".")):
        raise TranslationError("InvalidValue", f"{context} is not a DNS name")
    return name


def _hostname(value: Any) -> str:
    hostname = _require_string(value, "spec.hostnames entry").lower()
    if hostname.startswith("*."):
        raise TranslationError("UnsupportedValue", "wildcard hostnames are outside the publisher subset")
    _dns_name(hostname, "spec.hostnames entry")
    return value.lower()


def _parse_parent_refs(spec: Mapping[str, Any], namespace: str) -> tuple[ParentRef, ...]:
    raw_refs = spec.get("parentRefs")
    if not isinstance(raw_refs, list) or not raw_refs:
        raise TranslationError("NoMatchingParent", "spec.parentRefs must contain a Gateway")
    parents: list[ParentRef] = []
    for index, raw in enumerate(raw_refs):
        ref = _require_mapping(raw, f"spec.parentRefs[{index}]")
        if set(ref) - {"group", "kind", "namespace", "name", "sectionName"}:
            raise TranslationError("UnsupportedValue", "unsupported Gateway parent selector")
        group = ref.get("group", GATEWAY_API_GROUP)
        kind = ref.get("kind", "Gateway")
        if group != GATEWAY_API_GROUP or kind != "Gateway":
            raise TranslationError("InvalidKind", "only Gateway parentRefs are supported")
        parent_namespace = ref.get("namespace", namespace)
        if parent_namespace != namespace:
            raise TranslationError(
                "RefNotPermitted",
                "cross-namespace Gateway parentRefs require an explicit ReferenceGrant and are fail-closed",
            )
        name = _dns_name(ref.get("name"), f"spec.parentRefs[{index}].name")
        section_name = ref.get("sectionName")
        if section_name is not None:
            section_name = _require_string(section_name, f"spec.parentRefs[{index}].sectionName")
        parents.append(ParentRef(name, namespace, section_name))
    return tuple(parents)


def _parse_match(raw: Any, context: str) -> RouteMatch:
    match = _require_mapping(raw, context)
    if set(match) - {"path", "method"}:
        raise TranslationError("UnsupportedValue", f"{context} headers/queryParams are not supported")
    raw_path = match.get("path", {"type": "PathPrefix", "value": "/"})
    path = _require_mapping(raw_path, f"{context}.path")
    path_type = path.get("type", "PathPrefix")
    path_value = _require_string(path.get("value", "/"), f"{context}.path.value")
    if path_type not in {"PathPrefix", "Exact"}:
        raise TranslationError("UnsupportedValue", f"{context} path type {path_type!r} is unsupported")
    if not path_value.startswith("/") or "\x00" in path_value or "\r" in path_value or "\n" in path_value:
        raise TranslationError("InvalidValue", f"{context}.path.value must be an origin path")
    if (len(path_value) > 1024 or "//" in path_value or any(c in path_value for c in "?#\\")
            or any(part in {".", ".."} for part in path_value.split("/"))):
        raise TranslationError("InvalidValue", "unsupported path")
    method = match.get("method")
    if method is not None:
        method = _require_string(method, f"{context}.method").upper()
        if method not in _METHODS:
            raise TranslationError("UnsupportedValue", f"{context}.method {method!r} is unsupported")
        raise TranslationError("UnsupportedValue", "method-dependent route selection is outside the publisher subset")
    return RouteMatch(path_type, path_value, method)


def _parse_backend(raw: Any, context: str, namespace: str) -> BackendRef:
    backend = _require_mapping(raw, context)
    if set(backend) - {"group", "kind", "name", "namespace", "port", "weight"}:
        raise TranslationError("UnsupportedValue", "unsupported Service backend fields")
    group = backend.get("group", "")
    kind = backend.get("kind", "Service")
    if group != "" or kind != "Service":
        raise TranslationError("UnsupportedValue", f"{context} supports only core Service backends")
    backend_namespace = backend.get("namespace", namespace)
    if backend_namespace != namespace:
        raise TranslationError(
            "RefNotPermitted",
            f"{context} cross-namespace Service references require ReferenceGrant and are fail-closed",
            condition_type="ResolvedRefs",
        )
    name = _dns_name(backend.get("name"), f"{context}.name")
    port = backend.get("port")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise TranslationError("InvalidValue", f"{context}.port must be an integer in 1..65535")
    weight = backend.get("weight", 1)
    if not isinstance(weight, int) or isinstance(weight, bool) or not 1 <= weight <= 1_000_000:
        raise TranslationError("InvalidValue", f"{context}.weight must be an integer in 1..1000000")
    return BackendRef(name, namespace, port, weight)


def translate_http_route(obj: Mapping[str, Any], *, controller_name: str = CONTROLLER_NAME) -> RouteTranslation:
    """Translate a Gateway API v1 HTTPRoute or raise a fail-closed error."""

    api_version = obj.get("apiVersion")
    if api_version != f"{GATEWAY_API_GROUP}/{GATEWAY_API_VERSION}":
        raise TranslationError("InvalidVersion", "only gateway.networking.k8s.io/v1 HTTPRoute is supported")
    if obj.get("kind") != HTTPROUTE_KIND:
        raise TranslationError("InvalidKind", "object is not an HTTPRoute")
    metadata = _require_mapping(obj.get("metadata"), "metadata")
    namespace = _dns_name(metadata.get("namespace", "default"), "metadata.namespace")
    name = _dns_name(metadata.get("name"), "metadata.name")
    uid = _require_string(metadata.get("uid", ""), "metadata.uid", non_empty=False)
    generation = metadata.get("generation", 0)
    if not isinstance(generation, int) or generation < 0:
        raise TranslationError("InvalidValue", "metadata.generation must be a non-negative integer")
    spec = _require_mapping(obj.get("spec"), "spec")
    parents = _parse_parent_refs(spec, namespace)
    raw_hostnames = spec.get("hostnames", [])
    if not isinstance(raw_hostnames, list) or len(raw_hostnames) > 256:
        raise TranslationError("InvalidValue", "spec.hostnames must be a list with at most 256 entries")
    hostnames = tuple(sorted({_hostname(value) for value in raw_hostnames}))
    raw_rules = spec.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules or len(raw_rules) > MAX_RULES:
        raise TranslationError("InvalidValue", f"spec.rules must contain 1..{MAX_RULES} entries")
    rules: list[RouteRule] = []
    for index, raw_rule in enumerate(raw_rules):
        context = f"spec.rules[{index}]"
        rule = _require_mapping(raw_rule, context)
        if set(rule) - {"name", "matches", "backendRefs", "filters"}:
            raise TranslationError("UnsupportedValue", "unsupported HTTPRoute rule fields")
        if rule.get("filters"):
            raise TranslationError(
                "UnsupportedValue",
                f"{context}.filters are not supported; refusing to guess rewrite/mirror semantics",
            )
        raw_matches = rule.get("matches") or [{"path": {"type": "PathPrefix", "value": "/"}}]
        if not isinstance(raw_matches, list) or not raw_matches or len(raw_matches) > MAX_MATCHES_PER_RULE:
            raise TranslationError("InvalidValue", f"{context}.matches is outside the supported bound")
        matches = tuple(_parse_match(value, f"{context}.matches[{match_index}]") for match_index, value in enumerate(raw_matches))
        raw_backends = rule.get("backendRefs")
        if not isinstance(raw_backends, list) or not raw_backends or len(raw_backends) > MAX_BACKENDS_PER_RULE:
            raise TranslationError("InvalidValue", f"{context}.backendRefs is outside the supported bound")
        backends = tuple(
            _parse_backend(value, f"{context}.backendRefs[{backend_index}]", namespace)
            for backend_index, value in enumerate(raw_backends)
        )
        rule_name = rule.get("name", f"rule-{index}")
        rule_name = _require_string(rule_name, f"{context}.name")
        if len(rule_name) > 128:
            raise TranslationError("InvalidValue", f"{context}.name is too long")
        rules.append(RouteRule(rule_name, matches, backends))
    if set(spec) - {"hostnames", "parentRefs", "rules"}:
        raise TranslationError("UnsupportedValue", "unsupported HTTPRoute fields")
    seen = set()
    for rule in rules:
        if len({(b.name, b.port) for b in rule.backend_refs}) != len(rule.backend_refs):
            raise TranslationError("InvalidValue", "duplicate Service backends")
        for match in rule.matches:
            path = match.path_value.rstrip("/") if match.path_type == "PathPrefix" else match.path_value
            key = (match.path_type, path)
            if key in seen:
                raise TranslationError("UnsupportedValue", "ambiguous path matches")
            seen.add(key)
    if len(seen) * (len(hostnames) or 1) * 2 > 4096:
        raise TranslationError("UnsupportedValue", "expanded route table exceeds supported bound")
    if not controller_name or "\n" in controller_name or "\x00" in controller_name:
        raise TranslationError("InvalidValue", "controller name is invalid")
    return RouteTranslation(namespace, name, uid, generation, hostnames, parents, tuple(rules))


def condition(
    condition_type: str,
    status: str,
    reason: str,
    message: str,
    generation: int,
    *,
    transition_time: str,
) -> dict[str, Any]:
    """Build a Gateway API condition with the required positive-polarity fields."""

    return {
        "type": condition_type,
        "status": status,
        "observedGeneration": generation,
        "lastTransitionTime": transition_time,
        "reason": reason,
        "message": message[:1024],
    }


def parent_status(
    parent: ParentRef,
    conditions: list[dict[str, Any]],
    *,
    controller_name: str = CONTROLLER_NAME,
) -> dict[str, Any]:
    """Build the status.parents entry for one Gateway parent."""

    return {
        "parentRef": parent.as_dict(),
        "controllerName": controller_name,
        "conditions": conditions,
    }
