"""Publish a mounted Gateway API artifact, optionally using ADS for its EDS backends."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import asyncio
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
from typing import Any

from .model import RouteTranslation, translate_http_route
from .xds import DynamicXdsClient, XdsSnapshot, load_root_certificate

EDS = "type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment"
MAGIC = b"# Managed by gateaegis_operator.publish\n"
MAX_BYTES = 8 << 20
MAX_ENDPOINTS = 1024
MAX_ROUTES = 4096


def read(path: Path, limit: int = MAX_BYTES) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input exceeds size limit")
    return data


def read_route(path: Path, namespace: str, gateway: str, section: str) -> RouteTranslation:
    doc = json.loads(read(path, 1 << 20))
    if not isinstance(doc, dict):
        raise ValueError("expected a JSON object")
    if doc.get("apiVersion") != "gateaegis.io/v1alpha1" or doc.get("kind") != "GateAegisHTTPRoute":
        raise ValueError("expected an operator-generated HTTPRoute artifact")
    # Validate inputs again at the point of consumption. Only local settings
    # can select the listener, admin endpoint, paths or private-address policy.
    route = translate_http_route({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": doc["metadata"],
        "spec": {k: doc[k] for k in ("parentRefs", "hostnames", "rules")},
    })
    if route.namespace != namespace or not any(
        p.name == gateway and p.namespace == namespace and p.section_name in (None, section)
        for p in route.parent_refs
    ):
        raise ValueError("route does not belong to this Gateway listener")
    return route


def service_name(backend: Any) -> str:
    return f"{backend.name}.{backend.namespace}.svc.cluster.local:{backend.port}"


def endpoint_list(assignment: Any) -> list[tuple[str, int]]:
    """A flat, healthy TCP locality. Unsupported traffic policies must be NACKed."""
    if assignment.HasField("policy") or len(assignment.endpoints) > 1:
        raise ValueError("EDS supports one locality without a policy")
    out: list[tuple[str, int]] = []
    seen: set[str] = set()
    for locality in assignment.endpoints:
        if locality.priority or locality.HasField("load_balancing_weight"):
            raise ValueError("locality priority and weights are unsupported")
        if len(locality.lb_endpoints) > MAX_ENDPOINTS:
            raise ValueError("too many EDS endpoints")
        for item in locality.lb_endpoints:
            if item.health_status not in (0, 1):  # UNKNOWN and HEALTHY
                continue
            if not item.HasField("endpoint") or not item.endpoint.address.HasField("socket_address"):
                raise ValueError("expected a concrete socket endpoint")
            socket = item.endpoint.address.socket_address
            if socket.protocol != 0 or not 1 <= socket.port_value <= 65535:
                raise ValueError("expected a TCP port")
            ip = ipaddress.ip_address(socket.address)
            if ip.is_multicast or ip.is_unspecified or ip.is_link_local or "%" in socket.address:
                raise ValueError("unsupported endpoint address")
            addr = f"[{ip}]:{socket.port_value}" if ip.version == 6 else f"{ip}:{socket.port_value}"
            weight = item.load_balancing_weight.value if item.HasField("load_balancing_weight") else 1
            if not 1 <= weight <= 1_000_000 or addr in seen:
                raise ValueError("duplicate or invalid weighted endpoint")
            seen.add(addr)
            out.append((addr, weight))
    return sorted(out)


def render(base: bytes, listener: str, route: RouteTranslation | None, private: bool,
           eds: XdsSnapshot | None = None) -> bytes:
    """Compile one HTTPRoute per dedicated HTTP listener. No template evaluation."""
    config = tomllib.loads(base.decode("utf-8"))
    if {"include", "routes", "upstreams"}.intersection(config):
        raise ValueError("the base must have no includes, routes or upstreams")
    listeners = config.get("listeners", [])
    if len(listeners) != 1 or listeners[0]["id"] != listener or listeners[0].get("protocol") != "http":
        raise ValueError("a single dedicated HTTP listener is required")
    if eds and eds.type_url != EDS:
        raise ValueError("expected an EDS snapshot")
    quote = json.dumps
    lines: list[str] = []
    paths: dict[tuple[str, str, str], tuple[int, str]] = {}
    hosts = (route.hostnames or ("*",)) if route else ("*",)
    if any(h.startswith("*.") for h in hosts):
        raise ValueError("wildcard DNS suffixes are unsupported by this publisher")
    for index, rule in enumerate(route.rules if route else ()):
        endpoints = [(service_name(b), b.weight) for b in rule.backend_refs]
        if eds:
            if len(endpoints) != 1:
                raise ValueError("EDS requires one Service per rule")
            assignment = eds.resources.get(endpoints[0][0])
            endpoints = endpoint_list(assignment) if assignment is not None else []
        cluster = f"gateway_{index}"
        if endpoints:
            lines.extend(["[[upstreams]]", f"id = {quote(cluster)}", 'lb_policy = "weighted_rr"',
                          f"allow_private_ips = {str(private).lower()}"])
            for addr, weight in endpoints:
                lines.extend(["[[upstreams.endpoints]]", f"addr = {quote(addr)}", f"weight = {weight}"])
            action = f'{{type="proxy", upstream={quote(cluster)}}}'
        else:
            action = '{type="fixed_response",status=503,body="unavailable",content_type="text/plain"}'
        for match in rule.matches:
            if match.method:
                raise ValueError("method-dependent route selection is unsupported")
            path = match.path_value
            if len(path) > 1024 or "//" in path or any(char in path for char in "?#\\") or any(
                segment in {".", ".."} for segment in path.split("/")
            ):
                raise ValueError("invalid path")
            # Gateway API PathPrefix compares entire path elements. A plain
            # string prefix for /api would incorrectly admit /apix.
            if match.path_type == "Exact":
                selectors = [("path_exact", path, 2)]
            elif match.path_type == "PathPrefix":
                root = path.rstrip("/")
                selectors = [("path_prefix", root + "/", 1)]
                if root:
                    selectors.append(("path_exact", root, 1))
            else:
                raise ValueError("unsupported path matcher")
            for host in hosts:
                for field, value, priority in selectors:
                    key = (host, field, value)
                    if key in paths:
                        prev, prior_action = paths[key]
                        if prev == priority and prior_action != action:
                            raise ValueError("ambiguous Gateway routes")
                        if prev >= priority:
                            continue
                    paths[key] = priority, action
                    if len(paths) > MAX_ROUTES:
                        raise ValueError("route expansion exceeds limit")
    fallback = '{type="fixed_response",status=404,body="unmatched",content_type="text/plain"}'
    for host in (*hosts, "*"):
        paths.setdefault((host, "path_prefix", "/"), (0, fallback))
    for (host, field, value), (_, action) in sorted(paths.items()):
        lines.extend(["[[routes]]", f"listener = {quote(listener)}", f"host = {quote(host)}",
                      f"{field} = {quote(value)}", f"action = {action}"])
    data = MAGIC + base.rstrip(b"\r\n") + b"\n" + "\n".join(lines).encode() + b"\n"
    if len(data) > MAX_BYTES:
        raise ValueError("compiled configuration exceeds limit")
    check = tomllib.loads(data.decode("utf-8"))
    if len(check.get("routes", [])) != len(paths):
        raise ValueError("generated route table mismatch")
    return data


def _call(binary: Path, operation: str, path: Path) -> None:
    try:
        subprocess.run([binary, operation, "--config", path], check=True, timeout=30,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"gateaegis {operation} failed ({type(exc).__name__})", file=sys.stderr, flush=True)
        raise ValueError(f"gateaegis {operation} failed") from None


def _replace(binary: Path, output: Path, data: bytes) -> None:
    candidate = tempfile.NamedTemporaryFile(dir=output.parent, delete=False)
    path = Path(candidate.name)
    try:
        with candidate:
            candidate.write(data)
            candidate.flush()
            os.fsync(candidate.fileno())
        _call(binary, "check", path)
        os.replace(path, output)
    finally:
        path.unlink(missing_ok=True)


def publish(binary: Path, output: Path, data: bytes, *, bootstrap: bool = False) -> bool:
    """Single writer. Validate before rename, restore and re-publish on ambiguous failure."""
    if not data.startswith(MAGIC):
        raise ValueError("expected generated data")
    if output.is_symlink():
        raise ValueError("refusing symlink output")
    old = read(output) if output.exists() else None
    if old is not None and not old.startswith(MAGIC):
        raise ValueError("refusing to replace an unmanaged configuration")
    if bootstrap != (old is None):
        raise ValueError("bootstrap requires a new file, reload requires a managed file")
    if old == data:
        return False
    _replace(binary, output, data)
    if old is not None:
        try:
            _call(binary, "reload", output)
        except ValueError:
            try:
                _replace(binary, output, old)
                _call(binary, "reload", output)
            except (OSError, ValueError) as exc:
                # Do not ACK or continue with ambiguous disk/running state.
                raise RuntimeError("rollback failed, verify the running generation before restarting") from exc
            raise
    return True


async def run(args: argparse.Namespace) -> None:
    base = read(args.base)
    binary = args.binary.resolve(strict=True)

    def route() -> RouteTranslation | None:
        try:
            route_value = read_route(args.artifact, args.namespace, args.gateway, args.section)
            if args.ads and any(len(rule.backend_refs) != 1 for rule in route_value.rules):
                raise ValueError("EDS requires a single Service per rule")
            return route_value
        except (FileNotFoundError, ValueError, KeyError, TypeError):
            if args.watch or args.ads or args.bootstrap:
                return None
            raise

    initial = True

    def apply(value: RouteTranslation | None, snapshot: XdsSnapshot | None = None) -> None:
        nonlocal initial
        data = render(base, args.listener, value, args.allow_private, snapshot)
        if publish(binary, args.output, data, bootstrap=args.bootstrap):
            print("configuration published", flush=True)
        elif initial and not args.bootstrap:
            # Recover a previous crash between file replacement and reload.
            _call(binary, "reload", args.output)
        initial = False

    if args.bootstrap:
        if args.watch:
            raise ValueError("bootstrap and watch must run separately")
        apply(route(), XdsSnapshot(EDS, "", "", {}) if args.ads else None)
        return
    if not args.ads:
        while True:
            apply(route())
            if not args.watch:
                return
            await asyncio.sleep(2)

    if not args.tls_ca or not args.node_id:
        raise ValueError("ADS requires --tls-ca and --node-id")
    import grpc

    loop = asyncio.get_running_loop()
    # A canceled gRPC callback can still have a blocking CLI invocation in
    # progress. Serialize writes through the same worker across all streams.
    with ThreadPoolExecutor(max_workers=1) as worker:
        previous = None
        backoff = 1
        while True:
            value = route()
            if value is None:
                await loop.run_in_executor(worker, apply, None)
                previous = None
                await asyncio.sleep(2)
                continue
            if value != previous:
                # Detach stale endpoints until the new subscription is accepted.
                await loop.run_in_executor(worker, apply, value, XdsSnapshot(EDS, "", "", {}))
                previous = value
                backoff = 1
            names = tuple(sorted({service_name(b) for r in value.rules for b in r.backend_refs}))

            async def consume(snapshot: XdsSnapshot) -> None:
                if snapshot.type_url != EDS or not set(snapshot.resources).issubset(names):
                    raise ValueError("unsolicited EDS resource")
                if value != route():
                    raise ValueError("route changed during discovery")
                await loop.run_in_executor(worker, apply, value, snapshot)

            client = DynamicXdsClient(args.ads, node_id=args.node_id, resource_names={EDS: names},
                                      root_cert=load_root_certificate(args.tls_ca), on_snapshot=consume)
            stream = asyncio.create_task(client.run())
            try:
                while not stream.done() and value == route():
                    await asyncio.wait([stream], timeout=2)
            finally:
                if not stream.done():
                    stream.cancel()
                result, = await asyncio.gather(stream, return_exceptions=True)
                if isinstance(result, Exception) and not isinstance(result, grpc.RpcError):
                    raise result
            if value == route():
                # Keep the last accepted endpoints during transport outages,
                # but continue checking the mounted route for withdrawal.
                for _ in range(backoff):
                    await asyncio.sleep(1)
                    if value != route():
                        break
                backoff = min(30, backoff * 2)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("base", "artifact", "output", "binary"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("namespace", "gateway", "section", "listener"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--allow-private", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    parser.add_argument("--bootstrap", action="store_true")
    mode.add_argument("--watch", action="store_true")
    mode.add_argument("--ads")
    parser.add_argument("--node-id")
    parser.add_argument("--tls-ca")
    try:
        asyncio.run(run(parser.parse_args()))
    except RuntimeError as error:
        print(f"publication stopped ({error})", file=sys.stderr)
        return 1
    except (ValueError, KeyError, TypeError, OSError) as error:
        print(f"publication failed ({type(error).__name__})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
