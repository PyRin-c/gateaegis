"""CLI entrypoint for the optional GateAegis Gateway API operator."""

from __future__ import annotations

import argparse
import asyncio
import json
from collections.abc import Mapping
from contextlib import aclosing
import sys
from typing import Any

from .kube import KubernetesApiError, OfficialKubernetesApi
from .reconcile import RouteReconciler
from .xds import DynamicXdsClient, XdsDependencyError, load_root_certificate


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="GateAegis Gateway API and xDS operator companion")
    sub = parser.add_subparsers(dest="command", required=True)
    watch = sub.add_parser("watch", help="reconcile HTTPRoutes from the Kubernetes watch API")
    watch.add_argument("--namespace", help="watch one namespace; omit for cluster scope")
    watch.add_argument("--timeout-seconds", type=int, default=30)
    watch.add_argument("--gateway-class", default="gateaegis")
    status = sub.add_parser("status", help="print one HTTPRoute status from the Kubernetes API")
    status.add_argument("--namespace", required=True)
    status.add_argument("--name", required=True)
    xds = sub.add_parser("xds", help="run an ADS xDS v3 client with ACK/NACK handling")
    xds.add_argument("--endpoint", required=True, help="host:port or URI accepted by grpcio")
    xds.add_argument("--node-id", required=True)
    xds.add_argument("--cluster", default="gateaegis")
    xds.add_argument("--tls-ca", help="PEM CA file; omit only for a local trusted mock")
    xds.add_argument("--resource", action="append", default=[], help="resource type URL to subscribe")
    return parser


async def _process(reconciler: RouteReconciler, obj: Mapping[str, Any], *, deleted: bool = False) -> None:
    try:
        if deleted:
            await reconciler.delete(obj)
        elif reconciler.should_reconcile(obj):
            result = await reconciler.reconcile(obj)
            print(json.dumps(result.__dict__, sort_keys=True), flush=True)
    except (KubernetesApiError, ValueError, TypeError, KeyError) as exc:
        # A resource conflict or malformed object must not starve unrelated routes.
        reconciler.forget(obj)
        print(f"route reconciliation deferred ({type(exc).__name__}, status {getattr(exc, 'status', None)})",
              file=sys.stderr, flush=True)


async def _watch_cycle(api: Any, namespace: str | None, timeout: int, gateway_class: str) -> None:
    """Re-list after a dependency change or timeout, also retrying failed routes."""
    async def dependency_changed() -> None:
        async with aclosing(api.watch_dependencies(namespace, timeout)) as changes:
            async for _ in changes:
                return

    dep = asyncio.create_task(dependency_changed())
    pending = None
    try:
        listing = await api.list_http_routes(namespace)
        version = listing.get("metadata", {}).get("resourceVersion")
        if not version:
            raise KubernetesApiError("HTTPRoute list missing resourceVersion")
        reconciler = RouteReconciler(api, gateway_class_name=gateway_class)
        for route in listing.get("items", []):
            await _process(reconciler, route)
        async with aclosing(api.watch_http_routes(str(version), namespace, timeout)) as events:
            try:
                while True:
                    pending = asyncio.create_task(anext(events))
                    done, _ = await asyncio.wait((dep, pending), return_when=asyncio.FIRST_COMPLETED)
                    if dep in done:
                        await dep
                        await asyncio.sleep(0.25)  # coalesce bursts before a full refresh
                        return
                    try:
                        event = pending.result()
                    except StopAsyncIteration:
                        return
                    event_type, obj = event.get("type"), event.get("object")
                    if isinstance(obj, Mapping) and event_type in {"ADDED", "MODIFIED", "DELETED"}:
                        await _process(reconciler, obj, deleted=event_type == "DELETED")
            finally:
                if pending is not None:
                    pending.cancel()
                    await asyncio.gather(pending, return_exceptions=True)
    finally:
        dep.cancel()
        await asyncio.gather(dep, return_exceptions=True)


async def _watch(namespace: str | None, timeout_seconds: int, gateway_class: str) -> None:
    if not 1 <= timeout_seconds <= 3600:
        raise ValueError("watch timeout must be between 1 and 3600 seconds")
    api = await OfficialKubernetesApi.in_cluster()
    try:
        retry = 1
        while True:
            try:
                await _watch_cycle(api, namespace, timeout_seconds, gateway_class)
                retry = 1
            except KubernetesApiError as exc:
                if exc.status == 410:
                    continue
                print(f"relisting after Kubernetes API failure, status {exc.status}", file=sys.stderr)
                await asyncio.sleep(retry)
                retry = min(30, retry * 2)
    finally:
        await api.close()


async def _status(namespace: str, name: str) -> None:
    api = await OfficialKubernetesApi.in_cluster()
    try:
        route = await api.get_http_route(namespace, name)
        print(json.dumps(route.get("status", {}), indent=2, sort_keys=True))
    finally:
        await api.close()


async def _xds(args: argparse.Namespace) -> None:
    if not args.tls_ca and not args.endpoint.startswith(("127.0.0.1:", "[::1]:", "localhost:")):
        raise ValueError("remote ADS requires --tls-ca")
    resource_names = {type_url: () for type_url in args.resource}
    client = DynamicXdsClient(
        args.endpoint,
        node_id=args.node_id,
        cluster=args.cluster,
        resource_names=resource_names or None,
        root_cert=load_root_certificate(args.tls_ca),
    )
    await client.run()


async def _run(args: argparse.Namespace) -> None:
    if args.command == "watch":
        await _watch(args.namespace, args.timeout_seconds, args.gateway_class)
    elif args.command == "status":
        await _status(args.namespace, args.name)
    elif args.command == "xds":
        await _xds(args)
    else:  # pragma: no cover - argparse prevents this branch
        raise ValueError(f"unknown command {args.command}")


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        asyncio.run(_run(args))
    except (KubernetesApiError, XdsDependencyError, ValueError) as exc:
        print(f"gateaegis-operator: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
