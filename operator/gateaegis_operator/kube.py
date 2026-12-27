"""Kubernetes API adapter used by the Gateway API operator.

The official ``kubernetes_asyncio`` client is intentionally optional at import time
so translation and mock-control-plane tests run without a cluster or credentials.
``OfficialKubernetesApi`` uses the standard CustomObjects and CoreV1 APIs and the
Kubernetes watch stream; it never shells out to kubectl.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from typing import Any, Protocol


GATEWAY_GROUP = "gateway.networking.k8s.io"
GATEWAY_VERSION = "v1"
HTTPROUTE_PLURAL = "httproutes"
OPERATOR_FIELD_MANAGER = "gateaegis-gateway-controller"


class KubernetesApiError(RuntimeError):
    """An API operation failed or the optional Kubernetes dependency is unavailable."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class KubernetesApi(Protocol):
    """Minimal control-plane surface required by :class:`RouteReconciler`."""

    async def get_gateway(self, namespace: str, name: str) -> Mapping[str, Any]: ...

    async def get_gateway_class(self, name: str) -> Mapping[str, Any]: ...

    async def get_service(self, namespace: str, name: str) -> Mapping[str, Any]: ...

    async def apply_config_map(
        self,
        namespace: str,
        name: str,
        data: Mapping[str, str],
        owner: Mapping[str, Any],
    ) -> None: ...

    async def patch_route_status(
        self,
        namespace: str,
        name: str,
        status: Mapping[str, Any],
        resource_version: str | None,
    ) -> None: ...

    async def delete_config_map(
        self, namespace: str, name: str, owner_uid: str | None = None
    ) -> None: ...

    async def get_http_route(self, namespace: str, name: str) -> Mapping[str, Any]: ...

    async def list_http_routes(self, namespace: str | None = None) -> Mapping[str, Any]: ...

    async def watch_http_routes(
        self,
        resource_version: str,
        namespace: str | None = None,
        timeout_seconds: int = 300,
    ) -> AsyncIterator[Mapping[str, Any]]: ...

    async def watch_dependencies(
        self, namespace: str | None, timeout_seconds: int = 300
    ) -> AsyncIterator[None]: ...


def _dependency_error() -> KubernetesApiError:
    return KubernetesApiError(
        "kubernetes_asyncio is required for cluster operations; install operator dependencies"
    )


def _as_mapping(value: Any) -> Mapping[str, Any]:
    """Normalize official client models and the plain dictionaries used in tests."""

    # Client.to_dict() uses Python names such as resource_version. Use the
    # model's wire mapping so typed CoreV1 and custom objects agree.
    def wire(obj: Any) -> Any:
        if hasattr(obj, "attribute_map"):
            return {field: wire(getattr(obj, attr)) for attr, field in obj.attribute_map.items()
                    if getattr(obj, attr, None) is not None}
        if isinstance(obj, list):
            return [wire(item) for item in obj]
        return obj

    converted = wire(value)
    return converted if isinstance(converted, Mapping) else {}


def _owned_by(config_map: Mapping[str, Any], owner_uid: str) -> bool:
    metadata = config_map.get("metadata", {})
    references = metadata.get("ownerReferences", []) if isinstance(metadata, Mapping) else []
    if not isinstance(references, list):
        return False
    return any(
        isinstance(reference, Mapping)
        and reference.get("uid") == owner_uid
        and reference.get("controller") is True
        and reference.get("kind") == "HTTPRoute"
        and reference.get("apiVersion") == f"{GATEWAY_GROUP}/{GATEWAY_VERSION}"
        for reference in references
    )


def _has_route_owner(config_map: Mapping[str, Any]) -> bool:
    metadata = config_map.get("metadata", {})
    references = metadata.get("ownerReferences", []) if isinstance(metadata, Mapping) else []
    return isinstance(references, list) and any(
        isinstance(reference, Mapping)
        and isinstance(reference.get("uid"), str)
        and reference.get("controller") is True
        and reference.get("kind") == "HTTPRoute"
        and reference.get("apiVersion") == f"{GATEWAY_GROUP}/{GATEWAY_VERSION}"
        for reference in references
    )


class OfficialKubernetesApi:
    """Adapter over the official asynchronous Kubernetes Python client."""

    def __init__(self, api_client: Any, custom_api: Any, core_api: Any, watch_module: Any) -> None:
        self._api_client = api_client
        self._custom_api = custom_api
        self._core_api = core_api
        self._watch = watch_module

    @classmethod
    async def in_cluster(cls) -> "OfficialKubernetesApi":
        """Load in-cluster service-account credentials and create official API clients."""

        try:
            from kubernetes_asyncio import client, config, watch
        except ImportError as exc:  # pragma: no cover - exercised only in deployment image
            raise _dependency_error() from exc
        try:
            # kubernetes_asyncio's loader is synchronous. Calling it through
            # ``await`` raises TypeError after it has already configured the
            # client, which makes a real in-cluster startup fail closed.
            config.load_incluster_config()
            api_client = client.ApiClient()
            return cls(api_client, client.CustomObjectsApi(api_client), client.CoreV1Api(api_client), watch)
        except Exception as exc:  # noqa: BLE001 - convert SDK-specific failures at boundary
            raise KubernetesApiError(f"failed to load in-cluster Kubernetes credentials: {exc}") from exc

    async def close(self) -> None:
        close = getattr(self._api_client, "close", None)
        if close is not None:
            result = close()
            if result is not None:
                await result

    async def get_gateway(self, namespace: str, name: str) -> Mapping[str, Any]:
        return await self._call(
            self._custom_api.get_namespaced_custom_object,
            group=GATEWAY_GROUP,
            version=GATEWAY_VERSION,
            namespace=namespace,
            plural="gateways",
            name=name,
        )

    async def get_gateway_class(self, name: str) -> Mapping[str, Any]:
        return await self._call(
            self._custom_api.get_cluster_custom_object,
            group=GATEWAY_GROUP,
            version=GATEWAY_VERSION,
            plural="gatewayclasses",
            name=name,
        )

    async def get_service(self, namespace: str, name: str) -> Mapping[str, Any]:
        response = await self._call(self._core_api.read_namespaced_service, name=name, namespace=namespace)
        return response.to_dict() if hasattr(response, "to_dict") else response

    async def apply_config_map(
        self,
        namespace: str,
        name: str,
        data: Mapping[str, str],
        owner: Mapping[str, Any],
    ) -> None:
        owner_uid = owner.get("uid")
        if not isinstance(owner_uid, str) or not owner_uid:
            raise KubernetesApiError("generated ConfigMap owner is missing a UID", status=422)
        body = {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": name,
                "namespace": namespace,
                "ownerReferences": [dict(owner)],
            },
            "data": dict(data),
        }
        try:
            existing = await self._call(
                self._core_api.read_namespaced_config_map,
                name=name,
                namespace=namespace,
            )
        except KubernetesApiError as exc:
            if exc.status != 404:
                raise
            try:
                await self._call(
                    self._core_api.create_namespaced_config_map,
                    namespace=namespace,
                    body=body,
                )
                return
            except KubernetesApiError as create_error:
                if create_error.status != 409:
                    raise
                existing = await self._call(
                    self._core_api.read_namespaced_config_map,
                    name=name,
                    namespace=namespace,
                )

        existing_map = _as_mapping(existing)
        if not _owned_by(existing_map, owner_uid):
            raise KubernetesApiError(
                f"refusing to replace unmanaged ConfigMap {namespace}/{name}", status=409
            )
        if existing_map.get("data") == body["data"]:
            return
        metadata = body["metadata"]
        existing_metadata = existing_map.get("metadata", {})
        if isinstance(existing_metadata, Mapping):
            resource_version = existing_metadata.get("resourceVersion")
            if isinstance(resource_version, str) and resource_version:
                metadata["resourceVersion"] = resource_version
        if not metadata.get("resourceVersion"):
            raise KubernetesApiError("existing ConfigMap lacks a resourceVersion", status=409)
        await self._call(
            self._core_api.replace_namespaced_config_map,
            name=name,
            namespace=namespace,
            body=body,
        )

    async def patch_route_status(
        self,
        namespace: str,
        name: str,
        status: Mapping[str, Any],
        resource_version: str | None,
    ) -> None:
        body: dict[str, Any] = {"apiVersion": f"{GATEWAY_GROUP}/{GATEWAY_VERSION}", "kind": "HTTPRoute", "status": dict(status)}
        if not resource_version:
            raise KubernetesApiError("refusing unversioned HTTPRoute status update", status=409)
        body["metadata"] = {"resourceVersion": resource_version}
        await self._call(
            self._custom_api.patch_namespaced_custom_object_status,
            group=GATEWAY_GROUP,
            version=GATEWAY_VERSION,
            namespace=namespace,
            plural=HTTPROUTE_PLURAL,
            name=name,
            body=body,
            field_manager=OPERATOR_FIELD_MANAGER,
            _content_type="application/merge-patch+json",
        )

    async def delete_config_map(
        self, namespace: str, name: str, owner_uid: str | None = None
    ) -> None:
        try:
            existing = await self._call(
                self._core_api.read_namespaced_config_map,
                name=name,
                namespace=namespace,
            )
        except KubernetesApiError as exc:
            if exc.status != 404:
                raise
            return
        existing_map = _as_mapping(existing)
        if (owner_uid is not None and not _owned_by(existing_map, owner_uid)) or (
            owner_uid is None and not _has_route_owner(existing_map)
        ):
            raise KubernetesApiError(
                f"refusing to delete unmanaged ConfigMap {namespace}/{name}", status=409
            )
        metadata = _as_mapping(existing).get("metadata", {})
        preconditions = {"uid": metadata.get("uid")} if isinstance(metadata, Mapping) else {}
        if not preconditions.get("uid"):
            raise KubernetesApiError("existing ConfigMap lacks a UID", status=409)
        if metadata.get("resourceVersion"):
            preconditions["resourceVersion"] = metadata["resourceVersion"]
        await self._call(
            self._core_api.delete_namespaced_config_map,
            name=name,
            namespace=namespace,
            body={"propagationPolicy": "Foreground", "preconditions": preconditions},
        )

    async def get_http_route(self, namespace: str, name: str) -> Mapping[str, Any]:
        return await self._call(
            self._custom_api.get_namespaced_custom_object,
            group=GATEWAY_GROUP,
            version=GATEWAY_VERSION,
            namespace=namespace,
            plural=HTTPROUTE_PLURAL,
            name=name,
        )

    async def list_http_routes(self, namespace: str | None = None) -> Mapping[str, Any]:
        items: list[Mapping[str, Any]] = []
        continue_token: str | None = None
        last_response: Mapping[str, Any] = {}
        while True:
            kwargs: dict[str, Any] = {"limit": 500}
            if continue_token:
                kwargs["_continue"] = continue_token
            if namespace:
                last_response = await self._call(
                    self._custom_api.list_namespaced_custom_object,
                    group=GATEWAY_GROUP,
                    version=GATEWAY_VERSION,
                    namespace=namespace,
                    plural=HTTPROUTE_PLURAL,
                    **kwargs,
                )
            else:
                last_response = await self._call(
                    self._custom_api.list_cluster_custom_object,
                    group=GATEWAY_GROUP,
                    version=GATEWAY_VERSION,
                    plural=HTTPROUTE_PLURAL,
                    **kwargs,
                )
            batch = last_response.get("items", [])
            if isinstance(batch, list):
                items.extend(batch)
            if len(items) > 10_000:
                raise KubernetesApiError("HTTPRoute list exceeds the bounded operator limit")
            metadata = last_response.get("metadata", {})
            continue_token = metadata.get("continue") if isinstance(metadata, Mapping) else None
            if not continue_token:
                break
        result = dict(last_response)
        result["items"] = items
        return result

    async def watch_http_routes(
        self,
        resource_version: str,
        namespace: str | None = None,
        timeout_seconds: int = 300,
    ) -> AsyncIterator[Mapping[str, Any]]:
        if namespace:
            method = self._custom_api.list_namespaced_custom_object
            kwargs: dict[str, Any] = {"namespace": namespace}
        else:
            method = self._custom_api.list_cluster_custom_object
            kwargs = {}
        kwargs.update(
            {
                "group": GATEWAY_GROUP,
                "version": GATEWAY_VERSION,
                "plural": HTTPROUTE_PLURAL,
                "resource_version": resource_version,
                "timeout_seconds": timeout_seconds,
                "allow_watch_bookmarks": True,
                "watch": True,
            }
        )
        watcher = self._watch.Watch()
        try:
            async for event in watcher.stream(method, **kwargs):
                if event.get("type") == "ERROR":
                    error_object = event.get("object", {})
                    code = error_object.get("code") if isinstance(error_object, Mapping) else None
                    raise KubernetesApiError(
                        f"Kubernetes watch failed: {error_object}",
                        status=code if isinstance(code, int) else None,
                    )
                yield event
        except KubernetesApiError:
            raise
        except Exception as exc:
            raise KubernetesApiError("HTTPRoute watch interrupted", status=getattr(exc, "status", None)) from exc
        finally:
            stop = getattr(watcher, "stop", None)
            if stop is not None:
                stop()
            if hasattr(watcher, "close"):
                await watcher.close()

    async def watch_dependencies(
        self, namespace: str | None, timeout_seconds: int = 300
    ) -> AsyncIterator[None]:
        """Watch Services, Gateways and GatewayClasses through one coalesced signal.

        Each stream starts at the resourceVersion returned by its initial bounded list. A
        one-element queue deliberately coalesces bursts so a large Service update does not
        create an unbounded reconciliation backlog. Any stream failure terminates this
        generator, allowing the caller to re-list and establish fresh resourceVersions.
        """

        import asyncio

        if timeout_seconds < 1:
            raise KubernetesApiError("dependency watch timeout must be positive", status=422)

        specs: list[tuple[str, Any, Any, dict[str, Any]]] = []
        if namespace:
            specs.append((
                "Service",
                self._core_api.list_namespaced_service,
                self._core_api.list_namespaced_service,
                {"namespace": namespace},
            ))
            specs.append((
                "Gateway",
                self._custom_api.list_namespaced_custom_object,
                self._custom_api.list_namespaced_custom_object,
                {"group": GATEWAY_GROUP, "version": GATEWAY_VERSION,
                 "namespace": namespace, "plural": "gateways"},
            ))
        else:
            specs.append((
                "Service",
                self._core_api.list_service_for_all_namespaces,
                self._core_api.list_service_for_all_namespaces,
                {},
            ))
            specs.append((
                "Gateway",
                self._custom_api.list_cluster_custom_object,
                self._custom_api.list_cluster_custom_object,
                {"group": GATEWAY_GROUP, "version": GATEWAY_VERSION,
                 "plural": "gateways"},
            ))
        specs.append((
            "GatewayClass",
            self._custom_api.list_cluster_custom_object,
            self._custom_api.list_cluster_custom_object,
            {"group": GATEWAY_GROUP, "version": GATEWAY_VERSION,
             "plural": "gatewayclasses"},
        ))

        signal_queue: asyncio.Queue[None] = asyncio.Queue(maxsize=1)

        async def resource_version(method: Any, base_kwargs: dict[str, Any], label: str) -> str:
            token: str | None = None
            latest: str | None = None
            total = 0
            while True:
                kwargs = dict(base_kwargs)
                kwargs["limit"] = 500
                if token:
                    kwargs["_continue"] = token
                response = _as_mapping(await self._call(method, **kwargs))
                metadata = response.get("metadata", {})
                if isinstance(metadata, Mapping):
                    value = metadata.get("resourceVersion")
                    if isinstance(value, str) and value:
                        latest = value
                    value = metadata.get("continue")
                    token = value if isinstance(value, str) and value else None
                items = response.get("items", [])
                total += len(items) if isinstance(items, list) else 0
                if total > 10_000:
                    raise KubernetesApiError(f"{label} list exceeds the bounded operator limit")
                if not token:
                    break
            if latest is None:
                raise KubernetesApiError(f"{label} list did not return metadata.resourceVersion")
            return latest

        async def watch_one(
            label: str, list_method: Any, watch_method: Any, base_kwargs: dict[str, Any]
        ) -> None:
            rv = await resource_version(list_method, base_kwargs, label)
            watcher = self._watch.Watch()
            try:
                kwargs = dict(base_kwargs)
                kwargs.update({
                    "resource_version": rv,
                    "timeout_seconds": timeout_seconds,
                    "allow_watch_bookmarks": True,
                    "watch": True,
                })
                async for event in watcher.stream(watch_method, **kwargs):
                    if not isinstance(event, Mapping):
                        continue
                    if event.get("type") == "ERROR":
                        error_object = event.get("object", {})
                        code = error_object.get("code") if isinstance(error_object, Mapping) else None
                        raise KubernetesApiError(
                            f"Kubernetes {label} watch failed: {error_object}",
                            status=code if isinstance(code, int) else None,
                        )
                    if event.get("type") == "BOOKMARK":
                        continue
                    try:
                        signal_queue.put_nowait(None)
                    except asyncio.QueueFull:
                        pass
            except KubernetesApiError:
                raise
            except Exception as exc:
                raise KubernetesApiError(f"{label} watch interrupted", status=getattr(exc, "status", None)) from exc
            finally:
                stop = getattr(watcher, "stop", None)
                if stop is not None:
                    stop()
                if hasattr(watcher, "close"):
                    await watcher.close()

        tasks = [asyncio.create_task(watch_one(*spec)) for spec in specs]
        signal_task: asyncio.Task[None] | None = asyncio.create_task(signal_queue.get())
        try:
            while True:
                waiting = {task for task in tasks}
                if signal_task is not None:
                    waiting.add(signal_task)
                done, _ = await asyncio.wait(waiting, return_when=asyncio.FIRST_COMPLETED)
                failures = [task for task in done if task is not signal_task]
                if failures:
                    failure = failures[0]
                    error = failure.exception()
                    if error is None:
                        return
                    raise error
                if signal_task in done:
                    yield None
                    signal_task = asyncio.create_task(signal_queue.get())
        finally:
            if signal_task is not None:
                signal_task.cancel()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            if signal_task is not None:
                await asyncio.gather(signal_task, return_exceptions=True)

    @staticmethod
    async def _call(method: Any, **kwargs: Any) -> Any:
        try:
            return await method(**kwargs)
        except Exception as exc:  # noqa: BLE001 - SDK exception type is optional at import time
            status = getattr(exc, "status", None)
            raise KubernetesApiError(f"Kubernetes API request failed: {exc}", status=status) from exc


class MemoryKubernetesApi:
    """Small local control-plane fake used by tests and dry-run examples."""

    def __init__(self, *, gateways: list[Mapping[str, Any]] | None = None, services: list[Mapping[str, Any]] | None = None) -> None:
        self.gateways = {(item.get("metadata", {}).get("namespace", "default"), item.get("metadata", {}).get("name")): dict(item) for item in gateways or []}
        self.services = {(item.get("metadata", {}).get("namespace", "default"), item.get("metadata", {}).get("name")): dict(item) for item in services or []}
        self.config_maps: dict[tuple[str, str], dict[str, Any]] = {}
        self.statuses: dict[tuple[str, str], dict[str, Any]] = {}
        self.routes: dict[tuple[str, str], dict[str, Any]] = {}

    async def get_gateway(self, namespace: str, name: str) -> Mapping[str, Any]:
        try:
            return self.gateways[(namespace, name)]
        except KeyError as exc:
            raise KubernetesApiError(f"Gateway {namespace}/{name} not found", status=404) from exc

    async def get_gateway_class(self, name: str) -> Mapping[str, Any]:
        for gateway in self.gateways.values():
            spec = gateway.get("spec", {})
            if spec.get("gatewayClassName") == name:
                return {"metadata": {"name": name}, "spec": {"controllerName": "gateaegis.io/gateway-controller"}}
        raise KubernetesApiError(f"GatewayClass {name} not found", status=404)

    async def get_service(self, namespace: str, name: str) -> Mapping[str, Any]:
        try:
            return self.services[(namespace, name)]
        except KeyError as exc:
            raise KubernetesApiError(f"Service {namespace}/{name} not found", status=404) from exc

    async def apply_config_map(
        self, namespace: str, name: str, data: Mapping[str, str], owner: Mapping[str, Any]
    ) -> None:
        owner_uid = owner.get("uid")
        if not isinstance(owner_uid, str) or not owner_uid:
            raise KubernetesApiError("generated ConfigMap owner is missing a UID", status=422)
        key = (namespace, name)
        existing = self.config_maps.get(key)
        if existing is not None and not _owned_by(existing, owner_uid):
            raise KubernetesApiError(
                f"refusing to replace unmanaged ConfigMap {namespace}/{name}", status=409
            )
        existing_metadata = existing.get("metadata", {}) if isinstance(existing, Mapping) else {}
        existing_uid = existing_metadata.get("uid") if isinstance(existing_metadata, Mapping) else None
        self.config_maps[key] = {
            "metadata": {
                "uid": existing_uid or f"memory-{namespace}-{name}",
                "ownerReferences": [dict(owner)],
            },
            "data": dict(data),
        }

    async def patch_route_status(self, namespace: str, name: str, status: Mapping[str, Any], resource_version: str | None) -> None:
        self.statuses[(namespace, name)] = dict(status)

    async def delete_config_map(
        self, namespace: str, name: str, owner_uid: str | None = None
    ) -> None:
        key = (namespace, name)
        existing = self.config_maps.get(key)
        if existing is None:
            return
        if (owner_uid is not None and not _owned_by(existing, owner_uid)) or (
            owner_uid is None and not _has_route_owner(existing)
        ):
            raise KubernetesApiError(
                f"refusing to delete unmanaged ConfigMap {namespace}/{name}", status=409
            )
        self.config_maps.pop(key, None)

    async def get_http_route(self, namespace: str, name: str) -> Mapping[str, Any]:
        try:
            return self.routes[(namespace, name)]
        except KeyError as exc:
            raise KubernetesApiError(f"HTTPRoute {namespace}/{name} not found", status=404) from exc

    async def list_http_routes(self, namespace: str | None = None) -> Mapping[str, Any]:
        items = [route for (item_namespace, _), route in self.routes.items() if namespace is None or item_namespace == namespace]
        return {"items": items, "metadata": {"resourceVersion": "memory-1"}}

    async def watch_http_routes(self, resource_version: str, namespace: str | None = None, timeout_seconds: int = 300) -> AsyncIterator[Mapping[str, Any]]:
        if False:  # pragma: no cover - makes this an async generator for callers
            yield {}
        return

    async def watch_dependencies(self, namespace: str | None, timeout_seconds: int = 300) -> AsyncIterator[None]:
        if False:  # pragma: no cover - makes this an async generator for callers
            yield None
        return
