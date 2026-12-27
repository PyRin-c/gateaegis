"""Offline contract tests for the official Kubernetes adapter."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1]))

from gateaegis_operator.kube import (  # noqa: E402
    GATEWAY_GROUP,
    KubernetesApiError,
    MemoryKubernetesApi,
    OfficialKubernetesApi,
)


class ApiFailure(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(f"status {status}")
        self.status = status


class FakeCore:
    def __init__(self) -> None:
        self.config_map = None
        self.created = []
        self.replaced = []
        self.deleted = []
        self.status = None

    async def read_namespaced_config_map(self, *, name: str, namespace: str):
        if self.config_map is None:
            raise ApiFailure(404)
        return self.config_map

    async def create_namespaced_config_map(self, *, namespace: str, body):
        if self.config_map is not None:
            raise ApiFailure(409)
        self.config_map = body
        self.created.append((namespace, body))
        return body

    async def replace_namespaced_config_map(self, *, name: str, namespace: str, body):
        self.config_map = body
        self.replaced.append((name, namespace, body))
        return body

    async def delete_namespaced_config_map(self, *, name: str, namespace: str, body):
        self.deleted.append((name, namespace, body))


class FakeCustom:
    def __init__(self) -> None:
        self.status_calls = []

    async def patch_namespaced_custom_object_status(self, **kwargs):
        self.status_calls.append(kwargs)
        return kwargs["body"]


class AdapterTests(unittest.TestCase):
    def test_in_cluster_loader_is_called_synchronously(self):
        import kubernetes_asyncio.client as client
        import kubernetes_asyncio.config as config
        import kubernetes_asyncio.watch as watch

        with (
            patch.object(config, "load_incluster_config", return_value=None) as load,
            patch.object(client, "ApiClient", return_value=object()),
            patch.object(client, "CustomObjectsApi", return_value=object()),
            patch.object(client, "CoreV1Api", return_value=object()),
        ):
            adapter = asyncio.run(OfficialKubernetesApi.in_cluster())
        load.assert_called_once_with()
        self.assertIs(adapter._watch, watch)

    def test_typed_client_models_use_wire_field_names(self):
        from kubernetes_asyncio import client
        from gateaegis_operator.kube import _as_mapping, _owned_by
        ref = client.V1OwnerReference(api_version=f"{GATEWAY_GROUP}/v1", kind="HTTPRoute",
                                      uid="route-1", name="web", controller=True)
        metadata = client.V1ObjectMeta(resource_version="12", owner_references=[ref])
        config = _as_mapping(client.V1ConfigMap(metadata=metadata))
        self.assertTrue(_owned_by(config, "route-1"))
        self.assertEqual(config["metadata"]["resourceVersion"], "12")
        page = client.V1ServiceList(items=[], metadata=client.V1ListMeta(resource_version="34", _continue="next"))
        self.assertEqual(_as_mapping(page)["metadata"]["continue"], "next")

    def test_config_map_create_replace_and_owner_guard(self):
        core = FakeCore()
        adapter = OfficialKubernetesApi(object(), FakeCustom(), core, object())
        owner = {
            "apiVersion": f"{GATEWAY_GROUP}/v1",
            "kind": "HTTPRoute",
            "name": "route",
            "uid": "uid-a",
            "controller": True,
            "blockOwnerDeletion": True,
        }

        asyncio.run(adapter.apply_config_map("default", "generated", {"route.json": "{}"}, owner))
        self.assertEqual(len(core.created), 1)
        core.config_map["metadata"]["uid"] = "cm-1"
        core.config_map["metadata"]["resourceVersion"] = "rv-1"
        asyncio.run(adapter.apply_config_map("default", "generated", {"route.json": "{1}"}, owner))
        self.assertEqual(len(core.replaced), 1)
        self.assertEqual(core.replaced[0][2]["metadata"]["resourceVersion"], "rv-1")

        other = dict(owner, uid="uid-b")
        with self.assertRaisesRegex(KubernetesApiError, "unmanaged"):
            asyncio.run(adapter.apply_config_map("default", "generated", {}, other))

    def test_delete_requires_matching_owner_and_uses_uid_precondition(self):
        core = FakeCore()
        core.config_map = {
            "metadata": {
                "uid": "cm-1",
                "ownerReferences": [{
                    "apiVersion": f"{GATEWAY_GROUP}/v1",
                    "kind": "HTTPRoute",
                    "uid": "route-1",
                    "controller": True,
                }],
            }
        }
        adapter = OfficialKubernetesApi(object(), FakeCustom(), core, object())
        with self.assertRaisesRegex(KubernetesApiError, "unmanaged"):
            asyncio.run(adapter.delete_config_map("default", "generated", "route-2"))
        asyncio.run(adapter.delete_config_map("default", "generated", "route-1"))
        self.assertEqual(core.deleted[0][2]["preconditions"], {"uid": "cm-1"})

    def test_status_patch_uses_resource_version_and_merge_patch(self):
        custom = FakeCustom()
        adapter = OfficialKubernetesApi(object(), custom, FakeCore(), object())
        asyncio.run(adapter.patch_route_status("default", "route", {"parents": []}, "rv-8"))
        call = custom.status_calls[0]
        self.assertEqual(call["body"]["metadata"], {"resourceVersion": "rv-8"})
        self.assertEqual(call["_content_type"], "application/merge-patch+json")
        self.assertNotIn("force", call)

    def test_memory_fake_applies_and_refuses_foreign_owner(self):
        api = MemoryKubernetesApi()
        owner = {
            "apiVersion": f"{GATEWAY_GROUP}/v1",
            "kind": "HTTPRoute",
            "uid": "route-1",
            "controller": True,
        }
        asyncio.run(api.apply_config_map("default", "generated", {"route.json": "{}"}, owner))
        with self.assertRaises(KubernetesApiError):
            asyncio.run(api.apply_config_map("default", "generated", {}, dict(owner, uid="route-2")))
        with self.assertRaises(KubernetesApiError):
            asyncio.run(api.delete_config_map("default", "generated", "route-2"))
        asyncio.run(api.delete_config_map("default", "generated", "route-1"))
        self.assertEqual(api.config_maps, {})

    def test_dependency_watch_coalesces_signals_and_stops_all_streams(self):
        class DependencyCore(FakeCore):
            def __init__(self):
                super().__init__()
                self.list_calls = []

            async def list_namespaced_service(self, **kwargs):
                self.list_calls.append(kwargs)
                if kwargs.get("_continue"):
                    return {"items": [], "metadata": {"resourceVersion": "svc-rv-2"}}
                return {"items": [{}], "metadata": {"resourceVersion": "svc-rv-1", "continue": "svc-next"}}

        class DependencyCustom(FakeCustom):
            async def list_namespaced_custom_object(self, **kwargs):
                return {"items": [], "metadata": {"resourceVersion": "gateway-rv"}}

            async def list_cluster_custom_object(self, **kwargs):
                plural = kwargs.get("plural")
                return {"items": [], "metadata": {"resourceVersion": f"{plural}-rv"}}

        class WatchInstance:
            instances = []

            def __init__(self):
                self.stopped = False
                self.gate = asyncio.Event()
                self.calls = []
                self.__class__.instances.append(self)

            async def stream(self, method, **kwargs):
                self.calls.append((method, kwargs))
                yield {"type": "MODIFIED", "object": {}}
                await self.gate.wait()

            def stop(self):
                self.stopped = True
                self.gate.set()

        class WatchModule:
            Watch = WatchInstance

        core = DependencyCore()
        adapter = OfficialKubernetesApi(object(), DependencyCustom(), core, WatchModule())

        async def exercise():
            stream = adapter.watch_dependencies("default", timeout_seconds=19)
            await stream.__anext__()
            await asyncio.sleep(0.02)
            self.assertEqual(len(WatchInstance.instances), 3)
            observed = {
                kwargs["resource_version"]
                for watcher in WatchInstance.instances
                for _, kwargs in watcher.calls
            }
            self.assertEqual(observed, {"svc-rv-2", "gateway-rv", "gatewayclasses-rv"})
            self.assertTrue(any(call.get("_continue") == "svc-next" for call in core.list_calls))
            await stream.aclose()
            self.assertTrue(all(watcher.stopped for watcher in WatchInstance.instances))

        asyncio.run(exercise())

    def test_http_route_list_follows_continue_token(self):
        class PaginatedCustom(FakeCustom):
            def __init__(self):
                super().__init__()
                self.calls = []

            async def list_cluster_custom_object(self, **kwargs):
                self.calls.append(kwargs)
                if kwargs.get("_continue") == "page-2":
                    return {"items": [{"metadata": {"name": "second"}}], "metadata": {"resourceVersion": "rv-2"}}
                return {
                    "items": [{"metadata": {"name": "first"}}],
                    "metadata": {"resourceVersion": "rv-1", "continue": "page-2"},
                }

        custom = PaginatedCustom()
        adapter = OfficialKubernetesApi(object(), custom, FakeCore(), object())
        result = asyncio.run(adapter.list_http_routes())
        self.assertEqual([item["metadata"]["name"] for item in result["items"]], ["first", "second"])
        self.assertEqual(custom.calls[1]["_continue"], "page-2")


if __name__ == "__main__":
    unittest.main()
