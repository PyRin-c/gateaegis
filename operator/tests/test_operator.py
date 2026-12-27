from __future__ import annotations

import asyncio
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).parents[1]))

from gateaegis_operator.kube import MemoryKubernetesApi
from gateaegis_operator.model import TranslationError, translate_http_route
from gateaegis_operator.reconcile import RouteReconciler


def route(**overrides):
    value = {
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": {"name": "web", "namespace": "default", "uid": "uid-web", "generation": 2},
        "spec": {
            "parentRefs": [{"name": "public"}],
            "hostnames": ["example.com"],
            "rules": [
                {
                    "name": "root",
                    "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                    "backendRefs": [{"name": "web", "port": 8080, "weight": 1}],
                }
            ],
        },
    }
    value.update(overrides)
    return value


class TranslationTests(unittest.TestCase):
    def test_translation_is_deterministic_and_bounded(self):
        translation = translate_http_route(route())
        self.assertEqual(translation.configmap_name, "gateaegis-httproute-web-82b3ade9d0")
        self.assertEqual(translation.as_document()["rules"][0]["backendRefs"][0]["name"], "web")

    def test_unsupported_filter_fails_closed(self):
        value = route()
        value["spec"]["rules"][0]["filters"] = [{"type": "URLRewrite"}]
        with self.assertRaises(TranslationError) as error:
            translate_http_route(value)
        self.assertEqual(error.exception.reason, "UnsupportedValue")

    def test_cross_namespace_backend_fails_closed(self):
        value = route()
        value["spec"]["rules"][0]["backendRefs"][0]["namespace"] = "other"
        with self.assertRaises(TranslationError) as error:
            translate_http_route(value)
        self.assertEqual(error.exception.reason, "RefNotPermitted")

    def test_method_match_fails_closed_for_current_publisher(self):
        value = route()
        value["spec"]["rules"][0]["matches"][0]["method"] = "GET"
        with self.assertRaises(TranslationError) as error:
            translate_http_route(value)
        self.assertEqual(error.exception.reason, "UnsupportedValue")


class ReconcileTests(unittest.TestCase):
    def test_reconcile_writes_owned_artifact_and_positive_status(self):
        api = MemoryKubernetesApi(
            gateways=[{"metadata": {"namespace": "default", "name": "public"}, "spec": {"gatewayClassName": "gateaegis", "listeners": [{"name": "http", "protocol": "HTTP"}]}}],
            services=[{"metadata": {"namespace": "default", "name": "web"}, "spec": {"ports": [{"port": 8080}]}}],
        )
        api.routes[("default", "web")] = route()
        result = asyncio.run(RouteReconciler(api).reconcile(route()))
        self.assertTrue(result.programmed)
        self.assertEqual(len(api.config_maps), 1)
        status = api.statuses[("default", "web")]
        conditions = status["parents"][0]["conditions"]
        self.assertEqual({item["type"] for item in conditions}, {"Accepted", "ResolvedRefs", "Programmed"})
        self.assertTrue(all(item["status"] == "True" for item in conditions))

    def test_missing_backend_never_writes_artifact(self):
        api = MemoryKubernetesApi(gateways=[{"metadata": {"namespace": "default", "name": "public"}, "spec": {"gatewayClassName": "gateaegis", "listeners": [{"name": "http", "protocol": "HTTP"}]}}])
        result = asyncio.run(RouteReconciler(api).reconcile(route()))
        self.assertTrue(result.accepted)
        self.assertFalse(result.programmed)
        self.assertEqual(api.config_maps, {})
        conditions = api.statuses[("default", "web")]["parents"][0]["conditions"]
        resolved = next(item for item in conditions if item["type"] == "ResolvedRefs")
        self.assertEqual((resolved["status"], resolved["reason"]), ("False", "BackendNotFound"))

    def test_service_without_backend_port_never_writes_artifact(self):
        api = MemoryKubernetesApi(
            gateways=[{"metadata": {"namespace": "default", "name": "public"}, "spec": {"gatewayClassName": "gateaegis", "listeners": [{"name": "http", "protocol": "HTTP"}]}}],
            services=[{"metadata": {"namespace": "default", "name": "web"}, "spec": {"ports": [{"port": 9090}]}}],
        )
        result = asyncio.run(RouteReconciler(api).reconcile(route()))
        self.assertTrue(result.accepted)
        self.assertFalse(result.programmed)
        self.assertEqual(api.config_maps, {})

    def test_missing_parent_never_writes_artifact(self):
        api = MemoryKubernetesApi(services=[{"metadata": {"namespace": "default", "name": "web"}}])
        result = asyncio.run(RouteReconciler(api).reconcile(route()))
        self.assertFalse(result.accepted)
        self.assertFalse(result.programmed)
        self.assertEqual(api.config_maps, {})

    def test_status_only_event_is_ignored_and_delete_cleans_artifact(self):
        api = MemoryKubernetesApi(
            gateways=[{"metadata": {"namespace": "default", "name": "public"}, "spec": {"gatewayClassName": "gateaegis", "listeners": [{"name": "http", "protocol": "HTTP"}]}}],
            services=[{"metadata": {"namespace": "default", "name": "web"}, "spec": {"ports": [{"port": 8080}]}}],
        )
        reconciler = RouteReconciler(api)
        original = route()
        self.assertTrue(reconciler.should_reconcile(original))
        asyncio.run(reconciler.reconcile(original))
        status_only = route()
        status_only["metadata"]["resourceVersion"] = "99"
        status_only["status"] = api.statuses[("default", "web")]
        self.assertFalse(reconciler.should_reconcile(status_only))
        asyncio.run(reconciler.delete(original))
        self.assertEqual(api.config_maps, {})
        self.assertTrue(reconciler.should_reconcile(original))


class ReconcileUpdateTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.gateway = {"metadata": {"namespace": "default", "name": "public"},
                        "spec": {"gatewayClassName": "gateaegis", "listeners": [{"name": "http", "protocol": "HTTP"}]}}
        self.service = {"metadata": {"namespace": "default", "name": "web"}, "spec": {"ports": [{"port": 8080}]}}
        self.api = MemoryKubernetesApi(gateways=[self.gateway], services=[self.service])
        self.controller = RouteReconciler(self.api)
        self.key = ("default", "web")

    async def test_withdraw_when_invalid_and_reattach_when_service_returns(self):
        obj = route()
        self.assertTrue((await self.controller.reconcile(obj)).programmed)
        self.api.services.clear()
        self.assertFalse((await self.controller.reconcile(obj)).programmed)
        self.assertFalse(self.api.config_maps)
        self.api.services[self.key] = self.service
        self.assertTrue((await self.controller.reconcile(obj)).programmed)
        obj["spec"]["rules"][0]["filters"] = [{"type": "URLRewrite"}]
        self.assertFalse((await self.controller.reconcile(obj)).accepted)
        self.assertFalse(self.api.config_maps)

    async def test_foreign_gateway_and_status_are_preserved(self):
        foreign = {"controllerName": "other.io/testing", "parentRef": {"name": "unrelated"}}
        obj = route(status={"parents": [foreign]})
        self.assertTrue((await self.controller.reconcile(obj)).programmed)
        obj["status"] = self.api.statuses[self.key]
        self.assertIn(foreign, obj["status"]["parents"])
        self.api.gateways[("default", "public")]["spec"]["gatewayClassName"] = "other"
        await self.controller.reconcile(obj)
        self.assertFalse(self.api.config_maps)
        self.assertEqual(self.api.statuses[self.key]["parents"], [foreign])

    async def test_status_conflict_merges_latest_foreign_conditions(self):
        from unittest.mock import AsyncMock, patch
        from gateaegis_operator.kube import KubernetesApiError
        obj = route()
        obj["metadata"]["resourceVersion"] = "10"
        foreign = {"controllerName": "example.org/another", "parentRef": {"name": "different"}}
        latest = route(status={"parents": [foreign]})
        latest["metadata"]["resourceVersion"] = "11"
        self.api.routes[self.key] = latest
        update = AsyncMock(side_effect=[KubernetesApiError("conflict", status=409), None])
        with patch.object(self.api, "patch_route_status", update):
            await self.controller.reconcile(obj)
        self.assertEqual(update.await_count, 2)
        self.assertEqual(update.call_args.args[3], "11")
        self.assertIn(foreign, update.call_args.args[2]["parents"])

    async def test_ambiguous_listener_and_route_constraints(self):
        obj = route()
        listeners = self.api.gateways[("default", "public")]["spec"]["listeners"]
        listeners.append({"name": "another", "protocol": "HTTP"})
        result = await self.controller.reconcile(obj)
        self.assertIn("sectionName", result.message)
        obj["spec"]["parentRefs"][0]["sectionName"] = "http"
        self.assertTrue((await self.controller.reconcile(obj)).programmed)
        listeners[0]["hostname"] = "elsewhere.org"
        self.assertFalse((await self.controller.reconcile(obj)).accepted)
        del listeners[0]["hostname"]
        listeners[0]["allowedRoutes"] = {"kinds": [{"kind": "TCPRoute"}]}
        self.assertFalse((await self.controller.reconcile(obj)).accepted)

    async def test_failed_publish_remains_retryable(self):
        from unittest.mock import patch, AsyncMock
        from gateaegis_operator.kube import KubernetesApiError
        obj = route()
        with patch.object(self.api, "apply_config_map", AsyncMock(side_effect=KubernetesApiError("busy", status=409))):
            with self.assertRaises(KubernetesApiError):
                await self.controller.reconcile(obj)
        self.assertTrue(self.controller.should_reconcile(obj))
        self.assertTrue((await self.controller.reconcile(obj)).programmed)

    async def test_watch_cycle_isolates_conflicts_and_resyncs_on_dependency_change(self):
        from gateaegis_operator.main import _watch_cycle
        from gateaegis_operator.kube import KubernetesApiError
        from unittest.mock import patch

        bad, good = route(), route()
        bad["metadata"].update(name="bad", uid="bad")
        self.api.routes[("default", "bad")] = bad
        self.api.routes[self.key] = good
        apply = self.api.apply_config_map
        async def conflict(namespace, name, data, owner):
            if owner["uid"] == "bad":
                raise KubernetesApiError("conflict", status=409)
            await apply(namespace, name, data, owner)

        closed = asyncio.Event()
        async def changes(*args):
            await asyncio.sleep(0)
            yield None

        async def events(*args):
            try:
                await asyncio.Event().wait()
                yield {}
            finally:
                closed.set()

        with (patch.object(self.api, "apply_config_map", conflict),
              patch.object(self.api, "watch_dependencies", changes),
              patch.object(self.api, "watch_http_routes", events)):
            await asyncio.wait_for(_watch_cycle(self.api, "default", 30, "gateaegis"), 3)
        self.assertTrue(closed.is_set())
        self.assertEqual(len(self.api.config_maps), 1)
        self.api.services.clear()
        await _watch_cycle(self.api, "default", 30, "gateaegis")
        self.assertFalse(self.api.config_maps)

    async def test_listener_and_every_service_port_must_match(self):
        obj = route()
        obj["spec"]["parentRefs"][0]["sectionName"] = "elsewhere"
        self.assertFalse((await self.controller.reconcile(obj)).accepted)
        obj = route()
        obj["spec"]["rules"][0]["backendRefs"].append({"name": "web", "port": 9000})
        self.assertFalse((await self.controller.reconcile(obj)).programmed)


if __name__ == "__main__":
    unittest.main()
