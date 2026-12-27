"""HTTPRoute reconcile loop and Gateway API status handling."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
import json
from collections.abc import Mapping
from typing import Any

from .kube import KubernetesApi, KubernetesApiError
from .model import (
    CONTROLLER_NAME,
    RouteTranslation,
    TranslationError,
    condition,
    parent_status,
    route_configmap_name,
    translate_http_route,
)


@dataclass(frozen=True)
class ReconcileResult:
    """Outcome of one HTTPRoute reconciliation."""

    namespace: str
    name: str
    accepted: bool
    programmed: bool
    message: str


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _metadata(obj: Mapping[str, Any]) -> Mapping[str, Any]:
    value = obj.get("metadata", {})
    return value if isinstance(value, Mapping) else {}


def _namespace(obj: Mapping[str, Any]) -> str:
    value = _metadata(obj).get("namespace", "default")
    return value if isinstance(value, str) and value else "default"


def _name(obj: Mapping[str, Any]) -> str:
    value = _metadata(obj).get("name", "")
    return value if isinstance(value, str) else ""


def _generation(obj: Mapping[str, Any]) -> int:
    value = _metadata(obj).get("generation", 0)
    return value if isinstance(value, int) and value >= 0 else 0


def _resource_version(obj: Mapping[str, Any]) -> str | None:
    value = _metadata(obj).get("resourceVersion")
    return value if isinstance(value, str) and value else None


def _owner_reference(obj: Mapping[str, Any]) -> dict[str, Any]:
    metadata = _metadata(obj)
    return {
        "apiVersion": obj.get("apiVersion", "gateway.networking.k8s.io/v1"),
        "kind": obj.get("kind", "HTTPRoute"),
        "name": metadata.get("name", ""),
        "uid": metadata.get("uid", ""),
        "controller": True,
        "blockOwnerDeletion": False,
    }


def _rejected_status(
    obj: Mapping[str, Any],
    error: TranslationError,
    *,
    controller_name: str = CONTROLLER_NAME,
) -> dict[str, Any]:
    """Build a status entry even when translation failed before a RouteTranslation existed."""

    generation = _generation(obj)
    now = _now()
    if error.condition_type == "ResolvedRefs":
        conditions = [
            condition("Accepted", "True", "Accepted", "HTTPRoute shape is supported", generation, transition_time=now),
            condition("ResolvedRefs", "False", error.reason, error.message, generation, transition_time=now),
            condition("Programmed", "False", "Invalid", "Route was not programmed because references are not permitted", generation, transition_time=now),
        ]
    else:
        conditions = [
            condition("Accepted", "False", error.reason, error.message, generation, transition_time=now),
            condition("ResolvedRefs", "Unknown", "Pending", "Route references were not evaluated after rejection", generation, transition_time=now),
            condition("Programmed", "False", "Invalid", "Route was not programmed", generation, transition_time=now),
        ]
    spec = obj.get("spec", {})
    raw_parent_refs = spec.get("parentRefs", []) if isinstance(spec, Mapping) else []
    parents: list[dict[str, Any]] = []
    for raw in raw_parent_refs if isinstance(raw_parent_refs, list) else []:
        if not isinstance(raw, Mapping) or not isinstance(raw.get("name"), str):
            continue
        parent = dict(raw)
        parent.setdefault("group", "gateway.networking.k8s.io")
        parent.setdefault("kind", "Gateway")
        parent.setdefault("namespace", _namespace(obj))
        parents.append({"parentRef": parent, "controllerName": controller_name, "conditions": conditions})
    return {"parents": parents}


def _status_for_parent(
    translation: RouteTranslation,
    conditions: list[dict[str, Any]],
    *,
    controller_name: str = CONTROLLER_NAME,
) -> dict[str, Any]:
    return {
        "parents": [parent_status(parent, conditions, controller_name=controller_name) for parent in translation.parent_refs]
    }


class RouteReconciler:
    """Publish one managed HTTPRoute and preserve other controllers' conditions."""

    def __init__(
        self,
        api: KubernetesApi,
        *,
        controller_name: str = CONTROLLER_NAME,
        gateway_class_name: str = "gateaegis",
    ) -> None:
        self.api = api
        self.controller_name = controller_name
        self.gateway_class_name = gateway_class_name
        self._spec_fingerprints: dict[tuple[str, str], str] = {}

    @staticmethod
    def _fingerprint(obj: Mapping[str, Any]) -> str:
        import hashlib

        data = [_metadata(obj).get("uid"), _generation(obj), obj.get("spec")]
        return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()

    def should_reconcile(self, obj: Mapping[str, Any]) -> bool:
        return self._spec_fingerprints.get((_namespace(obj), _name(obj))) != self._fingerprint(obj)

    def forget(self, obj: Mapping[str, Any]) -> None:
        self._spec_fingerprints.pop((_namespace(obj), _name(obj)), None)

    async def delete(self, obj: Mapping[str, Any]) -> None:
        self.forget(obj)
        uid = _metadata(obj).get("uid")
        if uid:
            namespace, name = _namespace(obj), _name(obj)
            await self.api.delete_config_map(namespace, route_configmap_name(namespace, name), uid)

    async def _status(self, obj: Mapping[str, Any], desired: Mapping[str, Any], *, retry: bool = True) -> None:
        current = obj.get("status", {}).get("parents", [])
        parents = [p for p in current if p.get("controllerName") != self.controller_name]
        for parent in desired["parents"]:
            previous = next((p for p in current if p.get("controllerName") == self.controller_name
                             and p.get("parentRef") == parent["parentRef"]), {})
            for cond in parent["conditions"]:
                for old in previous.get("conditions", []):
                    if old.get("type") == cond["type"] and old.get("status") == cond["status"]:
                        cond["lastTransitionTime"] = old.get("lastTransitionTime", cond["lastTransitionTime"])
            parents.append(parent)
        if parents != current:
            try:
                await self.api.patch_route_status(_namespace(obj), _name(obj), {"parents": parents}, _resource_version(obj))
            except KubernetesApiError as exc:
                if exc.status != 409 or not retry:
                    raise
                latest = await self.api.get_http_route(_namespace(obj), _name(obj))
                if self._fingerprint(latest) != self._fingerprint(obj):
                    # A spec change or recreation requires full reconciliation.
                    raise
                await self._status(latest, desired, retry=False)

    async def _managed(self, obj: Mapping[str, Any]) -> tuple[list[dict[str, Any]], list[Mapping[str, Any]]]:
        namespace = _namespace(obj)
        refs, listeners = [], []
        for parent in obj.get("spec", {}).get("parentRefs", []) or []:
            if (not isinstance(parent, Mapping) or parent.get("kind", "Gateway") != "Gateway"
                    or parent.get("group", "gateway.networking.k8s.io") != "gateway.networking.k8s.io"
                    or parent.get("namespace", namespace) != namespace or not parent.get("name")):
                continue
            try:
                gateway = await self.api.get_gateway(namespace, parent["name"])
                spec = gateway.get("spec", {})
                if spec.get("gatewayClassName") != self.gateway_class_name:
                    continue
                cls = await self.api.get_gateway_class(self.gateway_class_name)
            except KubernetesApiError as exc:
                if exc.status == 404:
                    continue
                raise
            if cls.get("spec", {}).get("controllerName") != self.controller_name:
                continue
            refs.append(dict(parent))
            candidates = [listener for listener in spec.get("listeners", [])
                          if listener.get("protocol") == "HTTP"
                          and parent.get("sectionName", listener.get("name")) == listener.get("name")]
            listeners.extend(candidates)
        return refs, listeners

    async def reconcile(self, obj: Mapping[str, Any]) -> ReconcileResult:
        self.forget(obj)
        result = await self._reconcile(obj)
        self._spec_fingerprints[(_namespace(obj), _name(obj))] = self._fingerprint(obj)
        return result

    async def _reconcile(self, obj: Mapping[str, Any]) -> ReconcileResult:
        namespace, name = _namespace(obj), _name(obj)
        generation = _generation(obj)
        refs, listeners = await self._managed(obj)
        if not refs:
            # An existing route may have moved to a different controller.
            await self.delete(obj)
            await self._status(obj, {"parents": []})
            return ReconcileResult(namespace, name, False, False, "no managed Gateway")
        managed = {**obj, "spec": {**obj["spec"], "parentRefs": refs}}
        try:
            translation = translate_http_route(managed, controller_name=self.controller_name)
            if not translation.uid:
                raise TranslationError("InvalidValue", "metadata.uid is required for ownership")
            if len(refs) == 1 and len(listeners) > 1:
                raise TranslationError("UnsupportedValue", "sectionName is required for multiple HTTP listeners")
            if len(refs) != 1 or len(listeners) != 1:
                raise TranslationError("NoMatchingParent", "select exactly one managed HTTP listener")
            listener = listeners[0]
            allowed = listener.get("allowedRoutes", {})
            if allowed.get("namespaces", {}).get("from", "Same") not in ("Same", "All"):
                raise TranslationError("NotAllowedByListeners", "namespace selectors are unsupported")
            if allowed.get("kinds") and not any(
                k.get("kind") == "HTTPRoute" and k.get("group", "gateway.networking.k8s.io") == "gateway.networking.k8s.io"
                for k in allowed["kinds"]
            ):
                raise TranslationError("NotAllowedByListeners", "HTTPRoute is not allowed")
            if listener.get("hostname") and translation.hostnames != (listener["hostname"].lower(),):
                raise TranslationError("NoMatchingListenerHostname", "use the listener's exact hostname")
            document = json.dumps(translation.as_document(), sort_keys=True, separators=(",", ":"))
            if len(document) > 1 << 20:
                raise TranslationError("InvalidValue", "route artifact exceeds ConfigMap limit")
        except TranslationError as exc:
            await self.delete(obj)
            await self._status(obj, _rejected_status(managed, exc, controller_name=self.controller_name))
            return ReconcileResult(namespace, name, False, False, exc.message)
        backend_error = await self._check_backends(translation)
        if backend_error:
            await self.delete(obj)
            conditions = self._backend_missing_conditions(generation, backend_error)
        else:
            await self.api.apply_config_map(namespace, translation.configmap_name,
                                            {"route.json": document}, _owner_reference(obj))
            conditions = [
                condition("Accepted", "True", "Accepted", "Route attached", generation, transition_time=_now()),
                condition("ResolvedRefs", "True", "ResolvedRefs", "Service ports resolved", generation, transition_time=_now()),
                condition("Programmed", "True", "Programmed", f"Published artifact {translation.configmap_name}", generation, transition_time=_now()),
            ]
        await self._status(obj, _status_for_parent(translation, conditions, controller_name=self.controller_name))
        return ReconcileResult(namespace, name, True, not backend_error, backend_error or "artifact published")

    async def _check_backends(self, translation: RouteTranslation) -> str | None:
        seen: set[tuple[str, str, int]] = set()
        for rule in translation.rules:
            for backend in rule.backend_refs:
                key = (backend.namespace, backend.name, backend.port)
                if key in seen:
                    continue
                seen.add(key)
                try:
                    service = await self.api.get_service(backend.namespace, backend.name)
                except KubernetesApiError as exc:
                    if exc.status == 404:
                        return f"Service {backend.namespace}/{backend.name} was not found"
                    raise
                spec = service.get("spec", {}) if isinstance(service, Mapping) else {}
                ports = spec.get("ports", []) if isinstance(spec, Mapping) else []
                if not isinstance(ports, list) or not any(
                    isinstance(port, Mapping) and port.get("port") == backend.port and port.get("protocol", "TCP") == "TCP" for port in ports
                ):
                    return f"Service {backend.namespace}/{backend.name} does not expose port {backend.port}"
        return None

    @staticmethod
    def _backend_missing_conditions(generation: int, message: str) -> list[dict[str, Any]]:
        now = _now()
        return [
            condition("Accepted", "True", "Accepted", "HTTPRoute is structurally supported", generation, transition_time=now),
            condition("ResolvedRefs", "False", "BackendNotFound", message, generation, transition_time=now),
            condition("Programmed", "False", "Pending", "Route was not programmed until Service references resolve", generation, transition_time=now),
        ]
