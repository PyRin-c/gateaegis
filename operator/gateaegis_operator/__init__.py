"""GateAegis Gateway API operator companion."""

from .model import (
    BackendRef,
    ParentRef,
    RouteMatch,
    RouteRule,
    RouteTranslation,
    TranslationError,
    route_configmap_name,
    translate_http_route,
)
from .reconcile import ReconcileResult, RouteReconciler
from .xds import DynamicXdsClient, XdsProtocolError, XdsSnapshot

__all__ = [
    "BackendRef",
    "ParentRef",
    "ReconcileResult",
    "RouteMatch",
    "RouteReconciler",
    "RouteRule",
    "RouteTranslation",
    "TranslationError",
    "DynamicXdsClient",
    "XdsProtocolError",
    "XdsSnapshot",
    "route_configmap_name",
    "translate_http_route",
]
