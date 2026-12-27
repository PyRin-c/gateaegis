"""Envoy xDS v3 ADS client with explicit ACK/NACK handling.

The client uses the official ``xds-protos`` generated messages and ``grpcio``
when deployed.  Resource validation happens before a snapshot callback is invoked;
malformed or unsupported resources are NACKed and never become active state.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass
import asyncio
from functools import cache
from pathlib import Path
from typing import Any


class XdsDependencyError(RuntimeError):
    """The optional gRPC/protobuf xDS dependencies are unavailable."""


class XdsProtocolError(ValueError):
    """A DiscoveryResponse cannot be safely applied."""


@dataclass(frozen=True)
class XdsSnapshot:
    """Validated state of one xDS response."""

    type_url: str
    version_info: str
    nonce: str
    resources: Mapping[str, Any]


@cache
def _load_proto_dependencies() -> tuple[Any, Any, Any, Any, Any, Any, Any, Any, Any]:
    try:
        import grpc
        from envoy.config.cluster.v3 import cluster_pb2
        from envoy.config.core.v3 import base_pb2
        from envoy.config.endpoint.v3 import endpoint_pb2
        from envoy.config.listener.v3 import listener_pb2
        from envoy.config.route.v3 import route_pb2
        from envoy.service.discovery.v3 import ads_pb2_grpc, discovery_pb2
        from google.rpc import status_pb2
    except ImportError as exc:  # pragma: no cover - deployment dependency boundary
        raise XdsDependencyError(
            "grpcio, protobuf, googleapis-common-protos, and xds-protos are required for xDS"
        ) from exc
    return (
        grpc,
        cluster_pb2,
        base_pb2,
        endpoint_pb2,
        listener_pb2,
        route_pb2,
        ads_pb2_grpc,
        discovery_pb2,
        status_pb2,
    )


class DynamicXdsClient:
    """ADS SotW client that ACKs valid snapshots and NACKs invalid ones."""

    RESOURCE_TYPES = {
        "type.googleapis.com/envoy.config.listener.v3.Listener": "Listener",
        "type.googleapis.com/envoy.config.route.v3.RouteConfiguration": "RouteConfiguration",
        "type.googleapis.com/envoy.config.cluster.v3.Cluster": "Cluster",
        "type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment": "ClusterLoadAssignment",
    }

    def __init__(
        self,
        endpoint: str,
        *,
        node_id: str,
        cluster: str = "gateaegis",
        resource_names: Mapping[str, tuple[str, ...]] | None = None,
        root_cert: bytes | None = None,
        on_snapshot: Callable[[XdsSnapshot], Awaitable[None] | None] | None = None,
    ) -> None:
        if not endpoint or "\x00" in endpoint or "\n" in endpoint:
            raise ValueError("xDS endpoint is invalid")
        if not node_id or "\x00" in node_id or "\n" in node_id:
            raise ValueError("xDS node id is invalid")
        self.endpoint = endpoint
        self.node_id = node_id
        self.cluster = cluster
        self.resource_names = dict(resource_names or {type_url: () for type_url in self.RESOURCE_TYPES})
        if not self.resource_names.keys() <= self.RESOURCE_TYPES.keys():
            raise ValueError("unknown xDS subscription type")
        self.root_cert = root_cert
        self.on_snapshot = on_snapshot
        self.snapshots: dict[str, XdsSnapshot] = {}
        self._channel: Any = None
        self._grpc: Any = None
        self._discovery: Any = None
        self._status: Any = None

    def validate_response(self, response: Any) -> XdsSnapshot:
        """Validate and decode a DiscoveryResponse without mutating active state."""

        type_url = str(getattr(response, "type_url", ""))
        version_info = str(getattr(response, "version_info", ""))
        nonce = str(getattr(response, "nonce", ""))
        if type_url not in self.RESOURCE_TYPES or type_url not in self.resource_names:
            raise XdsProtocolError(f"unsupported xDS type_url {type_url!r}")
        if len(getattr(response, "resources", ())) > 1024:
            raise XdsProtocolError("too many xDS resources")
        if len(version_info) > 4096 or len(nonce) > 4096:
            raise XdsProtocolError("oversized xDS metadata")
        if not version_info:
            raise XdsProtocolError("xDS response has no version_info")
        if not nonce:
            raise XdsProtocolError("xDS response has no nonce")
        resources: dict[str, Any] = {}
        from google.protobuf.message import DecodeError

        total = 0
        for index, any_resource in enumerate(getattr(response, "resources", ())):
            size = any_resource.ByteSize()
            total += size
            if size > 1_048_576 or total > 4_194_304:
                raise XdsProtocolError(f"xDS resource {index} exceeds the bounded size limit")
            message = self._resource_message(type_url)
            try:
                decoded = any_resource.Unpack(message)
            except DecodeError as exc:
                raise XdsProtocolError(f"malformed xDS resource {index}") from exc
            if not decoded:
                raise XdsProtocolError(f"xDS resource {index} has the wrong protobuf type")
            name = self._resource_name(message, type_url)
            if not name or "\x00" in name or name in resources:
                raise XdsProtocolError(f"xDS resource {index} has an invalid or duplicate name")
            if self.resource_names[type_url] and name not in self.resource_names[type_url]:
                raise XdsProtocolError("unsolicited resource name")
            resources[name] = message
        return XdsSnapshot(type_url, version_info, nonce, resources)

    def _resource_message(self, type_url: str) -> Any:
        modules = _load_proto_dependencies()
        module_by_type = {
            "type.googleapis.com/envoy.config.listener.v3.Listener": modules[4].Listener,
            "type.googleapis.com/envoy.config.route.v3.RouteConfiguration": modules[5].RouteConfiguration,
            "type.googleapis.com/envoy.config.cluster.v3.Cluster": modules[1].Cluster,
            "type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment": modules[3].ClusterLoadAssignment,
        }
        return module_by_type[type_url]()

    @staticmethod
    def _resource_name(message: Any, type_url: str) -> str:
        # EDS ClusterLoadAssignment identifies its resource with cluster_name;
        # all other supported SotW resources use the common name field.
        field = "cluster_name" if type_url.endswith("ClusterLoadAssignment") else "name"
        return str(getattr(message, field, ""))

    def ack_request(
        self,
        response: Any,
        *,
        error: str | None = None,
        version_info: str | None = None,
        resource_names: tuple[str, ...] | None = None,
    ) -> Any:
        """Create an xDS ACK or NACK paired with a response nonce."""

        modules = _load_proto_dependencies()
        discovery_pb2 = modules[7]
        base_pb2 = modules[2]
        request = discovery_pb2.DiscoveryRequest(
            node=base_pb2.Node(id=self.node_id, cluster=self.cluster),
            type_url=str(getattr(response, "type_url", "")),
            response_nonce=str(getattr(response, "nonce", "")),
            resource_names=list(resource_names or self.resource_names.get(str(getattr(response, "type_url", "")), ())),
        )
        if error is None:
            request.version_info = version_info if version_info is not None else str(getattr(response, "version_info", ""))
        else:
            request.version_info = version_info if version_info is not None else self._last_version(
                str(getattr(response, "type_url", ""))
            )
            request.error_detail.CopyFrom(modules[8].Status(code=3, message=error[:1024]))
        return request

    def _last_version(self, type_url: str) -> str:
        previous = self.snapshots.get(type_url)
        return previous.version_info if previous is not None else ""

    def process_response(self, response: Any) -> tuple[Any, XdsSnapshot | None]:
        """Return an ACK/NACK and only return a snapshot when it is safe to apply."""

        try:
            snapshot = self.validate_response(response)
        except XdsProtocolError as exc:
            return self.ack_request(response, error=str(exc)), None
        return self.ack_request(response), snapshot

    async def run(self) -> None:
        """Run the ADS stream until cancellation or a transport failure."""

        modules = _load_proto_dependencies()
        self._grpc = modules[0]
        self._discovery = modules[7]
        self._status = modules[8]
        # Permit protobuf envelope overhead above the 4 MiB resource budget.
        options = (("grpc.max_receive_message_length", 5 << 20),)
        if self.root_cert is not None:
            credentials = self._grpc.ssl_channel_credentials(root_certificates=self.root_cert)
            self._channel = self._grpc.aio.secure_channel(self.endpoint, credentials, options=options)
        else:
            self._channel = self._grpc.aio.insecure_channel(self.endpoint, options=options)
        stub = modules[6].AggregatedDiscoveryServiceStub(self._channel)
        outgoing: asyncio.Queue[Any] = asyncio.Queue(maxsize=16)

        async def requests() -> AsyncIterator[Any]:
            for type_url, names in self.resource_names.items():
                if type_url not in self.RESOURCE_TYPES:
                    continue
                yield self._discovery.DiscoveryRequest(
                    node=modules[2].Node(id=self.node_id, cluster=self.cluster),
                    type_url=type_url,
                    resource_names=list(names),
                )
            while True:
                yield await outgoing.get()

        try:
            call = stub.StreamAggregatedResources(requests())
            async for response in call:
                try:
                    snapshot = self.validate_response(response)
                except XdsProtocolError as exc:
                    request = self.ack_request(response, error=str(exc))
                    await outgoing.put(request)
                    continue
                try:
                    if self.on_snapshot is not None:
                        result = self.on_snapshot(snapshot)
                        if result is not None:
                            await result
                except (OSError, ValueError) as exc:
                    # Keep the last accepted version and subscriptions in the NACK.
                    # A callback failure is a data-plane rejection, not a reason to
                    # replace the committed snapshot with un-applied resources.
                    request = self.ack_request(
                        response,
                        error=f"resource apply failed: {exc}",
                        version_info=self._last_version(snapshot.type_url),
                    )
                    await outgoing.put(request)
                    continue
                self.snapshots[snapshot.type_url] = snapshot
                request = self.ack_request(response)
                await outgoing.put(request)
        finally:
            if self._channel is not None:
                await self._channel.close()


def load_root_certificate(path: str | None) -> bytes | None:
    """Read a configured CA file for secure xDS transport."""

    if path is None:
        return None
    with Path(path).open("rb") as stream:
        data = stream.read(1_048_577)
    if not data or len(data) > 1_048_576:
        raise ValueError("xDS root certificate is empty or exceeds the size limit")
    return data
