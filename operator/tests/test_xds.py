from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1]))

from gateaegis_operator.xds import DynamicXdsClient


class _Node:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class _Status:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class _Error:
    def __init__(self):
        self.code = 0
        self.message = ""

    def CopyFrom(self, value):
        self.code = value.code
        self.message = value.message


class _DiscoveryRequest:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)
        self.version_info = kwargs.get("version_info", "")
        self.error_detail = _Error()


class _Resource:
    def __init__(self):
        self.name = ""
        self.cluster_name = ""


class _Any:
    def __init__(self, resource_name: str):
        self.resource_name = resource_name

    def ByteSize(self):
        return 8

    def Unpack(self, message):
        if hasattr(message, "cluster_name"):
            message.cluster_name = self.resource_name
        message.name = self.resource_name
        return True


class _Response:
    def __init__(self, type_url, version_info, nonce, resources):
        self.type_url = type_url
        self.version_info = version_info
        self.nonce = nonce
        self.resources = resources


def fake_modules():
    class Module:
        pass

    cluster = Module()
    cluster.Cluster = _Resource
    base = Module()
    base.Node = _Node
    endpoint = Module()
    endpoint.ClusterLoadAssignment = _Resource
    listener = Module()
    listener.Listener = _Resource
    route = Module()
    route.RouteConfiguration = _Resource
    discovery = Module()
    discovery.DiscoveryRequest = _DiscoveryRequest
    status = Module()
    status.Status = _Status
    return (None, cluster, base, endpoint, listener, route, None, discovery, status)


class XdsProtocolTests(unittest.TestCase):
    def test_eds_uses_cluster_name_and_ack(self):
        type_url = "type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment"
        client = DynamicXdsClient("127.0.0.1:18000", node_id="node")
        response = _Response(type_url, "v1", "n1", [_Any("backend")])
        with patch("gateaegis_operator.xds._load_proto_dependencies", return_value=fake_modules()):
            request, snapshot = client.process_response(response)
        self.assertEqual(tuple(snapshot.resources), ("backend",))
        self.assertEqual(request.response_nonce, "n1")
        self.assertEqual(request.version_info, "v1")
        self.assertEqual(client.snapshots, {})  # commit occurs only after callback in run()

    def test_rejects_oversized_or_unsubscribed_resources(self):
        url = "type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment"
        client = DynamicXdsClient("localhost:18000", node_id="node", resource_names={url: ("web",)})
        with patch("gateaegis_operator.xds._load_proto_dependencies", return_value=fake_modules()):
            for items in ([_Any("web")] * 1025, [_Any("api")]):
                request, candidate = client.process_response(_Response(url, "v2", "n", items))
                self.assertIsNone(candidate)
                self.assertEqual(request.error_detail.code, 3)

    def test_nack_preserves_last_accepted_version(self):
        type_url = "type.googleapis.com/envoy.config.cluster.v3.Cluster"
        client = DynamicXdsClient("127.0.0.1:18000", node_id="node")
        good = _Response(type_url, "v1", "n1", [_Any("backend")])
        bad = _Response(type_url, "v2", "n2", [_Any("backend"), _Any("backend")])
        with patch("gateaegis_operator.xds._load_proto_dependencies", return_value=fake_modules()):
            _, snapshot = client.process_response(good)
            client.snapshots[type_url] = snapshot
            request, rejected = client.process_response(bad)
        self.assertIsNone(rejected)
        self.assertEqual(request.error_detail.code, 3)
        self.assertEqual(request.version_info, "v1")


if __name__ == "__main__":
    unittest.main()
