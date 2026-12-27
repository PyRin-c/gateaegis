from __future__ import annotations

import asyncio
from pathlib import Path
import sys
import shutil
import subprocess
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parents[1]))

try:
    import grpc
    from envoy.config.endpoint.v3 import endpoint_pb2
    from envoy.service.discovery.v3 import ads_pb2_grpc, discovery_pb2
except ImportError:  # pragma: no cover - optional operator dependencies
    grpc = None
    endpoint_pb2 = None
    ads_pb2_grpc = None
    discovery_pb2 = None

from gateaegis_operator.xds import DynamicXdsClient


@unittest.skipUnless(grpc is not None, "install operator xDS dependencies for ADS integration test")
class AdsIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_ads_ack_occurs_after_callback(self):
        await self.check_ack(None)

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl to issue a temporary loopback certificate")
    async def test_ads_tls_with_local_ca(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            # Test fixture only. No network, persistent keys or system CA changes.
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                            "-nodes", "-keyout", "key.pem", "-out", "cert.pem", "-days", "1",
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1"],
                           cwd=temp, check=True, timeout=10, capture_output=True)
            await self.check_ack(((root / "key.pem").read_bytes(), (root / "cert.pem").read_bytes()))

    async def check_ack(self, credentials):
        endpoint_type = "type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment"

        class Server(ads_pb2_grpc.AggregatedDiscoveryServiceServicer):
            def __init__(self):
                self.first_request = None
                self.ack_request = None

            async def StreamAggregatedResources(self, request_iterator, context):
                self.first_request = await request_iterator.__anext__()
                response = discovery_pb2.DiscoveryResponse(
                    version_info="v1",
                    nonce="nonce-1",
                    type_url=endpoint_type,
                )
                response.resources.add().Pack(endpoint_pb2.ClusterLoadAssignment(cluster_name="backend.default.svc.cluster.local:8080"))
                yield response
                self.ack_request = await request_iterator.__anext__()

        server = grpc.aio.server()
        servicer = Server()
        ads_pb2_grpc.add_AggregatedDiscoveryServiceServicer_to_server(servicer, server)
        if credentials is None:
            port = server.add_insecure_port("127.0.0.1:0")
        else:
            port = server.add_secure_port("127.0.0.1:0", grpc.ssl_server_credentials([credentials]))
        await server.start()
        applied = []

        async def on_snapshot(snapshot):
            # The callback is deliberately observable: the client must await it
            # before putting an ACK on the request stream.
            await asyncio.sleep(0)
            applied.append(snapshot)

        try:
            client = DynamicXdsClient(
                f"127.0.0.1:{port}",
                node_id="test-node",
                root_cert=credentials[1] if credentials else None,
                resource_names={endpoint_type: ("backend.default.svc.cluster.local:8080",)},
                on_snapshot=on_snapshot,
            )
            await asyncio.wait_for(client.run(), 10)
        finally:
            await server.stop(0)
        self.assertEqual(len(applied), 1)
        self.assertEqual(tuple(applied[0].resources), ("backend.default.svc.cluster.local:8080",))
        self.assertIsNotNone(servicer.first_request)
        self.assertEqual(servicer.first_request.type_url, endpoint_type)
        self.assertIsNotNone(servicer.ack_request)
        self.assertEqual(servicer.ack_request.version_info, "v1")
        self.assertEqual(servicer.ack_request.response_nonce, "nonce-1")

    async def test_callback_failure_nacks_without_replacing_last_snapshot(self):
        endpoint_type = "type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment"

        class Server(ads_pb2_grpc.AggregatedDiscoveryServiceServicer):
            def __init__(self):
                self.nack_request = None

            @staticmethod
            def response(version, nonce):
                response = discovery_pb2.DiscoveryResponse(
                    version_info=version,
                    nonce=nonce,
                    type_url=endpoint_type,
                )
                response.resources.add().Pack(endpoint_pb2.ClusterLoadAssignment(cluster_name="backend"))
                return response

            async def StreamAggregatedResources(self, request_iterator, context):
                await request_iterator.__anext__()
                yield self.response("v1", "nonce-1")
                await request_iterator.__anext__()
                yield self.response("v2", "nonce-2")
                self.nack_request = await request_iterator.__anext__()

        server = grpc.aio.server()
        servicer = Server()
        ads_pb2_grpc.add_AggregatedDiscoveryServiceServicer_to_server(servicer, server)
        port = server.add_insecure_port("127.0.0.1:0")
        await server.start()
        calls = 0

        async def on_snapshot(snapshot):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise ValueError("mock gateaegis check failure")

        try:
            client = DynamicXdsClient(
                f"127.0.0.1:{port}",
                node_id="test-node",
                resource_names={endpoint_type: ("backend",)},
                on_snapshot=on_snapshot,
            )
            await asyncio.wait_for(client.run(), 10)
        finally:
            await server.stop(0)
        self.assertIsNotNone(servicer.nack_request)
        self.assertEqual(servicer.nack_request.error_detail.code, 3)
        self.assertEqual(servicer.nack_request.version_info, "v1")
        self.assertEqual(servicer.nack_request.response_nonce, "nonce-2")
        self.assertEqual(client.snapshots[endpoint_type].version_info, "v1")


if __name__ == "__main__":
    unittest.main()
