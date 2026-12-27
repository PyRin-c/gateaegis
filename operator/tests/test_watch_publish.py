"""Watch/ADS publication tests without invoking the GateAegis binary."""

from __future__ import annotations

import asyncio
import json
from argparse import Namespace
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1]))

from envoy.config.endpoint.v3 import endpoint_pb2

from gateaegis_operator.publish import EDS, run
from gateaegis_operator.xds import XdsSnapshot


SERVICE = "web.default.svc.cluster.local:8080"


def route_document() -> dict[str, object]:
    return {
        "apiVersion": "gateaegis.io/v1alpha1",
        "kind": "GateAegisHTTPRoute",
        "metadata": {"name": "test", "namespace": "default", "uid": "uid", "generation": 1},
        "parentRefs": [{"name": "public", "sectionName": "http"}],
        "hostnames": ["example.com"],
        "rules": [{
            "matches": [{"path": {"type": "PathPrefix", "value": "/api"}}],
            "backendRefs": [{"name": "web", "port": 8080}],
        }],
    }


def healthy_snapshot() -> XdsSnapshot:
    resource = endpoint_pb2.ClusterLoadAssignment(cluster_name=SERVICE)
    endpoint = resource.endpoints.add().lb_endpoints.add()
    endpoint.endpoint.address.socket_address.address = "192.0.2.1"
    endpoint.endpoint.address.socket_address.port_value = 8081
    return XdsSnapshot(EDS, "v1", "nonce-1", {SERVICE: resource})


class WatchPublishTests(unittest.IsolatedAsyncioTestCase):
    async def test_ads_unavailable_reconnect_and_route_withdrawal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            base = root / "base.toml"
            artifact = root / "route.json"
            output = root / "live.toml"
            binary = root / "gateaegis"
            tls_ca = root / "ca.pem"
            base.write_text(
                '[[listeners]]\nid = "edge"\nprotocol = "http"\nbind = "127.0.0.1:8080"\n',
                encoding="utf-8",
            )
            artifact.write_text(json.dumps(route_document()), encoding="utf-8")
            binary.write_bytes(b"mock binary")
            tls_ca.write_bytes(b"mock ca")

            published: list[bytes] = []

            def capture_publish(_binary: Path, _output: Path, data: bytes, *, bootstrap: bool) -> bool:
                self.assertFalse(bootstrap)
                published.append(data)
                return True

            instances: list[object] = []

            class FakeDynamicXdsClient:
                def __init__(self, *_args, **kwargs):
                    self.on_snapshot = kwargs["on_snapshot"]
                    instances.append(self)

                async def run(self) -> None:
                    if len(instances) == 1:
                        await self.on_snapshot(healthy_snapshot())
                    else:
                        # A mounted route disappearing while the ADS stream is reconnecting
                        # must publish an unavailable withdrawal on the next watch iteration.
                        artifact.unlink()

            sleeps = 0

            async def fake_sleep(_delay: float) -> None:
                nonlocal sleeps
                sleeps += 1
                if sleeps >= 2:
                    raise asyncio.CancelledError

            args = Namespace(
                base=base,
                artifact=artifact,
                output=output,
                binary=binary,
                namespace="default",
                gateway="public",
                section="http",
                listener="edge",
                allow_private=False,
                bootstrap=False,
                watch=False,
                ads="127.0.0.1:19000",
                node_id="operator-test",
                tls_ca=tls_ca,
            )
            with (
                patch("gateaegis_operator.publish.DynamicXdsClient", FakeDynamicXdsClient),
                patch("gateaegis_operator.publish.publish", side_effect=capture_publish),
                patch("gateaegis_operator.publish.asyncio.sleep", side_effect=fake_sleep),
            ):
                with self.assertRaises(asyncio.CancelledError):
                    await run(args)

            self.assertEqual(len(instances), 2, "the ADS stream must reconnect after disconnect")
            self.assertGreaterEqual(len(published), 3)
            self.assertIn(b"status=503", published[0], "initial route must be unavailable")
            self.assertIn(b"192.0.2.1:8081", published[1], "accepted ADS EDS must publish endpoints")
            self.assertIn(b"status=404", published[-1], "deleted route must withdraw to fallback")
            self.assertNotIn(b"192.0.2.1:8081", published[-1])
            self.assertFalse(artifact.exists())


if __name__ == "__main__":
    unittest.main()
