# Gateway API and xDS companion

The optional Python 3.11+ companion in [operator](../operator) translates
HTTPRoute resources and subscribes to dynamic xDS resources. The Rust proxy
has no Kubernetes or gRPC runtime dependency. See [publishing](gateway-publishing.md)
for the local validation and reload process.

## Gateway API reconciliation

The controller uses the official Kubernetes asynchronous client. Configure an
existing GatewayClass named `gateaegis` with controllerName
`gateaegis.io/gateway-controller` and an HTTP Gateway. It watches HTTPRoutes,
Services, Gateways and GatewayClasses, and performs a full resync after a
dependency change or watch timeout (30 seconds by default). Each list is
limited to 10,000 objects. Isolate deployments by namespace where possible.

The supported subset has one managed parent and one matching HTTP listener per
route, same-namespace core Service backends with TCP ports, positive weights,
exact DNS names, and Exact or element-wise PathPrefix paths. On a listener with
a hostname the route must specify that exact hostname. Specify `sectionName`
when there are multiple HTTP listeners. Wildcards, filters, method/header/query
matches, namespace selectors and cross-namespace backend references are outside
this subset. Other controllers' parents are excluded from translation and their
status entries are preserved.

Each successful reconcile writes an owned ConfigMap with a deterministic
`route.json`. Replacements and deletions check ownership and Kubernetes object
versions. Invalid updates and missing backends withdraw the previous artifact.
Status-only watch events are ignored. The HTTPRoute conditions describe artifact
publication. `Programmed=True` does not prove the data plane has reloaded the
file. A missing Service yields `Accepted=True` and `ResolvedRefs=False`. A
missing parent prevents publication.

## xDS ADS client

`DynamicXdsClient` uses official `xds-protos` and `grpcio` generated APIs for the v3
`AggregatedDiscoveryService.StreamAggregatedResources` stream. It subscribes to LDS/RDS/CDS/EDS
type URLs, validates bounded protobuf resources, uses `cluster_name` as the EDS
`ClusterLoadAssignment` key, and invokes the publish callback before ACKing. A valid callback
commits the snapshot and sends an ACK with `version_info` and `response_nonce`. Unsupported or
malformed resources are NACKed. If the callback raises `ValueError` or `OSError`, the previous
accepted version/subscriptions remain committed and the current response is NACKed.

The diagnostic `gateaegis-operator xds` command subscribes without applying
configuration. The [publisher](gateway-publishing.md) applies EDS and requires TLS.
Only a local mock may use plaintext through the diagnostic CLI. A response has
a maximum of 1,024 resources with 1 MiB per resource and a combined payload
limit of 4 MiB. The implementation is a subset of SotW ADS v3. Delta ADS,
general Envoy configuration translation, Gateway provisioning and Gateway API
conformance certification are outside its scope.

## Deployment

Install the official Gateway API standard CRDs first. Build the container from
`operator/Dockerfile` using `operator/` as the context and replace the example
development image in `deploy/deployment.yaml` with your published image digest.
Create the `gateaegis-system` namespace before installing the service account.
Run one controller. The example ClusterRole can update ConfigMaps across the
cluster. Scope its namespaced rules with RoleBindings and use `watch --namespace`
when deploying to a dedicated namespace. Retain read access to GatewayClasses.
Keep the publisher, its credentials and the proxy on the same node or pod.
The controller does not create a proxy or mount artifacts for you.

## Local tests

From the repository root, with the release or debug CLI already built, run:

```sh
cd operator
python -m pip install -r requirements.txt
GATEAEGIS_BIN="$PWD/../target/debug/gateaegis" python -B -m unittest discover -s tests -v
```

Tests use fake Kubernetes API responses, a local gRPC ADS server and a local
GateAegis process. No cluster credentials are required. Omitting `GATEAEGIS_BIN`
skips the live reload test.

For protocol details see the [Gateway API HTTPRoute reference](https://gateway-api.sigs.k8s.io/reference/api-types/httproute/),
[Kubernetes watch and resourceVersion](https://kubernetes.io/docs/reference/using-api/api-concepts/)
and [Envoy xDS protocol](https://www.envoyproxy.io/docs/envoy/latest/api-docs/xds_protocol).
