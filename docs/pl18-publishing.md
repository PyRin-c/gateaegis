# Publish an HTTPRoute to GateAegis

Run the optional Python 3.11+ companion from the `operator` directory or install
it with `python -m pip install .`. It needs read access to the route artifact,
a trusted base TOML and the GateAegis executable. The publisher alone owns the
output file and the local admin credentials. Give the controller no access to
those credentials. Use absolute paths, a private working directory, and a
single publisher per process.

## Bootstrap and follow a route

Mount the generated ConfigMap as an **optional volume** with a `route.json` key.
Mount the directory so Kubernetes can update it. A subPath mount will not track
updates. A missing or invalid artifact withdraws the managed routes in watch
mode. Volume projection and controller resync are asynchronous.

Example `/etc/gateaegis/base.toml` for a dedicated listener:

```toml
[[listeners]]
id = "edge"
protocol = "http"
bind = "0.0.0.0:8080"

[admin]
type = "loopback_token"
bind = "127.0.0.1:9081"
token_file = "/run/gateaegis/admin.token"
```

The base must have no includes, routes or upstreams. Start with an existing
artifact and an empty output path. Run these commands under a supervisor using
the same local admin endpoint and credentials:

```sh
set -- --binary /usr/local/bin/gateaegis --base /etc/gateaegis/base.toml \
  --artifact /mnt/route/route.json --output /run/gateaegis/live.toml \
  --namespace default --gateway public --section http --listener edge
python -m gateaegis_operator.publish "$@" --bootstrap
# Start the data plane as a separate supervised process.
gateaegis run --config /run/gateaegis/live.toml
# In the companion process with the same arguments:
python -m gateaegis_operator.publish "$@" --watch
```

The Service DNS form assumes `cluster.local`. Private addresses require
`--allow-private`. Only enable it with trusted route authors, restricted Service
and EDS writers, and egress policy for the intended backends. Multiple Service
weights use weighted round robin. One HTTPRoute owns the whole listener.
Exact hosts, Exact paths and element-wise PathPrefix paths are supported.
Unmatched traffic receives 404. There is no cross-route precedence resolution.

## Use EDS

Replace `--watch` with `--ads control.example.org:443 --tls-ca /etc/ads/ca.pem
--node-id edge-a`. For EDS-only deployments also supply `--ads control.example.org:443`
during bootstrap to start with unavailable backends until discovery succeeds. Each rule must use one Service. The subscription
name is `<service>.<namespace>.svc.cluster.local:<port>`. Only state-of-the-world
EDS is applied. Use one TCP locality, priority zero, concrete IP addresses and
positive endpoint weights. Each response must contain only the subscribed resource names. A resource outside this set causes a NACK for the whole response. An absent assignment or no healthy/unknown endpoints
yields 503. Unsupported responses are NACKed. The publisher retains accepted
endpoints across transport failures and retries with bounded backoff. An artifact
change cancels the old stream and starts a fresh subscription.

The companion checks the generated file with `gateaegis check`, replaces the
managed TOML in the same directory, and invokes `gateaegis reload`. On a failed
reload it attempts to restore and reload the previous file. Monitor both the
publisher and the proxy. Artifact status alone cannot confirm live traffic.
After a crash the first publication reissues the reload even when the file matches.

See the [controller guide](pl18-gateway-xds.md), [HTTPRoute specification](https://gateway-api.sigs.k8s.io/reference/spec/)
and [xDS protocol](https://www.envoyproxy.io/docs/envoy/latest/api-docs/xds_protocol).
