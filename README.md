# cql-envoy

Design, test bed and protocol fixtures for a CQL (Cassandra native protocol)
proxy for Envoy: observability, keyspace/table/partition-key access control,
and single-VIP traffic management. See [PLAN.md](PLAN.md).

The Envoy extension itself will live in a fork of `envoyproxy/envoy`
(`contrib/`). This repo holds everything around it.

## Layout

| Path | What |
|---|---|
| `testbed/` | docker-compose 3-node Cassandra 5.0 cluster: PasswordAuthenticator, CassandraAuthorizer, audit logging, test roles |
| `testbed/docker-compose.tls.yml`, `testbed/tls/gen-certs.sh`, `testbed/tls/publish-sds-secret.sh` | The TLS variant of the test bed, its test PKI, and the writer of Envoy SDS secret files (see [Transparent mTLS](#transparent-mtls)) |
| `workloads/{gocql,python,java,node}/` | Driver workloads covering every request shape the proxy must handle (`full`, `handshake`, `badcreds`), plus `failover`, a steady read loop that reports host up/down |
| `tools/cqldump.py` | Decodes a connection's byte streams (v3/v4 framing, v5 segments with CRC checks) into a golden summary |
| `tools/pcap2fixtures.py` | Splits a pcap into per-connection request/response byte fixtures |
| `scripts/capture.sh`, `capture-all.sh` | Capture driver traffic into `fixtures/` |
| `scripts/bench.sh` | cassandra-stress baseline; the same workload is later pointed at Envoy |
| `scripts/proxied.sh` | Proxied test harness: starts the proxy (the Envoy binary, or a socat stand-in) in front of the test bed and runs `passthrough`, `audit`, `stats`, `mirrored`, `bench`, `failover`, `tls` and `rotation`, each compared with a direct connection |
| `scripts/proxied/` | Its parts: `envoy.yaml.tmpl` + `gen-envoy-config.py` (the Envoy config), `cqlprobe.py` (a scripted CQL conversation with known frame counts), `cqlevents.py` (when Cassandra announces a node down or up), `rotprobe.py` (the probes of `rotation`), `report.py` (evaluates a run) |
| `fixtures/` | Captured fixtures: `connNN.{request,response}.bin`, `connNN.txt`, `manifest.json`, `capture.pcap` |
| `bench/results/` | Benchmark summaries |
| `bench/runs/` | Output of `scripts/proxied.sh`, one directory per run (not in git) |
| `docs/` | Dev environment notes, upstream issue draft |

## Quick start

```sh
# Cluster (nodes start one at a time; ~3-4 min)
docker compose -f testbed/docker-compose.yml up -d --wait cassandra1 cassandra2 cassandra3
docker compose -f testbed/docker-compose.yml run --rm init

# Run the workload directly
(cd workloads/gocql && go run . -proto 4)

# Regenerate all fixtures (needs tshark)
scripts/capture-all.sh

# Baseline benchmark
scripts/bench.sh direct

# Through the proxy (usage and settings: head of scripts/proxied.sh). The proxy is a
# container on the test bed network with a contact address (172.30.42.50) and one
# address per node (172.30.42.51-53), all on port 9042.
# On the build VM, with the contrib binary copied out of the build container:
#   envoy-build run 'cp -L bazel-bin/contrib/exe/envoy-static /build/envoy-contrib'
scripts/proxied.sh passthrough audit stats      # functional suite, audit roles, counters
scripts/proxied.sh bench                        # direct vs proxied against the PLAN 6.1 budget
scripts/proxied.sh failover mirrored            # node kill; which proxy addresses each driver used
# failover reads first where requests went and how many failed; "marked down" comes with
# the signal the driver acted on (its own connections, or Cassandra's DOWN event, which a
# listener on a surviving node times: scripts/proxied/cqlevents.py)
PROXY_LAYOUT=port scripts/proxied.sh mirrored   # one address, a port per node (Python and Java only)
CQL_FILTER=off scripts/proxied.sh bench         # same Envoy without cql_proxy: the cost of the hop alone
# Where that binary cannot run (the arm64 laptop): the same harness over plain
# TCP forwarders. A check of the harness, not of the proxy; stats and mirrored skip.
PROXY_KIND=socat scripts/proxied.sh passthrough audit bench failover
# Results: bench/runs/<UTC time>-<kind>/summary.txt, summary.json, <scenario>/result.{txt,json}

# Audit log: role + source per event
docker logs cqltb-cassandra1-1 2>&1 | grep FileAuditLogger | grep -v 'source:/127.0.0.1'

# Tear down
docker compose -f testbed/docker-compose.yml down
```

Test roles (`app_rw` / `app_rw_pw`, `app_ro` / `app_ro_pw`, `cassandra` /
`cassandra`) are test-only. Their credentials appear in captured fixtures.

## The contact address

Clients configure one contact address; each node also has an address of its
own (PLAN.md §4.4). Every driver takes the contact address for the address of
whichever node its control connection reached: it never dials that node's own
advertised address and opens that node's pool at the contact address instead.
So all connections of one client to the contact address have to reach the
same node.

`CONTACT_LB=source_ip` (the default of `scripts/proxied.sh`;
`gen-envoy-config.py --contact-lb source_ip`) does that in Envoy:
- `hash_policy: [{ source_ip: {} }]` on the contact listener's `tcp_proxy`;
- `lb_policy: MAGLEV` on the contact cluster (`RING_HASH` also honours the
  hash; round robin, least request and random ignore it);
- a TCP health check on that cluster (2 s, two failures) and
  `healthy_panic_threshold: 0`. A consistent hash keeps sending a client to
  its node whether or not the node is alive; only a host Envoy knows to be
  unhealthy leaves the table.

`CONTACT_LB=round_robin` is the previous behaviour and shows the problem.

Observed with stock Envoy 1.40.2 (`CQL_FILTER=off`; the API fields are the same
at the project's Envoy commit):
- Four drivers, four connections each to the contact address: every driver's
  connections on one node (gocql .12, Python .13, Java .11, Node .13). With
  `round_robin` every driver's were split over two nodes.
- 16 client addresses, four connections each: none split; 7, 5 and 4 clients
  per node.
- A client's contact node killed: its new contact connections failed for 5.6 s
  (until the health check took the node out), then went to another node.
  14.7 s after the node was started again they went back to the original one.
  Connections made in between stay where they are.

The `mirrored` scenario judges accordingly. With rewriting on it passes when
all logins went through the proxy, each client's contact connections reached
one node, the only per-node address the driver did not connect to is that
node's, and the host list (printed by all four workloads) is the contact
address plus the other nodes' addresses. It fails when one client's contact
connections reached several nodes, when anything went around the proxy, or
when another node's address is missing.

Limits:
- **Clients behind one address share a contact node.** A NAT gateway, or many
  pods behind one egress address, all land on the same node: it carries their
  control connections and their share of requests for that node. The other
  nodes are still reached at their own addresses, so only the contact node's
  load is uneven.
- **The contact node carries more than a plain node address would**: the
  control connection (events, topology and schema queries) and that client's
  pool for the node.
- **When the contact node dies the hash moves the client** to another node,
  and moves it back when the node returns, while connections made in between
  stay. In both transitions the client's contact connections are on two nodes
  for a while, the situation the hashing exists to avoid, and the node behind
  the contact address changes identity under the driver. What each driver
  makes of that has not been tested (it needs the filter); until the health
  check fires, new contact connections fail.
- The hash is per Envoy. Several Envoy replicas pick the same node for a
  client only if they have the same host list and health view (MAGLEV builds
  the same table from the same hosts).
- The health check is a TCP connect (and TLS handshake, when the cluster has
  TLS) to every node every 2 s from each Envoy.

## Transparent mTLS

PLAN.md §4.7. Two modes, both Envoy transport-socket configuration around the
filter chain (`cql_proxy` and `tcp_proxy` see plaintext), and neither changes
how Cassandra authenticates: the client's username and password pass through,
and Cassandra's audit log shows the client's role with the proxy as source.

| `TLS_MODE` | Client to Envoy | Envoy to Cassandra |
|---|---|---|
| `upstream` | plaintext, application unchanged | mutual TLS, Envoy's client certificate |
| `both` | mutual TLS, the client's own certificate; its SPIFFE ID is in the access log | mutual TLS, Envoy's client certificate |

Identity delegation (Cassandra authenticating the client's certificate through
Envoy) is not built.

```sh
# Test PKI: offline, into testbed/tls/certs/ (not in git; --force starts again)
testbed/tls/gen-certs.sh

# The TLS variant of the test bed. Recreates the containers, keeps the data;
# the plain "up" command of the quick start goes back.
docker compose -f testbed/docker-compose.yml -f testbed/docker-compose.tls.yml up -d --wait cassandra1 cassandra2 cassandra3
docker compose -f testbed/docker-compose.yml -f testbed/docker-compose.tls.yml run --rm init   # first start only

# The tls scenario, once per mode; the other scenarios take TLS_MODE too
TLS_MODE=upstream scripts/proxied.sh tls
TLS_MODE=both     scripts/proxied.sh tls
TLS_MODE=both     scripts/proxied.sh passthrough audit failover
# With a stock Envoy (no cql_proxy), which is enough to check the TLS configuration:
ENVOY_BIN=image ENVOY_IMAGE=envoyproxy/envoy:v1.40.2 CQL_FILTER=off TLS_MODE=both scripts/proxied.sh tls
```

**Test PKI** (`testbed/tls/gen-certs.sh`, its header lists every file). One
test CA, trust domain `cqltb.test`; plain X.509 with SPIFFE IDs as URI SANs, no
SPIRE. A server certificate per node (DNS, IP and URI SANs), Envoy's client
certificate (`spiffe://cqltb.test/ns/proxy/sa/envoy`) and server certificate
(an IP SAN for every proxy address), client certificates `orders`, `billing`
and `admin` (`spiffe://cqltb.test/ns/apps/sa/orders`, ...), and a second CA
that nothing trusts, with a client certificate and an Envoy certificate, for
the negative cases. PEM for Envoy, gocql, Python, Node and cqlsh; PKCS12
keystores and truststores for Cassandra, the Java driver and cassandra-stress.
The keys are test-only and are generated, not committed; `scripts/proxied.sh`
runs the script when something is missing.

**Test bed** (`testbed/docker-compose.tls.yml`). `client_encryption_options`
with `enabled: true`, `optional: false`, `require_client_auth: true`, PKCS12
stores; PasswordAuthenticator, the roles, the audit log, JMX (nodetool, the
healthcheck) and internode traffic are as in the plain test bed. TLS is
required, on the one port 9042:
- With `optional: true` the port takes TLS and plaintext, and a peer without a
  certificate can simply not use TLS, so "Cassandra refuses an Envoy without a
  certificate" could not be tested.
- A separate TLS port (`native_transport_port_ssl`) is marked deprecated in
  the 5.0 `cassandra.yaml`, and `system.peers_v2` has one `native_port` per
  node, so a driver connected over TLS would have no way to learn its peers'
  TLS port. Not tried.

What Cassandra 5.0.9 does, checked on this test bed and in the image's
`cassandra.yaml`:
- `require_client_auth` is `true` or `false`; `optional` (request a
  certificate but do not require one) is refused at startup as invalid yaml.
- A refused client certificate is not in Cassandra's log except as one
  `SSLException in client networking` warning through `NoSpamLogger` (rate
  limited), and never in the audit log: the audit log starts at login.
- With TLS 1.3 the node refuses a missing or untrusted client certificate
  after the handshake has completed on the client's side. Envoy then sees a
  normal connection that the node closes, with no failure reason.
- cqlsh checks the certificate chain (`validate`), not the host name.

**Driver workloads.** TLS is off unless a CA is given. gocql, Python and Node
take `--tls-ca`, `--tls-cert`, `--tls-key` (PEM), `--tls-server-name` and
`--tls-verify-host true|false`; Java takes `--tls-truststore`,
`--tls-keystore`, `--tls-store-pass` (PKCS12), `--tls-verify-host` and
`--tls-reverse-dns`. All four always verify the chain. What each verifies as
the name, by default the address of the connection, which is why Envoy's
server certificate needs an IP SAN for the contact address and for every
address a node is advertised at:

| Driver | Name checked | A fixed name for every connection |
|---|---|---|
| gocql v2.2.0 | the address dialed, per host | `tls.Config.ServerName` |
| Python 3.30.1 | the address of the connection | `ssl_options={"server_hostname": ...}` |
| Node 4.10.0 | the address of the connection | `sslOptions.servername` |
| Java 4.19.4 | the address, or by default (`allow-dns-reverse-lookup-san: true`) what reverse DNS answers for it | none in `DefaultSslEngineFactory` |

- A fixed name lets one DNS SAN cover every proxy address (the certificate has
  `cql-proxy.cqltb.test`), but it applies to every connection of the session,
  so it only works once every node is reached through the proxy (mirrored
  mode).
- Java with its default looks up the PTR record of each address first. On
  the test bed that is the proxy container's name for the contact address
  (verification fails) and nothing for the added per-node addresses
  (verification falls back to the address and passes). The workload turns the
  lookup off (`--tls-reverse-dns false`); a deployment either does the same or
  puts the PTR names in the certificate.
- A client whose certificate is not from a CA Envoy names in its
  CertificateRequest may send none: Go and Java do, so they report
  "certificate required" where Python and Node report "unknown ca".

**Envoy configuration** (`scripts/proxied/envoy.yaml.tmpl`, generated by
`gen-envoy-config.py --tls-mode`; static copies in
`envoy/examples/envoy-tls-upstream.yaml` and `envoy-tls-both.yaml`).
- Upstream: an `UpstreamTlsContext` per node with Envoy's client certificate,
  the test CA, and that node's SAN (`--node-sans`; default an IP SAN equal to
  the node's address). The contact cluster holds all three nodes, so the
  socket is chosen per endpoint with `transport_socket_matches` and endpoint
  metadata; the cluster's default socket accepts no certificate, so an
  endpoint without a match is refused instead of reached unverified.
  `tls_maximum_protocol_version: TLSv1_3`, because Envoy as a client stops at
  1.2 by default.
- Downstream (`both`): `DownstreamTlsContext` with
  `require_client_certificate`, the test CA and a URI SAN in the trust domain.
  The access log line has `peer_uri_san`, `peer_subject`, `tls_version`, and
  for the node `upstream_peer_uri_san`, `upstream_tls_version`,
  `upstream_failure`.
- `tcp_proxy` connects to Cassandra when a client connection is accepted,
  before the client's TLS handshake has finished: a client that Envoy then
  refuses has still cost a node one TLS connection from Envoy (nothing is
  sent on it). In `both` the generated config therefore sets
  `upstream_connect_mode: ON_DOWNSTREAM_TLS_HANDSHAKE` with
  `max_early_data_bytes: 0`. `UPSTREAM_CONNECT=immediate` leaves it out. This
  has only been run without `cql_proxy` in the chain.

**The `tls` scenario** (`TLS_MODE=upstream|both scripts/proxied.sh tls`), per
driver: the full workload direct over mutual TLS and through the proxy, step
by step the same; audit events of the proxied run carry the client's roles and
the proxy's address; the access log shows the client certificate's SPIFFE ID
(`both`, also with a second certificate) or none (`upstream`), and the
identity of the node each connection reached; a packet capture on the bridge
shows whether each leg starts with a CQL frame or a TLS ClientHello. Refused,
with the driver's own error in the result: a client with no certificate, with
one from another CA, without TLS, or that does not trust Envoy's CA (`both`);
Envoy with no client certificate or an untrusted one (by Cassandra); a node
presenting another node's certificate (by Envoy). The last three run against
a second Envoy at `TLS_FAULT_IP` whose upstream side is broken on purpose
(`gen-envoy-config.py --tls-fault`).

Things to know when reading its results:
- Without topology rewriting a driver learns the nodes' real addresses. In
  `both` it opens pools to them directly (its certificate is good there too).
  In `upstream` it tries them in plaintext, Cassandra refuses, and everything
  goes through the contact address.
- `TLS_MODE=upstream` without topology rewriting leaves a driver with one
  reachable host, the contact address. The Python workload then fails some
  runs with `INCOMPATIBLE_SCHEMA` or `ReadFailure` right after its DDL (it
  finishes in 2 s instead of 9): the Python driver's wait for schema agreement
  appears to skip hosts it holds to be down, which here is every other node.
  The other three drivers pass. `failover` in this combination is not a
  comparison either: the killed node is the only host the drivers can reach.
  Neither applies once the drivers reach every node through the proxy.
- When Envoy's connection to a node fails, the client's connection is closed
  before any reply. gocql and Java report that at once (`EOF`, `connection
  reset`, `AllNodesFailedException`). The Python and Node drivers report a
  reset at once but turn a clean close into their 10 s connect timeout (Node
  did so in every wrong-certificate case). The reason is in Envoy's access log
  (`flags: UF,URX` and `upstream_failure`), except for a certificate Cassandra
  refused under TLS 1.3 (see above), where it is only in Cassandra's log.

### Certificates from file-based SDS, and rotating them

`TLS_SECRETS=sds` makes the generated Envoy config take every certificate and
CA bundle from file-based SDS instead of files read once at startup, so a
renewal swaps the certificate without restarting Envoy. No SDS server: Envoy
watches one file per secret. `TLS_SECRETS=static`, the default, is unchanged.

```sh
TLS_MODE=upstream TLS_SECRETS=sds scripts/proxied.sh tls rotation
TLS_MODE=both     TLS_SECRETS=sds scripts/proxied.sh tls rotation
# a second generation of a certificate, and publishing it (what a deploy hook does)
testbed/tls/gen-certs.sh --issue envoy-client /tmp/new/client
testbed/tls/publish-sds-secret.sh <sds dir> envoy_client cert /tmp/new/client.crt /tmp/new/client.key
testbed/tls/publish-sds-secret.sh <sds dir> upstream_ca ca old-ca.pem new-ca.pem      # a CA bundle
```

**Wiring** (`envoy/examples/envoy-sds-upstream.yaml`, `envoy-sds-both.yaml`;
`gen-envoy-config.py --tls-secrets sds`).

| Secret (file `<name>.yaml` in the SDS directory) | Used by |
|---|---|
| `envoy_client` | `tls_certificate_sds_secret_configs` of every upstream transport socket: one secret for all nodes and clusters |
| `upstream_ca` | `validation_context_sds_secret_config` of the same sockets |
| `envoy_server` (`both`) | the listeners' `tls_certificate_sds_secret_configs` |
| `downstream_ca` (`both`) | the listeners' `validation_context_sds_secret_config` |

- Each `sds_config` is `path_config_source: { path: /sds/<name>.yaml }`, and
  each file holds one `Secret` resource with that name and the PEM inline.
- The per-node SAN check is kept with `combined_validation_context`: the CA
  comes from SDS, `default_validation_context` keeps
  `match_typed_subject_alt_names` (the node's IP SAN upstream, the trust
  domain's URI prefix downstream). The cluster's default socket still accepts
  no certificate. Both were run: a node with another node's certificate is
  still refused (`tls` scenario with `TLS_SECRETS=sds`).
- **`node` must have an id and a cluster.** Without them Envoy rejects the
  config: `node 'id' and 'cluster' are required`.
- **The secret files must exist when Envoy starts**, or it exits (`paths must
  refer to an existing path in the system`). An empty file is enough: Envoy
  then starts and reports LIVE, resets connections on sockets that have no
  secret yet (`..._context_secrets_not_ready`), and serves as soon as the
  files are filled, without a restart.
- Mount the SDS **directory** into Envoy's container. A single bind-mounted
  file is pinned to its inode and never shows a rename.

**Rotating.** Write the new secret file under another name in the same
directory and rename it over the old one (`publish-sds-secret.sh`; the same
steps as the certbot hook of the website deployment). Observed with Envoy
1.40.2:

| What is done to the secret file | What Envoy does |
|---|---|
| renamed into place | loads it; `/certs` shows the new serial a few milliseconds later (2 to 24 ms measured); `sds.<name>.update_success` and each socket factory's `ssl_context_update_by_sds` rise |
| rewritten in place (`cat new > file`) | nothing: the change is not noticed until the next rename |
| a directory swapped through a symbolic link (Kubernetes style) | nothing, unless `path_config_source` also has `watched_directory` for the directory that holds the link; with it, loaded |
| not YAML, or empty | `sds.<name>.update_failure` +1; the previous secret stays in use |
| key does not match the certificate, or the secret has another name | `sds.<name>.update_rejected` +1; the previous secret stays in use |
| deleted | nothing; the loaded secret stays in use |
| a certificate the peer does not trust | loaded like any other: Envoy cannot know. New connections fail, established ones carry on; the next good file repairs it |

A secret that names PEM files (`filename:`) instead of inlining them is also
reloaded by 1.40.2 when those files are renamed, but certificate and key are
two renames: `sds.<name>.key_rotation_failed` rose twice in between before the
pair matched. Inline PEM is one atomic file.

**The `rotation` scenario** (`TLS_SECRETS=sds scripts/proxied.sh rotation`),
under a steady read loop from every driver through the contact address:
- Envoy's client certificate is replaced by a second generation (same subject
  and SANs, new key and serial). A new upstream connection presents the new
  serial: seen by a test TLS server (`openssl s_server`) behind an extra
  listener that uses the same transport sockets, and Cassandra accepts a new
  connection made with it.
- In `both`, the server certificate likewise: a fresh client handshake sees
  the new serial.
- Client certificate from a CA the nodes do not trust; server certificate from
  a CA the clients do not trust; the files of the table above; an upstream CA
  bundle with a second CA added, then without the nodes' CA; in `both`, a
  client of a second CA before, while and after that CA is in the downstream
  bundle.
- Connections made before the first swap stay up throughout: no failed
  request in any driver, answers in every second, the driver's connection
  through the contact address never idle or down, and the access log shows
  those connections opened before the first swap and closed after the last.
- An Envoy started with no secret files, and with empty ones.

The contact cluster's health check (`CONTACT_LB=source_ip`) uses the same
secrets. With an upstream CA bundle that does not cover the nodes, every node
turns unhealthy within two checks, and after the good bundle is back the
contact address serves again only once the next check has passed (1.3 to 1.8 s
measured, with a 2 s interval), not at once. The same delay follows a start
with empty secret files. Established connections are not closed by a failing
health check.

Rotation never touches an established connection, in either direction: a TLS
session keeps the certificate it was made with. A certificate that must stop
being used (revoked, compromised) needs the connections closed as well; that
is not part of this.

### Cassandra's certificate authenticators behind the proxy

Both modes have Envoy present **its own** client certificate to Cassandra. That
is harmless with `PasswordAuthenticator`, which ignores certificates: the
`tls` and `audit` scenarios show every statement under the client's role. It
is not harmless with Cassandra's certificate authenticators. Observed on the
test bed (Cassandra 5.0.9, `CQLTB_AUTHENTICATOR=mtls-fallback`, Envoy 1.40.2
in `upstream` mode, cqlsh and the Python workload as clients):

| Authenticator, and what Envoy presents | A client logging in through Envoy as `app_rw` |
|---|---|
| `PasswordAuthenticator`, Envoy's certificate | is `app_rw`; a wrong password is refused |
| `MutualTlsWithPasswordFallbackAuthenticator`, Envoy's certificate, its identity not mapped to a role | is refused, whatever its password: `Certificate identity 'spiffe://cqltb.test/ns/proxy/sa/envoy' not authorized` |
| the same, after `ADD IDENTITY 'spiffe://cqltb.test/ns/proxy/sa/envoy' TO ROLE 'envoy_proxy'` | is `envoy_proxy` in the audit log and for permissions, **also with a wrong password** |
| `MutualTlsWithPasswordFallbackAuthenticator`, nodes with `require_client_auth: false` (they would ask for no certificate) | Cassandra does not start: `MutualTlsAuthenticator requires client_encryption_options.enabled to be true & client_encryption_options.require_client_auth to be true` |

So the fallback authenticator does not fall back when a certificate is
present: it authenticates the certificate and never looks at the password.
5.0.9 insists on `require_client_auth: true` for it and has no "certificate
optional" setting (`require_client_auth: optional` is refused as invalid
yaml), so every TLS connection carries a certificate and the password path is
only reachable on the plaintext side of `optional: true` (seen here: plaintext
logins directly at the nodes got their own roles). Behind an Envoy that
originates TLS, every client is therefore Envoy's role or nobody, and R5 is
lost. `MutualTlsAuthenticator` (certificate only) was not run; it has no
password path at all. Until identity delegation exists, **the authenticator
that keeps the client's role behind the proxy in either TLS mode is
`PasswordAuthenticator`**. PLAN.md §4.7 says
`MutualTlsWithPasswordFallbackAuthenticator` can be used as well; on 5.0.9 it
can only with a plaintext hop from Envoy to Cassandra.

To repeat it: `CQLTB_AUTHENTICATOR=mtls-fallback CQLTB_TLS=optional` in front
of the TLS `up` command (`optional` gives a plaintext port on which to create
the identity with a password login; `scripts/proxied.sh` does not run against
that variant, so start Envoy from a generated config by hand). The plain `up`
command puts everything back.
