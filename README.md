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
| `testbed/docker-compose.tls.yml`, `testbed/tls/gen-certs.sh` | The TLS variant of the test bed and its test PKI (see [Transparent mTLS](#transparent-mtls)) |
| `workloads/{gocql,python,java,node}/` | Driver workloads covering every request shape the proxy must handle (`full`, `handshake`, `badcreds`), plus `failover`, a steady read loop that reports host up/down |
| `tools/cqldump.py` | Decodes a connection's byte streams (v3/v4 framing, v5 segments with CRC checks) into a golden summary |
| `tools/pcap2fixtures.py` | Splits a pcap into per-connection request/response byte fixtures |
| `scripts/capture.sh`, `capture-all.sh` | Capture driver traffic into `fixtures/` |
| `scripts/bench.sh` | cassandra-stress baseline; the same workload is later pointed at Envoy |
| `scripts/proxied.sh` | Proxied test harness: starts the proxy (the Envoy binary, or a socat stand-in) in front of the test bed and runs `passthrough`, `audit`, `stats`, `mirrored`, `bench`, `failover` and `tls`, each compared with a direct connection |
| `scripts/proxied/` | Its parts: `envoy.yaml.tmpl` + `gen-envoy-config.py` (the Envoy config), `cqlprobe.py` (a scripted CQL conversation with known frame counts), `report.py` (evaluates a run) |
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
- When Envoy's connection to a node fails, the client's connection is closed
  before any reply. gocql and Java report that at once (`EOF`, `connection
  reset`, `AllNodesFailedException`). The Python and Node drivers report a
  reset at once but turn a clean close into their 10 s connect timeout (Node
  did so in every wrong-certificate case). The reason is in Envoy's access log
  (`flags: UF,URX` and `upstream_failure`), except for a certificate Cassandra
  refused under TLS 1.3 (see above), where it is only in Cassandra's log.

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
