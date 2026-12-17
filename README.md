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
| `workloads/{gocql,python,java,node}/` | Driver workloads covering every request shape the proxy must handle (`full`, `handshake`, `badcreds`), plus `failover`, a steady read loop that reports host up/down |
| `tools/cqldump.py` | Decodes a connection's byte streams (v3/v4 framing, v5 segments with CRC checks) into a golden summary |
| `tools/pcap2fixtures.py` | Splits a pcap into per-connection request/response byte fixtures |
| `scripts/capture.sh`, `capture-all.sh` | Capture driver traffic into `fixtures/` |
| `scripts/bench.sh` | cassandra-stress baseline; the same workload is later pointed at Envoy |
| `scripts/proxied.sh` | Proxied test harness: starts the proxy (the Envoy binary, or a socat stand-in) in front of the test bed and runs `passthrough`, `audit`, `stats`, `mirrored`, `bench` and `failover`, each compared with a direct connection |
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
