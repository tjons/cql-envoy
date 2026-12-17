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
| `workloads/gocql/` | Go driver workload covering every request shape the proxy must handle |
| `tools/cqldump.py` | Decodes a connection's byte streams (v3/v4 framing, v5 segments with CRC checks) into a golden summary |
| `tools/pcap2fixtures.py` | Splits a pcap into per-connection request/response byte fixtures |
| `scripts/capture.sh`, `capture-all.sh` | Capture driver traffic into `fixtures/` |
| `scripts/bench.sh` | cassandra-stress baseline; the same workload is later pointed at Envoy |
| `fixtures/` | Captured fixtures: `connNN.{request,response}.bin`, `connNN.txt`, `manifest.json`, `capture.pcap` |
| `bench/results/` | Benchmark summaries |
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

# Audit log: role + source per event
docker logs cqltb-cassandra1-1 2>&1 | grep FileAuditLogger | grep -v 'source:/127.0.0.1'

# Tear down
docker compose -f testbed/docker-compose.yml down
```

Test roles (`app_rw` / `app_rw_pw`, `app_ro` / `app_ro_pw`, `cassandra` /
`cassandra`) are test-only. Their credentials appear in captured fixtures.
