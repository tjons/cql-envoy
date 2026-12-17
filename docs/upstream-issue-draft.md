# DRAFT: envoyproxy/envoy issue (not yet posted)

**Title:** New contrib extension: CQL (Cassandra native protocol) proxy

## Summary

Propose a contrib network extension that understands the Cassandra Query
Language native protocol (v3–v5). It would sit alongside `redis_proxy`,
`postgres_proxy`, `mysql_proxy` and `kafka`. Goals:

1. **Observability:** per-opcode request/response stats, CQL error codes,
   latency histograms, and per-request access logs (role, keyspace, table,
   operation, consistency).
2. **Access control at keyspace/table/partition-key level:** adds to
   Cassandra's role grants. Requests are denied with a CQL `Unauthorized` error
   on the offending stream, without closing the multiplexed connection.
3. **Single-VIP traffic management:** clients use one contact point. Envoy
   rewrites `system.local` / `system.peers_v2` so each node appears as a
   VIP:port routed through Envoy. Drivers keep token-aware routing, per-host
   pools, retries and speculative execution, and service discovery (EDS) decides
   which nodes are visible.

## Key design properties

- Each downstream connection is bound to one upstream connection, and the auth
  handshake passes through unchanged. Cassandra still authenticates the real
  client role, so Cassandra permissions and audit logging are kept, and Envoy
  holds no credentials.
- Prepared statements are analyzed at PREPARE time; EXECUTE stays on a cheap
  path. An unknown prepared ID gets `UNPREPARED`, so Envoy always knows the
  statement text behind an EXECUTE.
- No changes to Cassandra nodes or drivers.

## Implementation approach

- A CQL codec (v3/v4 framing, v5 segments), possibly as a `generic_proxy` codec.
  We'll evaluate generic_proxy first and fall back to a dedicated filter.
- Status `alpha`, security posture `requires_trusted_downstream_and_upstream`.
- PR sequence: (1) codec and bound proxy with topology rewriting, stats and access
  logs; (2) keyspace/table authz; (3) partition-key authz; (4) v5 compression
  and breadth.

## Asks

- A **sponsoring maintainer** and a second code owner.
- Guidance on generic_proxy versus a dedicated filter for a protocol with
  session-level handshake and topology semantics.

## Prior art

- `redis_proxy` / `envoy.clusters.redis` (a terminating L7 proxy with topology awareness)
- `postgres_proxy`, `mysql_proxy` (protocol decoding and metadata for RBAC)
- DataStax `cql-proxy` and `zdm-proxy` (Go, standalone)

<!-- TODO before posting: search existing issues/PRs for "cassandra" / "cql"
     and link them; add the test-bed/fixture repo link if public. -->
