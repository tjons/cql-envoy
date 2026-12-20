# Plan: CQL (Cassandra Native Protocol) Proxy for Envoy

Status: **draft v6 (2026-12-17). Priorities reset by the owner: first get
(1) proxying, (2) observability and (3) transparent mTLS working.
Query-level authorization (R2, §4.2, §4.3, §5) is suspended; its libraries
(`analyzer/`, `authz/`, `schema/`) are parked as they stand and are not wired
into the filter. Target is Cassandra 5.0 and later only. Architecture: a
bespoke inline filter in front of `tcp_proxy` (§3). Mirrored mode is
address-per-node (§4.4). The pass-through filter builds and passes its tests
on the build VM; topology rewriting is being wired in (§7).**

> Several claims below come from memory of the Envoy and Cassandra codebases,
> driver behavior, and the CQL specs (`native_protocol_v4.spec`,
> `native_protocol_v5.spec`). Items marked **[verify]** must be checked before
> design decisions rest on them.

---

## 1. Requirements and constraints

| # | Requirement | What it means for the design |
|---|---|---|
| R1 | **Observability**: protocol stats, latency, errors, per-request access logs | Every request is decoded and matched to its response |
| R2 | **(Suspended 2026-12-17)** **Access management** at **keyspace + table + partition-key** granularity | Envoy parses statements and refuses individual requests with a CQL error. It **adds to** Cassandra's role grants and never replaces them. |
| R3 | **Traffic management**: clients configure **one VIP** as the contact point, and service discovery decides which nodes are reachable | Envoy rewrites the topology drivers see (§4.5) |
| R4 | **Existing username/password drivers keep working unmodified** | The auth handshake passes through, whatever the authenticator |
| R5 | **Cassandra role permissions and audit are kept** | Every upstream connection authenticates **as the client's own role**. No shared service account for client traffic. |
| R6 | **No change in experience or performance** compared with a driver connected directly | Keep driver-side token awareness, per-host pools, retries and speculative execution. A strict latency budget for the proxy hop (§6.1). |
| C1 | **Cassandra nodes are not touched**: no plugins, config or truststore changes | Rules out Cassandra-side auth plugins and transparent-source-IP tricks |
| C2 | **No SPIRE assumed**, only the SPIFFE framework (X.509 SVIDs, trust domains, trust bundles) | Rules out the SPIRE Delegated Identity API |
| D1 | **Transparent mTLS is in scope** (2026-12-17): Envoy-originated mTLS upstream, and mTLS on both hops, with the password still passing through. Identity delegation stays deferred (§4.7) | mTLS clients keep sending username/password until it's built (§4.7) |

**Audit identity.** Cassandra's audit log records the **authenticated role**
(`user:`) for each event, along with source and destination addresses. Every
upstream connection authenticates as the client (R5), so the audit log shows the
right role through the proxy. The source address will be Envoy's, which is
acceptable. With `MutualTlsAuthenticator`, the role is the one
`identity_to_role` maps the certificate to, which is why delegation (§4.7)
matters for mTLS. **Verified on Cassandra 5.0.9 (test bed):** the
`FileAuditLogger` format is
`user:<role>|host:<node>|source:<client ip>|port:…|timestamp:…|type:…|category:…|ks:…|scope:…|operation:<cql>`.

---

## 2. Protocol background

| Area | Detail |
|---|---|
| Frame header (v3/v4) | 9 bytes: `version` (top bit 0 = request, 1 = response), `flags`, `stream` (int16), `opcode`, `length` (int32). Decline protocol versions below v3; forward DSE version probes (§3). |
| v5 framing | Messages travel inside CRC-protected **segments** (6-byte header uncompressed, 8-byte LZ4; payload at most 0x1FFFF bytes). Header CRC24 (init 0x875060, poly 0x1974F0B) and payload CRC32 (IEEE, seeded with `FA 2D 55 CA`), all little-endian. **Verified with fixtures:** both directions switch right after the server's READY or AUTHENTICATE reply to STARTUP, so AUTH_RESPONSE is already segment-framed. |
| Handshake | `STARTUP` → `READY`, or `AUTHENTICATE` → `AUTH_RESPONSE`/`AUTH_CHALLENGE`… → `AUTH_SUCCESS`. PasswordAuthenticator uses one PLAIN token. |
| Multiplexing | Up to 32k stream IDs in flight, out-of-order responses, negative IDs for EVENTs |
| Compression | Negotiated in STARTUP. Envoy must read bodies for authz, so v1 removes compression from negotiation, and LZ4 comes later (§6.1 says why it matters). |
| Prepared statements | The ID is an MD5 of query + keyspace and belongs to a **node** (`UNPREPARED` otherwise). The PREPARED result carries `pk_indexes` and bind types. |
| Topology | Drivers read `system.local` / `system.peers(_v2)` and connect to every node listed. `peers_v2` carries `native_port`, which allows **ports per node on one IP**. **Driver matrix (2026-12-17):** gocql v2.2.0, Python 3.30.1 and Java 4.19.4 read `peers_v2` and dial `native_port`; observed on the wire with test-bed nodes on ports 9042/9043/9044 (`docs/native-port-syn-traces/`, `testbed/docker-compose.ports.yml`). **Node.js `cassandra-driver` 4.10.0 does not:** it reads only legacy `system.peers`, dials every peer on the one configured port, and has no protocol v5 or compression, so it cannot use mirrored mode as designed. gocql and Java also read legacy `system.peers` alongside `peers_v2`, so both tables must be rewritten and filtered alike. Still untested: all nodes on one IP with different ports, which needs the proxy. |
| Observed in fixtures | Cassandra 5.0 `SUPPORTED`: `PROTOCOL_VERSIONS=3/v3,4/v4,5/v5,6/v6-beta`, `COMPRESSION=snappy,lz4`. With version 0, gocql negotiates straight to v5. Cassandra attaches a **warning to every PREPARE made under `USE <keyspace>`**, so warning-flag parsing is a hot-path concern. Batch-size warnings only fire for multi-partition batches. |

---

## 3. Architecture decision: a bespoke filter in front of `tcp_proxy`

**Decided 2026-12-16** from a source-reading spike against envoyproxy/envoy
`3509bdc5` (`docs/generic-proxy-spike.md`). Nothing was built or measured.

The proxy is a non-terminal `Network::Filter` (read and write) placed in front
of `envoy.filters.network.tcp_proxy`, the same shape as `postgres_proxy`.
`tcp_proxy` (stable) supplies the bound 1:1 upstream connection, the cluster
per filter chain (so per destination port), and flow control. The filter uses
the Envoy-independent libraries in this repo (`codec/`, and the topology
rewriter and statement analyzer to come).

`envoy.filters.network.generic_proxy` was rejected because:
1. **It has no server-push path.** Upstream frames whose stream ID has no
   pending request are logged and dropped, so CQL EVENT frames cannot reach the
   client.
2. **It has no pass-through path and no backpressure.** Every frame costs a
   per-request stream, filter chain and route match, and its watermark
   callbacks are empty. That rules out the header-only fast path (§4.1).
3. **It is alpha with a single owner**, and fixing 1 and 2 would mean carrying
   private patches to core Envoy, since nothing from this project goes
   upstream.

**First build (2026-12-17, `envoy/`, Envoy `3509bdc5`, 8-vCPU VM):** the
skeleton filter compiled and its tests passed on the first run: 47 unit tests
(fixture replays through the filter), 7 config tests, 16 pass-through
integration tests (v4 and v5 through `tcp_proxy`), and the 20-test
swallow-and-inject experiment. The contrib binary with the filter validates
`envoy/examples/envoy.yaml`.

**Proven by those tests, against Envoy's fake upstream:** a request can be
swallowed, a local `ERROR` injected on its stream, and the connection kept
open with the next request round-tripping, for v4 and v5; the injected reply
does not interleave with an in-flight server frame.

**Still open:**
- The same against a real Cassandra node and real drivers: the fake upstream
  does not check v5 segment CRCs after the filter re-segments a request.
- A local reply waits for the server's current frame to end, so it can be
  delayed behind a large result. The codec needs to report frame-end offsets.
- Flow control: local replies fill the downstream write buffer, which
  `tcp_proxy`'s watermarks do not cover; a client flooding rejected requests
  without reading is unbounded.
- Getting the upstream host for per-request access logs.
- Envoy's format, proto-format and clang-tidy checks have not been run.

**DSE version probes (decided 2026-12-17).** The Python and Java drivers open
with OPTIONS at DSE versions 0x42 then 0x41, each on a new connection, and rely
on Cassandra's `Protocol_error` (sent with a v5 header) to step down to v5. The
proxy **forwards these frames and Cassandra's reply untouched** instead of
answering itself, so negotiation behaves exactly as it does direct. The codec
supports this through its `onUnsupportedVersion` hook. Real protocol versions
below v3 are still declined.

---

## 4. Components

### 4.1 CQL codec library (shared, independent of Envoy)
- Decoder and **encoder** for v3/v4, then v5 segments.
- Typed parsers and serializers: query parameters (positional and named, unset),
  BATCH, RESULT metadata and rows (for rewriting topology), ERROR bodies by code.
- Zero-copy fast path: requests and responses that need no inspection or rewrite
  are forwarded **without decoding the body** (header-only), which matters for R6.
- Enforces `max_frame_size`; tolerates partial reads; fuzzed from day one.

### 4.2 CQL statement analyzer
- Hand-written lexer and parser for the DML/DDL subset. Produces the operation,
  keyspace, table and partition-key restrictions.
- Parse **once per PREPARE** and cache the result by prepared ID, so EXECUTE (the
  hot path) never parses CQL. Non-prepared QUERY strings use an LRU of parse
  results.
- Unparseable statements are denied only on tables that have partition-key
  policies (fail closed there); everywhere else they are allowed (Cassandra
  enforces grants).

### 4.3 Schema cache
- Partition-key columns and types, needed to authorize non-prepared QUERYs.
- **Passive by default:** learned from drivers' own `system_schema` queries and
  their results, which every driver runs at startup and on `SCHEMA_CHANGE`.
- **Optional active mode:** a dedicated low-privilege Envoy role with `SELECT` on
  `system_schema` only, used just for metadata. This is a role created through
  CQL, not a change on the nodes, so it fits C1.
- Not needed for EXECUTE, which gets its types from PREPARED metadata.

### 4.4 Topology and session modes

Every mode uses **bound connections**: each downstream connection is paired 1:1
with one upstream connection, and the auth handshake passes through unchanged.
Envoy keeps no credentials. Any authenticator works. `USE`, prepared statements
and `REGISTER` behave exactly as they do with a direct connection.

**Mirrored mode (default): keeps driver behavior and performance (R6)**
- The VIP exposes a **contact port** (for example 9042) plus **one port per
  Cassandra node** (for example 19001…190NN).
- Envoy rewrites `system.peers_v2` (and `system.local`) so every node the driver
  sees is advertised as **`VIP:<that node's port>`**, with its **real tokens,
  host_id, DC and rack**.
- The driver stays fully token-aware and DC-aware. It keeps its own pool per host,
  its retries to the next host, speculative execution, and host up/down tracking.
  It just reaches every host through Envoy.
- Each driver connection is authenticated by the driver itself, so routing to the
  owning replica costs **no credential replay**. This replaces draft v3's
  "fan-out mode" and its plaintext-password risk.
- Envoy routes a node port → that specific node (per-node clusters, or one cluster
  with subset LB on a `host_id` metadata key). The control plane generates this
  from service discovery.
- **Service discovery decides who is visible:** peer rows for nodes not in the
  EDS set are removed, so the driver never learns about hosts Envoy can't reach.
- The port mapping (host_id → port) comes from **EDS endpoint metadata**, set by
  the control plane. It must be stable for the life of a node and identical across
  every Envoy replica behind the VIP.
- **Contact point vs. `system.local` (observed for Python 3.30.1 and Java
  4.19.4; also gocql v2.2.0 and Node 4.10.0, `fixtures/*-contact-alias`):** all
  four drivers keep the **contact address** as the endpoint of whichever node the
  control connection reached, ignore that node's address in `system.local`, and
  open that node's pool connections to the contact address too. No duplicate
  host appears. **Open problem for mirrored mode (inferred, not tested):** with
  contact point `VIP:9042`, that node's pool goes to `VIP:9042`, and if the
  contact port balances across nodes the pool can land on a different node than
  the token map assumes. Options: make the contact port sticky to one node per
  client, or have clients list per-node ports as contact points.
- EVENT addresses are matched against the `native_address:native_port` read from
  `peers_v2` (driver source, both drivers), so events must be rewritten to the
  same `VIP:<node port>` values.

**gocql cannot use port-per-node on one IP (found 2026-12-17).** gocql v2.2.0's
host-selection policies identify a host by connect IP alone, ignoring the port
(`HostInfo.Equal`, `host_source.go:204`; `cowHostList.add`/`remove`,
`policies.go:69-121`). With three nodes advertised as one IP on three ports,
round-robin, DC-aware and (by reading) token-aware policies hold **one** host,
and a single `HostDown` empties the list. Reproduced against the v2.2.0 module
with `docs/gocql-single-ip-check/`. So for gocql, mirrored mode as described
above does not preserve token awareness or failover. The Node driver has the
same need for a different reason (it has no per-node port at all).

**Decided 2026-12-17: mirrored mode is address-per-node.** Each Cassandra node
is advertised as **its own VIP address on one shared port** (for example
10.0.0.11:9042, 10.0.0.12:9042, ...), plus one contact address that clients
configure. This replaces "one VIP, one port per node" as the default and
supersedes the port-per-node wording earlier in this section and in §4.5.
- Every driver tested keys hosts by address, so gocql, Python, Java and Node
  all keep their own host lists, pools and failover. The legacy `system.peers`
  table can carry an address, so Node works without `peers_v2`.
- Cost: the proxy tier needs one routable address per Cassandra node, and the
  mapping host_id → address must be stable and identical on every Envoy
  replica. Question 2 in §9 becomes "can the network provide these addresses".
- The node map is host_id → (address, port). Port-per-node on one address
  remains expressible with the same map, for Python- and Java-only fleets, but
  it is not the default and gocql and Node must not be pointed at it.
- The contact address must not equal any node's advertised address and port
  unless it always routes to that node (Java drops such a peer).

**First end-to-end run (2026-12-17, build VM, real filter, real drivers;
`bench/results/2026-12-17-vm-e2e/`).**
- **Pass-through filter:** all 31 driver cases (gocql, Python, Java, Node; every
  protocol version and compression each supports) behave the same direct and
  through the proxy. Cassandra's audit log shows the client's role with the
  proxy as source. 241 stats checks pass.
- **Mirrored, address-per-node:** every driver logged in only through the
  proxy (0 logins around it) and believes its hosts are the proxy's addresses.
  The same 31 cases, the audit check and the stats checks pass in this mode.
- **Contact-address behaviour confirmed for all four drivers:** each treats the
  contact address as the node its control connection reached, never dials that
  node's own advertised address, and opens that node's pool to the contact
  address. With round-robin on the contact address, one client's contact
  connections reached two or three different nodes. **Fix being added: route
  the contact address by a consistent hash of the client's source address**, so
  all of one client's contact connections reach one node.
- **Failover (node killed for 30 s, 2 repetitions):** Java, Python and Node
  mark the node down and up as fast through the proxy as direct. All four
  drivers stop sending the dead node requests within about 0.2 s either way,
  with at most one failed request. **gocql marks the node down after about
  20 s in mirrored mode against 0.3 s direct**, because it waits for
  Cassandra's DOWN event (§4.5); it lost no requests in that window.
- **Benchmark: not valid yet.** The binary was Bazel's default unoptimised
  build, so the measured +0.6 to +1.1 ms at p50 says nothing about the §6.1
  budget. To be repeated with an optimised build.

**Decisions after the first end-to-end run (2026-12-18).**
- **All environments.** The proxy must work on Kubernetes and on plain VMs
  alike. Nothing in the filter may assume a platform: per-node addresses,
  certificates and the node map come only through standard Envoy configuration
  and discovery (static config, file-based or gRPC xDS and SDS).
- **Node map from service discovery is wanted now**, from the cluster's
  endpoints and their metadata as Envoy knows them, with `static_nodes` kept.
- **gocql's 20 s mark-down is not acceptable.** Goal: gocql marks a dead node
  down about as fast through the proxy as direct. Two levers are being worked
  on: a per-connection rewrite of the `peer` column for gocql, so its own
  connect-failure detection matches; and the proxy sending a DOWN event to
  registered connections when it sees a node become unreachable.

**Collapsed mode (optional): for clients without `peers_v2` or that can only reach
one port**
- Envoy presents a single node (VIP:9042, full token ring, empty peers). It
  spreads connections across nodes with its own LB.
- Costs: no token awareness (an extra coordinator hop), and the driver sees one
  "host", so it can't retry or speculate on another host. **This degrades the
  driver's behavior and is not the default.**

### 4.5 Topology rewriting details

Implemented in `topology/` and tested against every fixture stream; see
`topology/README.md` for the API and the reasoning behind each choice.

- Rewrite rows of `system.local`, `system.peers` and `system.peers_v2`:
  `rpc_address`/`native_address` → the node's advertised address,
  `native_port` → its advertised port (`peers_v2` only), and drop rows not in
  EDS. Keep tokens, host_id, DC, rack,
  schema_version and release_version unchanged.
- **`peer` is not rewritten.** Java sends it back in `WHERE peer = ...` lookups
  and gocql keys its host map on it. The cost: clients can still see the nodes'
  internode addresses.
- **`system.local` carries this node's advertised endpoint**, not the contact
  endpoint.
  Drivers ignore it for connecting, but Java matches events against it.
- **The contact port must not equal any node's port** unless it always routes to
  that node: Java drops a peer whose rewritten address and port equal its
  control endpoint.
- Queries are matched by a cheap classifier on QUERY/PREPARE, and the result's
  own keyspace and table metadata decide, so unqualified names after
  `USE system` work. Prepared statements are tracked across connections, since
  drivers prepare on one pool connection and execute on another.
- Rewrite the addresses in EVENT payloads (`TOPOLOGY_CHANGE` /
  `STATUS_CHANGE`) to the same `VIP:<node port>` values. Drop events for nodes
  not in EDS, and for addresses not yet known: a driver then learns of a brand
  new node only at its next full refresh, unless EDS supplies the nodes' real
  addresses up front.
- **gocql and events (confirmed against v2.2.0 source, 2026-12-17):** gocql
  matches `UP`/`DOWN` by IP only against `broadcast_address` (local row) or
  `peer` (peers rows), never by native address and port; an unmatched `DOWN`
  is ignored. `NEW_NODE`/`REMOVED_NODE`/`MOVED_NODE` only trigger a ring
  refresh, so their address does not matter. gocql therefore needs original
  event addresses (`EventAddressMode::KeepOriginal`). STARTUP `DRIVER_NAME` is
  only a hint for choosing this: it is derived from Go build info, changes for
  forks, and is client-controlled, so there must be a config override. gocql
  has no periodic ring refresh. See §4.4 for the larger gocql problem.
- **Legacy-only clients:** gocql and Java read `system.peers` routinely, so the
  signal for "cannot use mirrored mode" is a client that reads `peers` and never
  `peers_v2` (the Node driver). Those need collapsed mode, or a client-side
  address translator (untested).
- **Not rewritten:** `SELECT JSON`, aliased or computed address columns, and
  other address-exposing tables such as `system_views.gossip_info`. The rewrite
  is for routing, not a security boundary.
- Every other result passes through without decoding.

### 4.6 Upstream discovery and health
- Nodes come from EDS, k8s or DNS. The control plane derives per-node routes and
  ports.
- Active health checks (a CQL `OPTIONS` checker could be a small extension) and
  outlier detection. Unhealthy nodes are marked down by rewriting a
  `STATUS_CHANGE` event, or by refusing that node's port, so the driver's own
  failover takes over.
- No retries inside Envoy. Driver retry and speculative-execution policies keep
  working as they do today (mirrored mode).

### 4.7 Identity

**Username/password clients:** bound passthrough. Envoy reads the username from
the PLAIN token for its own policy and logs, and **trusts it only after upstream
`AUTH_SUCCESS`**. Passwords are never logged or kept.

**Transparent mTLS (scope decided 2026-12-17).** Both of these must work, and
neither changes how Cassandra authenticates: the client's username and
password still pass through, so Cassandra sees the real role (R5).

1. **Envoy adds mTLS upstream.** Applications connect to Envoy unchanged
   (plaintext or TLS). Envoy originates mTLS to Cassandra with its own
   certificate.
2. **mTLS on both hops.** Clients use mTLS to Envoy with their own
   certificate; Envoy uses mTLS to Cassandra with its certificate. Envoy knows
   the client's SPIFFE ID and puts it in access logs and stats.

Both are Envoy transport-socket configuration around the filter (downstream
`DownstreamTlsContext`, upstream `UpstreamTlsContext` on each node cluster),
plus testing. The filter sees plaintext either way. To build and prove:
- A TLS variant of the test bed: a test CA, node certificates, client
  certificates with SPIFFE URI SANs, `client_encryption_options` with
  `require_client_auth`, PasswordAuthenticator kept. (C1 is about production
  nodes; the test bed has to be configured for TLS to test against.)
- Driver workloads with TLS options, direct and through the proxy.
- Example Envoy configs for both modes, and harness scenarios for them.
- Upstream certificate validation per node under address-per-node (SANs of the
  real nodes, not of the advertised addresses).
- The peer SPIFFE ID in access logs (`%CQL_ROLE%` next to the peer identity).

**Not in scope: identity delegation.** Having Cassandra authenticate the
client's certificate identity through Envoy (so the client sends no password)
needs Envoy to mint per-connection certificates from an intermediate CA of the
trust domain. That stays deferred.

**Which Cassandra authenticators work behind a TLS-originating Envoy (tested on
5.0.9, 2026-12-17):**
- `PasswordAuthenticator`: works. The client's role reaches Cassandra and the
  audit log (R5). **This is the only one that does.**
- `MutualTlsWithPasswordFallbackAuthenticator`: does **not** work. It falls
  back to passwords only on plaintext connections. With Envoy presenting its
  certificate, every login either fails (Envoy's identity not mapped) or
  becomes Envoy's mapped role whatever password the client sent.
- `MutualTlsAuthenticator`: by the same logic every connection would be
  Envoy's role. Not run.

**What the nodes need (C1):** when nodes require client certificates, they must
trust the CA that issued Envoy's client certificate. That is truststore
content, not a plugin or config change, but it is a dependency on the nodes.

**Proven locally with stock Envoy and no `cql_proxy` (TLS sits around the
filter):** both modes pass the harness's `tls` scenario with all four drivers,
including the refusals (client without or with an untrusted certificate, Envoy
without or with an untrusted certificate, a node presenting another node's
certificate). Still to run on the VM with the filter in the chain.

Details that matter for deployment:
- Envoy's downstream certificate needs a SAN for the contact address and every
  advertised node address, because drivers verify the address they dial.
- Node certificates are validated per endpoint (exact SAN per node), so the
  contact cluster cannot be satisfied by "some node's" certificate.
- In `both` mode `tcp_proxy` should connect upstream only after the client's
  TLS handshake, or refused clients still cause an authenticated Envoy-to-node
  connection. Whether the filter copes with the upstream not existing yet when
  it first reads is untested.

---

## 5. Access management design (Envoy layer)

### 5.1 Policy model (sketch)
```yaml
authorization:
  default_action: ALLOW            # Cassandra enforces keyspace/table grants; Envoy adds constraints
  policies:
    orders-tenant-acme:
      principals:
        - cql_role: { exact: "orders_svc" }                                  # after AUTH_SUCCESS
        - authenticated: { principal_name: { exact: "spiffe://prod/ns/orders/sa/orders" } }
      constraints:
        - keyspace: orders
          table: line_items
          operations: [SELECT, INSERT, UPDATE, DELETE]
          partition_key:
            tenant_id: { exact: "acme" }
          require_partition_key: true
```
- Implementation option: the unified matcher API with CQL data inputs
  (`keyspace`, `table`, `operation`, `partition_key.<col>`, `cql_role`,
  `principal`). ext_authz later, as an opt-in, since it adds latency.
- A denied request returns `ERROR 0x2100 Unauthorized` on that stream, and the
  connection stays open.
- **Cost model:** requests for tables with no partition-key policy pay one hash
  lookup on (keyspace, table, operation), which is already known from the cached
  prepared analysis. Only constrained tables decode bound values.

### 5.2 Getting partition keys
| Request | Where the key comes from |
|---|---|
| EXECUTE | Positions from the **parsed statement** cached at PREPARE; PREPARED metadata (`pk_indexes`, bind specs) supplies only which columns form the key and their types |
| QUERY with literals | Cached parse result plus schema-cache types |
| QUERY with bound values | Positions from the parse, types from the schema cache |
| BATCH | Every statement. Deny the whole batch if any is denied. |
| `INSERT … JSON` | Key columns are read from the JSON document, literal or bound, using Cassandra's name rules. Fails closed: a missing or null key, a possible duplicate member name, or anything that is not strict JSON counts as unrestricted. |

**Never check only the `pk_indexes` positions (found 2026-12-17).** Cassandra
reports one index per key column, the *last* marker for it. For
`WHERE tenant_id IN (?, ?)` it returns `[1]`, so binding `('evil', 'acme')`
would pass a check of position 1 while the query reads `evil`. The analyzer
(`analyzer/`) takes every position from the parse and checks all of them. A
PREPARED result with `pk_indexes` is also a passive schema-cache source.

Unknown prepared ID on a constrained table → `UNPREPARED`, and the driver
re-prepares through Envoy. Drivers already handle this, so it's invisible to
the client.

### 5.3 Pitfalls
`IN` lists (all values must be allowed); queries with no partition-key
restriction (scans, `ALLOW FILTERING`, SAI, `token()` ranges); comparing values
by type; the **LWT read leak** (a failed `IF` returns the current row); views and
indexes with different key layouts; never authorize by prepared ID alone.

Rules that follow from the analyzer work (`analyzer/README.md`):
- **Unknown target means deny.** If a statement is unparseable and its table
  could not be read (or a batch's targets are incomplete), deny it for any
  principal that has partition-key constraints, since a constrained table may
  be involved.
- **Key values written as expressions** (function calls, casts, arithmetic)
  count as not restricted.
- **Current keyspace** comes from the server's `Set_keyspace` result, not from
  the `USE` request, and from the v5 per-request keyspace flag.
- **Prepared cache** is per cluster, shared across connections, and overwritten
  on every PREPARED result, so a dropped and recreated table cannot be checked
  against a stale key.
- **Views and indexes** name a different table or key layout; the policy layer
  must map them to base tables or deny them.
- **LWT by a write-only principal is allowed (decided 2026-12-17, intentional).**
  A principal that may write a partition may run conditional writes
  (`IF NOT EXISTS`, `IF EXISTS`, `IF col = ...`) on it, even without read
  access. A failed condition returns the current values of the row, so this is
  a deliberate, limited read through a write permission: it is confined to
  partitions the principal may already write, and to the row the statement
  names. The partition-key constraint still applies in full. Policies that must
  not leak any existing data to writers should not grant write access to those
  partitions.

---

## 6. Observability and performance

### 6.1 Performance parity (R6)
A proxy hop can't be free. Parity means **meeting an explicit budget,
measured** against a direct driver connection on the same network:

| Metric | Budget (proposed, to be agreed) |
|---|---|
| Added p50 latency | ≤ 0.2 ms |
| Added p99 latency | ≤ 1 ms |
| Throughput per Envoy core | Record a baseline in P0; no regression after P3 |
| Driver failover time (node kill) | Same as direct ± 10% |
| Token-aware hit rate (mirrored) | Same as direct |

**First measurement (2026-12-18; optimised binary, build VM,
`bench/results/2026-12-18-vm-bench-opt/`).** cassandra-stress, protocol v4, 32
threads, 5 interleaved direct/proxied pairs per configuration. Added latency is
the median of pairs.

| Configuration | Op | Added p50 | Added p99 | Throughput vs direct |
|---|---|---|---|---|
| Envoy hop only (`tcp_proxy`) | read | +0.29 ms | +0.59 ms | -8.7% |
| | write | +0.17 ms | -0.21 ms | -8.1% |
| `cql_proxy`, pass-through | read | +0.29 ms | +0.62 ms | -10.5% |
| | write | +0.22 ms | -0.14 ms | -6.8% |
| `cql_proxy`, mirrored | read | +0.33 ms | +0.16 ms | -10.0% |
| | write | +0.22 ms | -1.14 ms | -7.0% |

- p99 is within the 1 ms budget everywhere. p50 is at or over the 0.2 ms budget
  in most cases, **including the bare hop**, so the overrun is the cost of an
  extra hop on this machine, not of the filter: the filter adds at most about
  0.05 ms over the bare hop, inside the noise (direct runs differ by 0.06 to
  0.3 ms at p50).
- Soft numbers: one 8-vCPU host runs three Cassandra nodes, the load generator
  and the proxy; the load is closed-loop; no real network. A valid test of the
  budget needs the proxy on its own cores, an open-loop load, and v5.
- The binary includes the observability work (request records, histograms),
  with no access logger configured.
- Not measured yet: v5, compression, TLS, and the request log switched on.

Design choices that serve the budget:
- Mirrored mode keeps token awareness (avoiding the coordinator hop, which costs
  more than the proxy hop).
- Header-only forwarding for anything not inspected; topology rewriting only on
  fingerprinted queries.
- CQL parsing happens on PREPARE (cold path), not EXECUTE (hot path).
- No per-request external calls by default.
- **Compression:** removing it in v1 raises bytes on the wire for workloads that
  benefit from LZ4. Measure it, and pull LZ4 support forward if the budget
  requires it.
- A benchmark harness runs in CI from P3 on (§8).

### 6.2 Observability
- **Stats:** connections, auth results, requests and responses by opcode, errors
  by code, authz allowed/denied with reason, `UNPREPARED` sent by Envoy, decoder
  errors, protocol versions, topology rewrites, EDS-filtered peers.
- **Per-keyspace/table stats:** opt-in with an allowlist (too many metric series
  otherwise).
- **Latency histograms:** per opcode and per operation, upstream vs. total, so
  proxy overhead is visible all the time.
- **Per-request access logs:** `%CQL_ROLE%`, `%CQL_OPERATION%`,
  `%CQL_KEYSPACE%`, `%CQL_TABLE%`, `%CQL_CONSISTENCY%`, `%CQL_ERROR_CODE%`,
  `%CQL_AUTHZ_DECISION%`, the upstream host and the peer SPIFFE ID. Never log
  bound values or passwords. Query text is opt-in and redactable.
- **Tracing:** a span per request.

---

## 7. Phased delivery

| Phase | Scope | Exit criteria |
|---|---|---|
| **P0: groundwork** ✅ | Dev env (`ci/run_envoy_docker.sh` on arm64; on the Asahi 16K-page kernel try `--define tcmalloc=disabled` if Envoy crashes); docker-compose test bed (Cassandra 5.0 multi-node, PasswordAuthenticator, audit log on); capture gocql, Python and Java driver pcaps; **baseline benchmarks for a direct connection** | Fixtures and baseline numbers committed |
| | **Progress (2026-12-03):** ✅ 3-node 5.0 test bed (auth, authz, audit). ✅ gocql fixtures for v3/v4/v5, negotiation, snappy, lz4 (v4 and v5) and bad credentials; all decode with `tools/cqldump.py`, v5 CRCs valid. ✅ Direct baseline (`bench/results/2026-12-03-direct.txt`). The upstream issue draft (`docs/upstream-issue-draft.md`) stays local and will not be posted. ✅ Python and Java 4.x driver fixtures (2026-12-16). ✅ generic_proxy spike (`docs/generic-proxy-spike.md`): bespoke filter recommended. ⏳ Envoy build env: Hetzner VM code in `infra/`, not yet applied. | |
| **P1: spikes** ✅ | (a) generic_proxy questions (§3); (b) a **driver compatibility matrix for mirrored mode** | Done 2026-12-16: bespoke filter (§3). gocql, Python and Java use `peers_v2` and `native_port`; Node and the gocql contact-point run are in progress. |
| **P2: codec** ✅ | §4.1: v3/v4 frames, **v5 segments**, header-only fast path, typed bodies, fuzzer (`codec/`) | Done 2026-12-16: every uncompressed fixture round-trips byte-for-byte; fuzzer clean. No compressor on the write side. |
| **P2b: libraries (local, no Envoy)** ✅ | Topology rewriter (§4.5) in `topology/`; statement analyzer (§4.2) and typed value comparison in `analyzer/` | Done 2026-12-17: fixture-driven tests pass under sanitizers; analyzer fuzzer clean |
| **P3a: filter skeleton** ✅ | Pass-through filter in `envoy/`: decode, per-connection state, stats, tests, local-error injection behind an experimental flag | Done 2026-12-17: builds and passes on the VM |
| **P3: mirrored proxy MVP** | The Envoy filter in `contrib/` (§3) on the build VM: contact port and per-node ports; bound passthrough through `tcp_proxy`; **v4 and v5**; topology and EVENT rewriting; EDS filtering; health checks; stats and access logs; benchmark harness in CI. Settles the contact-port problem (§4.4) and the open items in §3. | Unmodified username/password drivers pass the functional suite; **audit log shows the real roles**; Cassandra grants enforced; **§6.1 budget met** |
| **P3b: mirrored proxying** | Topology rewriting wired into the filter (address-per-node, static node map); end-to-end runs with gocql, Python, Java and Node on the test bed through `scripts/proxied.sh`; failover behaviour; audit log shows the real roles | Driver suites pass through the proxy; contact-address behaviour settled |
| **P3c: observability** | Per-request access logs, latency histograms (upstream vs. total), stats by opcode and error code, tracing spans (§6.2); first proxied benchmark against §6.1 | Fields and stats verified against workloads; budget measured |
| **P3d: transparent mTLS** | §4.7: TLS test bed, TLS driver workloads, example configs and harness scenarios for both modes, peer identity in access logs | Driver suites pass in both modes; audit log still shows the real roles |
| **Suspended: query-level authz** | Was P4 (keyspace/table/operation) and P5 (partition keys, schema cache). Libraries exist: `analyzer/`, `authz/`, `schema/`. The local-error injection they need is proven in the filter behind an experimental flag. | Resume on the owner's word |
| **P6: collapsed mode** | Single-node façade for legacy clients | Works for drivers without peers_v2 |
| **P7: breadth** | LZ4 on the write side (earlier if §6.1 needs it), ext_authz, tracing, per-table stats | As needed |
| **Deferred** | mTLS identity delegation (§4.7) | Needs the trust-domain CA decision |

Nothing from this project is posted upstream. The extension lives in a private
fork of `envoyproxy/envoy` under `contrib/`.

---

## 8. Testing
- Codec: fixtures fed one byte at a time, as whole frames and as many frames per
  buffer; edge cases; fuzzing.
- Analyzer: a table-driven CQL corpus (from Cassandra's CQL tests).
- Authz: a policy matrix over principals, operations, key shapes and request types.
- **Identity preservation:** audit-log role and permission checks through Envoy
  must match a direct connection, for each authenticator in use.
- **Driver behavior parity (mirrored mode):** token-aware routing hit rate, a
  host-down response to a node kill, speculative execution, retry-next-host,
  schema agreement after DDL, node add and remove through EDS, paging, LWT,
  counters, batches. Compare direct vs. proxied.
- **Performance:** a cassandra-stress / NoSQLBench workload direct vs. proxied,
  with the §6.1 metrics gated in CI.

---

## 9. Open questions
1. Is the §6.1 latency budget acceptable, or do you have tighter targets?
2. Can the network give the proxy tier one routable address per Cassandra node
   (plus the contact address)? Mirrored mode now depends on it (§4.4).
3. Which drivers and versions are in production? This decides whether collapsed
   mode (P6) is needed at all.
4. Partition-key policy values: static lists, or derived from identity (for
   example tenant from the SPIFFE path or role name)?
5. ~~Target servers~~ **Decided 2026-12-16: Cassandra 5.0 and later only.** No 4.x work.
6. ~~May a write-only principal run conditional (LWT) writes?~~ **Decided
   2026-12-17: yes, intentionally** (§5.3).
7. (Deferred with identity delegation, §4.7) Would the SPIFFE trust-domain operator issue Envoy a
   name-constrained intermediate CA?
