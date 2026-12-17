# cql_topology

Topology rewriter for mirrored mode (PLAN.md §4.4, §4.5): makes every Cassandra node appear
to drivers at the endpoint the proxy advertises for it (by default an address of its own on
one shared port) and hides nodes service discovery does not list.
C++20, standard library plus `inet_pton`/`inet_ntop`, no Envoy dependencies. Builds against
the codec sources in `../codec/src`.

## Build and test

```sh
make                 # build/libcql_topology.a, build/libcql_codec.a, build/topology_test
make test            # all tests, against ../fixtures
make test-asan       # same, with ASan + UBSan
make test-tsan       # same, with TSan (clang++ and its libc++; no libtsan for g++ here)
build/topology_test ../fixtures per_node_events     # one test (substring match)
```

`fixtures_*` tests replay every `connNN.request.bin` / `connNN.response.bin` pair under
`../fixtures` (v3, v4, v5; snappy and LZ4 bodies; v5 LZ4 segments) and print what was
rewritten per driver and version, plus every statement the classifier matched.

## Layout

| File | What |
|---|---|
| `src/cql_topology/address.h` | `IpAddress`, `HostId`, `Endpoint` |
| `src/cql_topology/classifier.h` | `classifyStatement`: is this QUERY/PREPARE string a read of `system.local`, `system.peers` or `system.peers_v2` |
| `src/cql_topology/state.h` | `TopologySnapshot` (configuration), `TopologyState` (shared by all connections) |
| `src/cql_topology/rewriter.h` | `rewriteRows`, `rewriteNodeEvent`, `Outcome` |
| `src/cql_topology/tracker.h` | `ConnectionTracker`: per-connection correlation and frame handling |

## API

```cpp
using namespace cql::topology;

// Control plane: the contact endpoint clients configure, and host_id -> advertised
// endpoint. Address-per-node: every node has an address of its own, all on one port.
// Optionally each node's real native endpoint (EDS has it), which lets events be rewritten
// before any peers row was seen.
TopologySnapshot::Nodes nodes;
NodeConfig node;
node.address = *IpAddress::parse("192.0.2.11");              // advertised address
node.port = 9042;                                            // advertised port
node.native = Endpoint{*IpAddress::parse("10.1.0.1"), 9042}; // optional
nodes[*HostId::parse("…")] = node;
auto snapshot = TopologySnapshot::make(*IpAddress::parse("192.0.2.10"), 9042, nodes, &error);
if (!snapshot->addressPerNode()) { /* warn: unusable for gocql and Node clients */ }
auto state = std::make_shared<TopologyState>(snapshot);
state->setSnapshot(new_snapshot);            // any thread, any time

// One per client connection, on that connection's thread.
ConnectionTracker tracker(state);
tracker.setCompression(codec.compression()); // after STARTUP
tracker.setLocalHostId(bound_node_host_id);  // optional

// Request path, for QUERY / PREPARE / EXECUTE frames:
switch (tracker.onRequest(header, body)) {
case RequestAction::Ignore: case RequestAction::Track: /* forward */ break;
case RequestAction::Reject: /* answer the stream with an ERROR, do not forward */ break;
}
// Response path: FrameSink::onHeader picks the body mode with
tracker.wantsResponse(header) ? BodyMode::Buffered : BodyMode::Streamed;
// and for buffered frames:
Outcome o = tracker.onResponse(header, body, new_body);
// Pass: forward the original bytes.   Replace: forward
// ConnectionTracker::outputHeader(header, new_body) + new_body.
// Drop: forward nothing (events).     Fail: must not go out as it is (answer the stream
// with an ERROR; for an EVENT, drop it).
```

`Outcome` also reports rows dropped (hidden / unknown), cells changed, and the flags
`port_not_conveyed`, `unfiltered`, `local_unmapped`, `metadata_mismatch`.
`tracker.sawLegacyPeers() && !tracker.sawPeersV2()` identifies a client that only reads the
legacy table (the Node driver). It learns addresses but no ports, so it works exactly when
`snapshot->allOnContactPort()` holds.

Rewritten frames keep version, stream, opcode and flags; tracing id, warnings and custom
payload are re-emitted byte for byte, as are result metadata, paging state and the v5
metadata id. A v3/v4 body that arrived compressed is written uncompressed with the
compression flag cleared. v5 re-framing (segments, CRCs) is the codec's `SegmentEncoder`.

## Design decisions

**Recognition.** A single forward scan: first token `SELECT`, then the first identifier
after the first bare `FROM`. Comments, string literals (`'…'`, `$$…$$`) and quoted
identifiers are lexed as CQL does, unquoted names fold to lower case, quoted ones compare
exactly. Statements matched in the captures:

| Driver | Statements |
|---|---|
| gocql 2.2.0 | `SELECT * FROM system.local WHERE key='local'`, `SELECT * FROM system.peers`, `SELECT * FROM system.peers_v2`, `SELECT schema_version FROM system.local WHERE key='local'` |
| Python 3.30.1 | `SELECT * FROM system.local WHERE key='local'`, `SELECT * FROM system.peers_v2`, `SELECT host_id, peer, peer_port, native_address, native_port, schema_version FROM system.peers_v2`, `SELECT schema_version FROM system.local WHERE key='local'` |
| Java 4.19.4 | `SELECT * FROM system.local`, `SELECT cluster_name FROM system.local`, `SELECT * FROM system.peers_v2`, `SELECT * FROM system.peers`, `SELECT schema_version FROM system.local WHERE key='local'` |
| workloads (Python, Java, Node) | `SELECT cluster_name FROM local` after `USE "system"` |
| Node (`fixtures/node-*`) | `SELECT * FROM system.local WHERE key='local'`, `SELECT * FROM system.peers`, `SELECT schema_version FROM system.local`, `SELECT schema_version FROM system.peers`; no `peers_v2` read in these captures |

**Bare table names.** `SELECT … FROM local` is the system table only when the keyspace in
effect is `system`. Instead of tracking `USE` and the v5 per-request keyspace, the
classifier reports a bare `local` / `peers` / `peers_v2` as a candidate and the keyspace and
table names in the result metadata decide. The metadata is authoritative for qualified
names too. Cost: responses to a user table that happens to be called `local`, `peers` or
`peers_v2` and is queried without a keyspace are buffered and their metadata parsed.

**Prepared statements.** PREPARE of a matching statement is tracked; the PREPARED result's
id, table and result columns go into a registry in `TopologyState`. The registry is shared,
not per connection: drivers prepare on one connection of a pool and execute on another, and
the id is an MD5 of the statement, equal on all nodes. EXECUTE checks one atomic counter
and only looks the id up when something is registered. Rows that come back without metadata
(`SKIP_METADATA`) are interpreted with the recorded columns; without them the result is
`Fail`.

**Bounds.** Only matched requests take a pending slot (`max_pending`, default 256); the
entry goes when the response arrives, when the stream id is reused, or on `forget()`. A
request beyond the bound is `Reject`ed rather than let through unrewritten. The registry
(`max_prepared`, 64) and the address directory (`max_learned_hosts`, 4096) refuse new
entries when full; a PREPARED that cannot be registered is `Fail`.

**The node map.** `TopologySnapshot` holds the contact endpoint and, per visible host_id, a
`NodeConfig`: advertised `address` and `port`, optionally the real `native` endpoint.

- *Address-per-node* (the default, PLAN §4.4): each node has its own advertised address,
  all on the contact port; the contact address is separate.
- *Port-per-node*: leave `NodeConfig::address` empty. It then means the contact address, and
  nodes differ by port. Usable by Python and Java only.
- Mixed maps are expressible; each node is simply advertised where the map says.

`make` refuses what no driver can use: a missing contact address, a zero port, an
unspecified node address, two nodes at the same advertised address and port (drivers key
hosts by endpoint; Python drops the second with a warning), and a node advertised at exactly
the contact address and port (Java ignores a peers row whose endpoint equals its control
connection's, JAVA-2303, so that node would vanish for every client whose control
connection landed elsewhere).

Nodes that share an address and differ only by port are *accepted, not refused*, because
port-per-node has to stay expressible. The snapshot reports it instead:
`addressPerNode()` is false when two nodes share an address or a node uses the contact
address. gocql's host policies compare hosts by connect IP alone and collapse such nodes
into one; the Node driver has no per-node port at all. The library cannot know which
drivers connect, so warning or refusing is the caller's decision. `allOnContactPort()`
says whether legacy-only clients can reach every node.

**Which columns.** By name and type, in whatever subset the query selected:

| Column | Tables | Treatment |
|---|---|---|
| `rpc_address`, `native_address` (inet) | all | → the node's advertised address |
| `native_port`, `rpc_port` (int) | `peers_v2`, `local` | → the node's advertised port |
| `host_id` | all | untouched; identifies the node |
| `peer`, `broadcast_address` (inet) | all | untouched; used to identify the node |
| everything else, and null cells | all | untouched |

**`peer` is not rewritten.** It is the internode address and the partition key of both
peers tables. Java looks single nodes up with `… WHERE peer = :address [and peer_port =
:port]`, sending back the value it read, so the value must stay the one Cassandra knows;
gocql keys its IP-to-host map on `peer` / `broadcast_address`; Python only stores it as
`broadcast_address`. No driver connects to it once `rpc_address` / `native_address` is
valid, which it always is after the rewrite. The price: internode addresses (`peer`,
`preferred_ip`, `broadcast_address`, `listen_address`) remain visible to clients. See
"gocql" below for what this costs gocql and what the alternative would be.

**`system.local` carries the advertised endpoint of the node this connection reached**, not
the contact endpoint. Every driver tested keeps the contact endpoint for the control node's
connections and ignores this address for connecting, but Java stores it as that node's
broadcast RPC address and matches events against it. Giving the node the same identity it
has in every other connection's peers rows keeps events and results consistent. The local
row is never dropped (every driver needs exactly one). If the node cannot be mapped
(host_id absent from the snapshot, or not determinable) the row gets the contact address
and port and `local_unmapped` is set; the filter may prefer to close such a connection.

**Legacy `system.peers`** is filtered exactly like `peers_v2` (Java reads it for schema
agreement and warns on rows whose host_id it does not know) and `rpc_address` becomes the
node's advertised address. The table has no port column. A client that takes its hosts from
it dials every peer on the single port it was configured with, which is the port of the
contact point it was given: the Node driver uses its one `protocolOptions.port` for every
host. So with every node advertised on the contact port (address-per-node) the legacy
table conveys the node completely. `port_not_conveyed` is set only when a legacy result
hands out the address of a node whose advertised port differs from the contact port; in
port-per-node maps that is every such result. Java and gocql read the legacy table
routinely alongside `peers_v2`, so the flag matters only for a connection where
`sawLegacyPeers() && !sawPeersV2()`. (A client configured with a port other than the
snapshot's contact port is outside what the library can see.)

**Rows without `host_id`.** The node is found by address instead: the snapshot's configured
native endpoints, then the learned directory by `rpc_address`/`native_address` (+ port),
then by `peer`. A peers row whose node cannot be established (including a null `host_id`)
is dropped and counted in `rows_dropped_unknown`: nothing is advertised that cannot be
shown to be visible. If a peers result has neither `host_id` nor any address column
(`SELECT schema_version FROM system.peers`) there is nothing to attribute or rewrite; rows
pass and `unfiltered` is set. For `system.local` the connection's own host id is used
(`setLocalHostId`, or learned from the first local row that has `host_id`).

**Shared state.** `TopologyState` is the only thing connections share. Snapshots are
immutable and swapped under a mutex; readers keep the `shared_ptr` they took. The address
directory (host_id ↔ native endpoint and internode address) and the prepared registry are
private behind reader/writer locks; the directory's write lock is only taken when a row
says something new. It is fed from every peers / local row that has both a host_id and an
address, on any connection, hidden nodes included, with the addresses as Cassandra sent
them. Requests that are not topology reads touch no lock. In Envoy the same structure can
later sit behind a thread-local slot if the locks ever show up in profiles.

**Events.** `TOPOLOGY_CHANGE` and `STATUS_CHANGE` name a node by native address and port.
The host is found through the snapshot's native endpoints or the directory, then:

- visible → address and port become the node's advertised endpoint, the same values the
  peers rows give;
- not visible → dropped;
- address unknown → dropped.

Consequences of dropping. A hidden node's events are noise to the client; nothing is lost.
An unknown address is the case that matters: a `NEW_NODE` or `UP` for a node no connection
has read a peers row for yet. The driver then does not refresh on that event and learns the
node on its next full refresh (reconnect of the control connection or another topology
event). Listing native endpoints in the snapshot closes
this gap once EDS knows the node. Also dropped: an event that arrives before EDS lists the
node; when the snapshot later gains a host the filter should emit a synthetic `NEW_NODE`
(not built here; `serializeEvent` in the codec is enough to build one).

**Event mode per driver** (`TrackerOptions::event_addresses`, one tracker per connection).
The two modes are unchanged by address-per-node; what changed is that `Rewrite` now names a
distinct address per node.

| Driver | Matches events against | Mode |
|---|---|---|
| Python, Java | `native_address:native_port` as read from the peers rows | `Rewrite` |
| Node | the address, with its own configured port | `Rewrite` (needs address-per-node) |
| gocql | IP only, against `peer` (peers rows) / `broadcast_address` (local row) | `KeepOriginal` |

`KeepOriginal` forwards events for visible nodes exactly as Cassandra sent them (hidden and
unknown nodes are still dropped). Which driver a connection belongs to is the caller's
call; STARTUP `DRIVER_NAME` is only a hint.

**gocql.** Three facts from the v2.2.0 source: the ring's IP map is keyed by `peer` /
`broadcast_address` (`ring.go` `hostIPToUUID`, `HostInfo.nodeToNodeAddress`); `handleNodeUp`
/ `handleNodeDown` look the event IP up in that map and ignore the port (`events.go`); and
when a host's pool cannot connect, `fillingStopped` calls
`handleNodeDown(host.ConnectAddress(), port)` (`connectionpool.go`), a lookup of the
*connect* address in the map keyed by the *internode* address. Directly connected, both are
normally the same IP. Behind any rewrite the connect address is the advertised one, so:

| | `peer` kept, `KeepOriginal` events (recommended) | `peer` kept, `Rewrite` events | `peer` → advertised address (not implemented) |
|---|---|---|---|
| Cassandra reports the node DOWN | event IP matches `peer` (if the node's native and internode IPs are equal, as when connected directly): host marked down, pool removed, policies told | no match: ignored | would match |
| Cassandra reports UP | matches: pool refilled | no match: ring refresh | would match |
| gocql's own connect failure (`fillingStopped`) | **no match: host is never marked down by this path** | same | would match: host marked down, retried by the reconnect ticker |

With `KeepOriginal`, a node that Cassandra itself sees as down is handled as when connected
directly. What is lost is gocql's own detection: if only the path through the proxy to a
node fails, the host stays "up" in the policies, each query plan that selects it gets no
connection from the pool (`Pick` returns nil and starts another fill) and moves on to the
next host, and it recovers by itself once connects succeed. No `HostDown` is delivered and
token-aware routing keeps trying that replica first.

The only rewrite that would make gocql's own detection work is `peer` → the node's
advertised address, so that the map key equals the connect address; `Rewrite` events would
then match too. It is possible only under address-per-node (with one shared address every
host would get the same key), and only on connections known to be gocql: Java sends `peer`
back to Cassandra in `WHERE peer = …`, which would then find nothing unless requests were
translated back as well. The control node would still not match (its connect address is
the contact address, its key `broadcast_address`). **This is not implemented and the
decision not to rewrite `peer` stands**; it is an experiment worth running against real
gocql before changing anything. Until then `KeepOriginal` is the route for gocql.

## Not handled

- Result shapes that hide the columns: `SELECT JSON …`, aliases (`rpc_address AS a`),
  functions over address columns. Such results pass with real addresses (`unfiltered` is
  set when no known column is present). Drivers do not send these.
- Other tables that expose addresses (`system_views.gossip_info`, `system_views.clients`,
  `system.peer_events`, …).
- Internode addresses stay visible (see `peer` above). The rewrite steers drivers; it is
  not an access-control boundary.
- Synthetic events on snapshot changes, and marking nodes down (PLAN §4.6).
- Protocol versions above 5 are passed through untouched.
- Collapsed mode.
