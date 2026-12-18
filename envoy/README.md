# cql_proxy: the Envoy network filter

The filter of PLAN.md §3: a non-terminal `Network::Filter` (read and write) named
`envoy.filters.network.cql_proxy`, placed in front of `envoy.filters.network.tcp_proxy`. It
decodes both directions with `codec/`, keeps per-connection state, emits stats, latency
histograms and a per-request access log (PLAN.md §6.2) and, in mirrored mode, rewrites the
cluster topology drivers discover with `topology/` (PLAN.md §4.4, §4.5).

Nothing in this directory is posted upstream.

## What has been verified, and how

There is no Envoy build on the dev machine; Envoy is read at
`3509bdc5a7285b6c74948699fdec1c43e39d3bb6` and compiled on the build VM.

- **The skeleton, topology rewriting and observability** built on the VM and passed there, and
  ran end to end with the four drivers (`bench/results/2026-12-17-vm-e2e/`).
- **Since then, not compiled against Envoy yet:** nodes from service discovery, node events,
  routing by local address, the reset on connect failure, the internode address mode for gocql,
  the extra statistics. Locally, with clang 18 and libc++:
  - `cql_requests`, `cql_node_map`, `cql_session`, `cql_topology_config` and
    `test/cql_test_utils` use no Envoy type and compile with Envoy's warning flags.
  - `cql_filter.cc` and `cql_access_log.cc` compile against hand-written stand-ins for the Envoy
    types they use.
  - `test/cql_node_events_test.cc` (17 tests), `test/cql_requests_test.cc` (16) and
    `test/cql_topology_test.cc` (13) use only a small part of googletest and the filter harness,
    so they run locally against those stand-ins and pass.
  - The fixture replays still pass: 212 connections observed and rebuilt, 205 replayed in
    mirrored mode (gocql's now with advertised internode addresses).
  - `cql_topology_watcher.{h,cc}` (the part that talks to the cluster manager, thread-local
    storage and the main dispatcher), the factory, the proto, the BUILD files,
    `cql_topology_watcher_test.cc`, `cql_discovery_integration_test.cc` and the additions to
    `config_test.cc` are written from reading Envoy and have not been compiled at all.
- **A fix from the VM run:** Envoy's own format commands (`%BYTES_RECEIVED%` and the rest)
  register themselves from `//source/common/formatter:formatter_extension_lib`. The server
  binary and the integration test library link it; unit tests have to ask for it, and two of
  ours did not. The filter was not affected.

## Layout

This directory mirrors the Envoy tree; `overlay.sh` copies it into a checkout.

| Path | What |
|---|---|
| `overlay.sh` | Installs everything into an Envoy checkout |
| `api/contrib/envoy/extensions/filters/network/cql_proxy/v3alpha/` | Config proto and its BUILD |
| `contrib/cql_proxy/filters/network/source/cql_requests.{h,cc}` | The record of a request, the table of those in flight, the scanner for fields in streamed bodies; Envoy-independent |
| `contrib/cql_proxy/filters/network/source/cql_node_map.{h,cc}` | The node map from a cluster's hosts, what clients were told about it, the node events; Envoy-independent |
| `contrib/cql_proxy/filters/network/source/cql_node_events.h` | The per-thread hub where connections subscribe to node changes |
| `contrib/cql_proxy/filters/network/source/cql_topology_watcher.{h,cc}` | Watches the cluster that holds the nodes; owns the shared topology state |
| `contrib/cql_proxy/filters/network/source/cql_session.{h,cc}` | Protocol state of one connection; Envoy-independent |
| `contrib/cql_proxy/filters/network/source/cql_topology_config.{h,cc}` | Checks a topology and builds the rewriter's snapshot; the only code that knows the snapshot API |
| `contrib/cql_proxy/filters/network/source/cql_access_log.{h,cc}` | The `%CQL_...%` access log commands |
| `contrib/cql_proxy/filters/network/source/cql_filter.{h,cc}` | The filter: buffers, callbacks, stats, access log entries, metadata |
| `contrib/cql_proxy/filters/network/source/config.{h,cc}` | Factory, registration, the registry of shared topology states |
| `contrib/cql_proxy/filters/network/test/` | Unit, config and integration tests |
| `third_party/cql/BUILD` | Bazel targets for `codec/`, `topology/`, `analyzer/` (sources copied in by the overlay) |
| `docs/root/configuration/listeners/network_filters/cql_proxy_filter.rst` | Envoy docs page |
| `examples/envoy.yaml` | Mirrored-mode config for the local test bed, nodes listed |
| `examples/envoy-eds.yaml`, `examples/eds/cassandra.yaml` | The same with the nodes from file-based EDS: one listener, one cluster |
| `examples/render-testbed-config.sh` | Renders those three with the host ids of the running test bed |
| `examples/proxied-topology.tmpl` | The topology block for `scripts/proxied.sh` (`TOPOLOGY_TEMPLATE`) |

## Overlay

```sh
envoy/overlay.sh <path-to-envoy-checkout>
```

It copies, never links (on the VM the build container sees `/srv/envoy` but not this repo), and
can be run again after every change here or in the libraries. It refuses a checkout at another
commit (`OVERLAY_SKIP_COMMIT_CHECK=1` overrides), and checks every anchor before it changes
anything.

Copied into the checkout (each directory is replaced as a whole):

- `api/contrib/envoy/extensions/filters/network/cql_proxy/`, `contrib/cql_proxy/`,
  `third_party/cql/BUILD`, the docs page
- `codec/src/cql_codec`, `topology/src/cql_topology`, `analyzer/src/cql_analyzer` →
  `third_party/cql/<name>/`
- 19 fixture connections (470 kB) → `contrib/cql_proxy/filters/network/test/fixtures/`

Edits to Envoy's own files, each one line or block inserted next to an anchor line:

| File | Inserted |
|---|---|
| `contrib/contrib_build_config.bzl` | `"envoy.filters.network.cql_proxy": "//contrib/cql_proxy/filters/network/source:config"` |
| `contrib/extensions_metadata.yaml` | the extension: category `envoy.filters.network`, `requires_trusted_downstream_and_upstream`, `alpha` |
| `api/BUILD` (`v3_protos`) | `//contrib/envoy/extensions/filters/network/cql_proxy/v3alpha:pkg` |
| `api/versioning/BUILD` (`active_protos`) | the same |
| `CODEOWNERS` | `/contrib/cql_proxy/` with Envoy's `UNOWNED` placeholder, for the owner check |
| `docs/.../network_filters/network_filters.rst` | `cql_proxy_filter` in the toctree |

`third_party/` is excluded from Envoy's format checks, which is why the libraries go there. They
are plain `cc_library` targets with `includes = ["."]`.

## Build and test on the VM

The VM has the Envoy checkout at `/srv/envoy` and this repo at `/home/build/cql-envoy`.
`envoy-build run '<command>'` runs a command in Envoy's build container with the checkout at
`/source`.

```sh
# 1. install (on the VM, outside the container)
~/cql-envoy/envoy/overlay.sh /srv/envoy

# 2. the libraries, then the filter and its factory
envoy-build run 'bazel build //third_party/cql/...'
envoy-build run 'bazel build //contrib/cql_proxy/filters/network/source:config'

# 3. unit and config tests
envoy-build run 'bazel test --test_output=errors //contrib/cql_proxy/filters/network/test:cql_node_events_test //contrib/cql_proxy/filters/network/test:cql_topology_watcher_test //contrib/cql_proxy/filters/network/test:cql_requests_test //contrib/cql_proxy/filters/network/test:cql_access_log_test //contrib/cql_proxy/filters/network/test:cql_topology_test //contrib/cql_proxy/filters/network/test:cql_filter_test //contrib/cql_proxy/filters/network/test:config_test'

# 4. integration tests: pass-through, the §3 experiment, mirrored mode, the access log, EDS
envoy-build run 'bazel test --test_output=errors //contrib/cql_proxy/filters/network/test:cql_integration_test //contrib/cql_proxy/filters/network/test:cql_reject_integration_test //contrib/cql_proxy/filters/network/test:cql_topology_integration_test //contrib/cql_proxy/filters/network/test:cql_access_log_integration_test //contrib/cql_proxy/filters/network/test:cql_discovery_integration_test'

# 5. the contrib binary; then check envoy/examples/envoy.yaml and envoy-eds.yaml with it
#    (--mode validate; envoy-eds.yaml needs examples/eds/cassandra.yaml at /etc/envoy/eds/)
envoy-build run 'bazel build //contrib/exe:envoy-static'
```

Checks that have not been run:

```sh
envoy-build run 'bazel run //tools/code_format:check_format -- check contrib/cql_proxy api/contrib/envoy/extensions/filters/network/cql_proxy'
envoy-build run './tools/proto_format/proto_format.sh check'
envoy-build run 'bazel run //tools/code:check'
envoy-build run './ci/do_ci.sh clang-tidy //contrib/cql_proxy/...'
```

### Against the test bed

`scripts/proxied.sh` runs Envoy in a container on the test bed network and the driver workloads
through it. For mirrored mode it needs the topology block of the current proto:

```sh
TOPOLOGY_MODE=mirrored TOPOLOGY_TEMPLATE=envoy/examples/proxied-topology.tmpl scripts/proxied.sh mirrored
```

`examples/envoy.yaml` is the same layout as a file to read: the contact address 172.30.42.50
and one address per node, 172.30.42.51 to .53, all on port 9042 (the harness's `PROXY_IP` and
`PROXY_NODE_IPS`). What the config needs from whatever runs Envoy:

- **The Envoy process owns all four addresses.** Each listener binds one of them. The listeners
  set `freebind`, so Envoy starts before the node addresses exist.
- **Clients can reach all four**, and Cassandra's own addresses (.11 to .13) need not be
  reachable by them.
- **The host ids are those of the running cluster.** A rebuilt test bed has new ones;
  `examples/render-testbed-config.sh > envoy.yaml` reads them with `nodetool status`.

## Mirrored mode

**Layout.** Each Cassandra node is advertised at an address of its own on one shared port, plus
a contact address (PLAN.md §4.4, decided 2026-12-17). The proto's node entry is `host_id` plus
the advertised `address` and `port`, and optionally the node's own `native_address` and
`native_port`; the contact endpoint is `contact_address` and `contact_port`. One address with a
port per node is the same message with equal addresses: accepted with a warning at config load,
refused with `require_address_per_node`, because gocql and the Node driver cannot use it.
Refused always: two nodes at one endpoint, a node at the contact endpoint, anything that is not
an IP address, port 0.

**Listeners.** The example has one listener per address. One listener on `0.0.0.0:9042` with
filter chains matched on the destination address (`filter_chain_match.prefix_ranges`) works the
same for the filter; the example binds addresses because a missing one then shows at once.
Every chain carries the same `topology` block and its node's own cluster in `tcp_proxy`.

**Shared state.** One `cql::topology::TopologyState` per distinct `Topology` message, not per
filter config: a singleton (`TopologyRegistry`) keyed by the hash of the message hands the same
state to every filter chain that configures an equal topology. Drivers prepare on one connection
and execute on another, on another listener, and learn of a node on the control connection before
they open a pool to it, so per-chain state would miss. The snapshot inside can be swapped with
`setSnapshot()`; nothing calls that yet (EDS is the unimplemented `endpoint_metadata` slot).

**Which node is a connection bound to** (for `system.local`), in this order:

1. The upstream host `tcp_proxy` connected to, matched against the nodes' `native_address`. It
   is the node that was actually reached, it is known before the first byte passes, and it is the
   only source that works on the contact address, where the load balancer picks the node.
2. The local address of the downstream connection, matched against the nodes' advertised
   endpoints. With an address per node the listener a client used names the node, and this needs
   no `native_address` (for example when the cluster's endpoints are service addresses). If the
   two disagree the upstream host wins: the row describes the node that answered.
3. The first `system.local` row with a `host_id`, which the tracker learns by itself.

A per-chain "this is node X" setting was not added: it cannot serve the contact address and it
would be a third place to keep in step with the listener and the cluster.

**What is owned, and what it costs.** Requests are never owned. Responses are owned only

- from a `QUERY` / `PREPARE` / `EXECUTE` that the tracker follows until its result has passed, and
- for the rest of the connection once the client has sent `REGISTER`, because an `EVENT` can then
  arrive at any time.

If the server is in the middle of a frame when ownership has to start, the rest of that frame
still passes untouched and the filter takes over exactly behind it (the codec is paused at the
boundary; the buffer is split there). Ownership is given up at the next buffer that starts on a
boundary with nothing pending. So a pool connection is copied only around its occasional
topology reads; a control connection is copied from `REGISTER` on (in the fixtures: 3,233 of
12,912 server buffers overall, none on connections without topology traffic). An owned buffer
costs two copies of its bytes today, and in v5 LZ4 the recompression of its segments. `EXECUTE`
bodies are looked at only once some connection has prepared a topology statement.

**Events.** Rewritten, dropped or passed as the rewriter says. The address mode is
`event_address_mode`: `REWRITE`, `KEEP_ORIGINAL`, or `BY_DRIVER` (the default), which picks
`KEEP_ORIGINAL` when the `DRIVER_NAME` of `STARTUP` contains `gocql`
(`eventAddressModeForDriver()` in `cql_session.cc`). The name is a hint only: it is
client-controlled and changes for forks.

**When rewriting fails.** An unrewritten topology result would hand the client addresses it may
not be able to reach, or nodes it is not meant to see, so it never passes:

- The rewriter returns `Fail` for a result (cannot decompress or parse, rows without metadata
  for an unknown statement, registry full): the result is replaced by `Server_error` on its
  stream. One request fails; the connection and the other requests on it carry on. A failing
  `EVENT` is dropped. Counted in `topology_rewrite_failed`.
- The tracker returns `Reject` (more than 256 topology reads in flight on one connection): the
  connection is closed, detail `cql_proxy_topology_overflow`, counter
  `topology_request_overflow`. Answering that one request with an error would need the request
  stream to be owned for every connection, which is too high a price for a case no driver
  produces.
- A frame the tracker wants arrives while the stream is not owned (a bug in the rules above, not
  something a peer can cause): closed, detail `cql_proxy_topology_unowned`.

**Stats** are listed in the docs page: results rewritten, rows dropped (hidden, unknown), events
rewritten and dropped, `port_not_conveyed`, `local_unmapped`, `unfiltered`, failures, overflow,
legacy-only clients (and those of them that cannot reach every node), buffers owned.

## Nodes from service discovery

`topology.endpoint_metadata` with `topology.cluster` (docs page: "Nodes from service
discovery"). The node map is read from the cluster's hosts as Envoy has them, so static
endpoints, DNS, file EDS and gRPC EDS are one case, on any platform.

**Arrangement.** One cluster holds every node. Recommended: that cluster is the only one, with
the node metadata under `envoy.lb` and a subset selector on `host_id`; one wildcard listener;
`route_by_local_address`, which makes the filter set `envoy.lb {host_id}` as dynamic metadata
for connections to a node's address (tcp_proxy merges that into what it asks the load balancer
for). Adding a node is then an EDS update and an address on the host, nothing in LDS. A listener
and cluster per node, as in `examples/envoy.yaml`, still works and is what address translation
in front of Envoy needs; the topology's `cluster` is then the contact cluster.

**Threading.** `TopologyWatcher` lives on the main thread. The cluster manager keeps a copy of
every cluster's host set per thread, the main thread included, and runs the member-update
callbacks of that copy on that thread for every change: hosts added or removed, health,
metadata. The watcher listens to the main thread's copy (and to cluster add, update and
removal, since a cluster can come from CDS after the listener and be replaced), builds the
`NodeMap` there, and
- swaps a new snapshot into the shared `TopologyState` with `setSnapshot()`, which is
  thread-safe by design (immutable snapshot, swapped under a lock);
- after `node_events.delay`, posts the changes to a `NodeEventHub` on every worker through a
  thread-local slot. A connection subscribes to its own thread's hub when its client sends
  `REGISTER`, and is called on its own thread.
One watcher serves all filter chains with an equal `Topology` message (the registry singleton
that already shared the state).

**Bad updates.** One bad endpoint is left out; a set that makes no map is not applied (see the
docs page). Both are counted under `cql_topology.<cluster>.`.

## Node health and events

Docs page: "Node health and events". In short: host health of the topology's cluster becomes
`STATUS_CHANGE`, membership of the node map becomes `TOPOLOGY_CHANGE`, for clients that
registered, written with the local-reply machinery at the next frame boundary of the server's
stream (v5: in a segment of its own, compressed if the connection is).

- **Address of an event:** one function, `syntheticEventEndpoint()` in `cql_node_map.cc`. It
  mirrors what the tracker does to the server's events on the same connection.
- **Per driver.** Java, Python, Node.js: `DOWN`/`UP`/`NEW_NODE`/`REMOVED_NODE` with the
  advertised address and port; these drivers act on them at once (Java ignores a `DOWN` while it
  still has a connection to the node). gocql: its connections get the internode columns
  advertised, so its own connect-failure detection works (about 0.1 s with a reset) and events
  carry the advertised address; an event alone takes gocql 1 s (its debounce), `UP` 11 s (it
  waits 10 s after any `UP`), and without an `UP` event it retries a down host only every 60 s,
  so the `UP` matters most.
- **Duplicates.** Per connection the session remembers what the client was last told about
  each node and by whom. The server's event is dropped if it repeats what the proxy said; the
  proxy's is not sent if it repeats what anyone said. Anything that differs passes.
- **Not flapping.** `node_events.delay` (100 ms) on the main thread; beyond that the health
  checker's thresholds. Envoy's `update_merge_window` (1 s by default) delays health changes on
  their way to the per-thread host sets and should be 0 for this.
- **A reset, not a FIN.** `reset_until_upstream_responds`: SO_LINGER 0 on the client's socket
  from `onNewConnection()` until the first `onWrite()`. tcp_proxy closes with `NoFlush` when it
  has no healthy host (`maybeTunnel` fails in `onNewConnection`) and when the connect fails
  (`onConnectMaxAttempts`), which is an orderly close; with the option set the kernel turns it
  into a reset. An upstream reset on an established connection is passed on as a reset by
  tcp_proxy itself (`AbortReset`); an upstream FIN as a FIN.
- **Not done:** a `DOWN` written on a control connection whose own node just died. tcp_proxy
  closes that connection when the upstream goes, before any health check has failed. The driver
  sees its control connection end and gets a reset when it reconnects to that node.
- **Later, perhaps:** a health checker that sends `OPTIONS` and expects `SUPPORTED` would
  notice a node whose port is open but which does not answer. A TCP check is enough for a dead
  process or host.

## What else the filter does

**Two ways to handle a direction.** By default `onData()` and `onWrite()` hand each slice of the
buffer to the codec in place and return `Continue`. Only `STARTUP`, `AUTH_RESPONSE`, `ERROR` (up
to 64 KiB), small `RESULT` frames (up to 1 KiB, to find `Set_keyspace`) and what topology
rewriting follows are buffered by the codec; every other body is streamed, header only. When the
session owns a direction, the filter drains the buffer, the session writes the stream again from
the decoded frames (keeping the sender's v5 segmentation), and the filter injects that and
returns `StopIteration`.

**State per connection** (`ConnectionState`): protocol version, v5 segments, compression,
`ready`, the role from the SASL PLAIN token (set only when `AUTH_SUCCESS` arrives), the keyspace
from `Set_keyspace` results, `DRIVER_NAME` and `DRIVER_VERSION` of `STARTUP`. Published as
dynamic metadata (see Observability).

**Decoding errors close the connection** (`NoFlush`, detail `cql_proxy_decode_error`). Version
probes above v5 are forwarded (PLAN §3).

**Compression when writing.** v5 LZ4 segments the filter writes are compressed by the codec
(different bytes than the sender's, same frames). A rewritten v3/v4 result whose original was
compressed is written with `appendCompressedFrame`: LZ4 again if that helps, plain for snappy.

**Extension points** left in place and unreachable: `SessionOptions::statement_cache_` and
`Session::analyzeStatement()` for the analyzer. Query-level authorization is suspended; the
factory still rejects `authorization`.

## The §3 experiment

`cql_reject_integration_test`, with the switch `experimental.reject_query_substring`: withhold
one request, answer it with an `ERROR` built by the filter, keep the connection. It passed on the
VM. Since then the reply no longer waits for a server buffer that happens to end on a boundary:
it is inserted at the last frame boundary (v5: segment boundary) inside the buffer, found with
the codec's `lastBoundary()`, so a steady stream of results cannot starve it. A reply still
cannot go into the middle of one large frame.

Still open from the first write-up:

- **Flow control of local replies.** They go into the downstream write buffer; its high
  watermark makes `tcp_proxy` read-disable the upstream, not the client that causes them.
- **Partial frames held by the codec** when a direction is owned are invisible to watermarks. With
  topology rewriting a followed result is buffered whole, up to `max_frame_size`; set that well
  below the 256 MiB default.
- **Re-segmented v5 requests** have only been checked against a fake upstream.

## Observability

The docs page has the full list of stats, access log commands and metadata keys. What is behind
them:

**A record per request** (`RequestRecord` in `cql_requests.h`), kept by the session in a table
keyed by stream id. It is opened when the request's header is decoded and closed when the last
byte of the response frame is, and holds: opcode, version, sizes of both frames, four times,
the response opcode, result kind or error code, consistency level (`QUERY`, `EXECUTE`), prepared
id (`EXECUTE`, and the one a `PREPARE` returned), whether topology rewriting replaced the
response, and how it ended (`response`, `local_reply`, `superseded`, `connection_closed`).

- Drivers reuse stream ids. A request on an id that still has a record closes that record first
  (`superseded`, counted).
- `EVENT` frames have no request; each gets a record of its own, outcome `event`.
- When the connection closes, what is still open is closed as `connection_closed` (counted in
  `request_unanswered`). The filter is a `Network::ConnectionCallbacks` for that.
- The table holds at most `max_tracked_requests` records (1024 by default; the protocol allows
  32768 in flight). Beyond that a request is forwarded without a record: no latency sample, no
  log entry, `request_untracked` counts it and `response_unmatched` its response.

**Fields from streamed bodies.** Most bodies are never buffered, so `FieldScanner` follows the
few length fields in front of what is wanted as the bytes pass and copies nothing else: the
result kind (behind tracing id, warnings and custom payload), the prepared id of a `Prepared`
result, and, only when an access log is configured, the consistency level and prepared id of
`QUERY` and `EXECUTE`. A `BATCH` has its consistency level behind all its statements; it is not
read. A v3/v4 body that is compressed as a whole is not read either (v5 compresses segments, so
there it works).

**Time.** One reading of the monotonic clock per `onData()` / `onWrite()`; every frame in that
buffer gets it. A frame's start is the buffer that brought its first byte (v5: the first byte of
its segment, because a frame is only seen once its segment is complete and verified).

- `request_time` / `%CQL_DURATION%`: first request byte to last response byte.
- `request_upstream_time` / `%CQL_UPSTREAM_DURATION%`: request handed on to `tcp_proxy`, to
  first response byte.

Both are what the filter sees. Neither includes the time bytes spend in socket buffers, in the
kernel, or waiting for the worker's event loop before `onData()`, and the response's time in the
downstream write buffer after `onWrite()`. So the filter cannot measure "proxy overhead": the
difference of the two numbers is how long request and response took to arrive, not what Envoy
added. That needs a client-side measurement next to these.

**Access log.** `access_log` on the filter takes ordinary Envoy access loggers. They are built by
`AccessLog::AccessLogFactory::fromProto()` with a `Formatter::CommandParser` of ours added,
and the request is handed to the formatter as the `Formatter::Context` extension. This is what
`dns_filter` does for its queries. Alternatives that were read and not taken:

- `generic_proxy` has an access log with its own formatter context type, tied to its codec
  framework; using it means being a `generic_proxy` codec, not a filter in front of `tcp_proxy`.
- `postgres_proxy`, `mongo_proxy`, `mysql_proxy`: no per-request access log. They publish dynamic
  metadata for `tcp_proxy`'s log, which has one entry per connection. Mongo has a private
  file log of its own format; Redis has none.
- Per-request dynamic metadata plus `%DYNAMIC_METADATA%` would overwrite itself with pipelined
  requests and still give one entry per connection.

Envoy's own commands work in the same format and describe the connection (its `StreamInfo` is
passed): `%UPSTREAM_HOST%`, `%DOWNSTREAM_REMOTE_ADDRESS%`, `%DOWNSTREAM_PEER_URI_SAN%`. A
logger's `filter` therefore sees the connection too, which is why selection (`errors_only`,
`min_duration`, `sample_one_in`) is in `access_log_options`. Statement text, bound values,
passwords and tokens are not reachable from a format: no command reads them.

Cost: without `access_log`, nothing is formatted and requests are not scanned; what remains is
one clock reading per buffer, one map insert and erase per request and two histogram samples.
With it, add a scan of each `QUERY`/`EXECUTE` up to its consistency level and the formatting and
write of an entry, which dominates.

**Connection-level fields** go to `tcp_proxy`'s entry, not to a second connection log: the
filter sets dynamic metadata `envoy.filters.network.cql_proxy` (role, keyspace, driver name and
version, protocol version, compression, node, requests, requests_failed) at `STARTUP` accepted,
at `AUTH_SUCCESS` and at close. `%DYNAMIC_METADATA(envoy.filters.network.cql_proxy:role)%` in
`tcp_proxy`'s format reads it.

**Tracing** is not implemented. A span per request needs a tracer in the filter's configuration
(network filters have no tracing config to inherit, unlike HTTP) and something to join: the only
place trace context could travel to Cassandra is the frame's custom payload, which Cassandra
ignores without a custom `QueryHandler`, and drivers do not send a parent context either. A
span would be a second copy of the access log entry. If it is wanted later, `openRequest()` and
`completeRequest()` in the session are where a span starts and ends.

**Not there:** statement-level fields (operation, table). They need the analyzer on `QUERY` /
`PREPARE`, which is the suspended part; the hook is `Session::analyzeStatement()`.

## Things to know

- **The Java driver sets the compression flag on v5 frames**, where it means nothing. The
  session ignores it for v5, as `topology/` does.
- **Role and `ready`.** With SASL mechanisms other than PLAIN the role stays empty.
- **`Set_keyspace` detection** looks at `RESULT` bodies up to 1 KiB.
- **The test replay orders matter.** `CapturedConnection::lockstep()` and `pipelined()` keep a
  response behind the request with its stream id; drivers reuse stream ids (Java and Node send
  nearly everything on stream 0 and 1), and topology rewriting follows requests by stream id.
