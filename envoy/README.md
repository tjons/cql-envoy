# cql_proxy: the Envoy network filter

The filter of PLAN.md §3: a non-terminal `Network::Filter` (read and write) named
`envoy.filters.network.cql_proxy`, placed in front of `envoy.filters.network.tcp_proxy`. It
decodes both directions with `codec/`, keeps per-connection state, emits stats and, in mirrored
mode, rewrites the cluster topology drivers discover with `topology/` (PLAN.md §4.4, §4.5).

Nothing in this directory is posted upstream.

## What has been verified, and how

There is no Envoy build on the dev machine; Envoy is read at
`3509bdc5a7285b6c74948699fdec1c43e39d3bb6` and compiled on the build VM.

- **The first skeleton** (observe, stats, the §3 experiment) built and passed on the VM unchanged.
- **Everything since then** (topology wiring, the codec's stream offsets, LZ4 on the write side)
  has not been compiled against Envoy yet. Locally, with clang 18 and libc++:
  - `cql_session.{h,cc}`, `cql_topology_config.{h,cc}` and `test/cql_test_utils.{h,cc}` use no
    Envoy type and compile with Envoy's warning flags.
  - `cql_filter.cc` compiles against hand-written stand-ins for the Envoy types it uses.
  - `test/cql_topology_test.cc` uses only a small part of googletest and the filter harness, so
    it runs locally against those stand-ins: all 13 tests pass.
  - The 205 fixture connections of every capture set that names its hosts were replayed through
    the filter in mirrored mode in six chunkings: every advertised address and port is the
    node's configured one, the hidden node never appears, requests are untouched.
  - The config factory, the proto, the BUILD files, `config_test.cc`, the changes to
    `cql_filter_test.cc` and the integration tests are unverified.

## Layout

This directory mirrors the Envoy tree; `overlay.sh` copies it into a checkout.

| Path | What |
|---|---|
| `overlay.sh` | Installs everything into an Envoy checkout |
| `api/contrib/envoy/extensions/filters/network/cql_proxy/v3alpha/` | Config proto and its BUILD |
| `contrib/cql_proxy/filters/network/source/cql_session.{h,cc}` | Protocol state of one connection; Envoy-independent |
| `contrib/cql_proxy/filters/network/source/cql_topology_config.{h,cc}` | Checks a topology and builds the rewriter's snapshot; the only code that knows the snapshot API |
| `contrib/cql_proxy/filters/network/source/cql_filter.{h,cc}` | The filter: buffers, callbacks, stats, logs |
| `contrib/cql_proxy/filters/network/source/config.{h,cc}` | Factory, registration, the registry of shared topology states |
| `contrib/cql_proxy/filters/network/test/` | Unit, config and integration tests |
| `third_party/cql/BUILD` | Bazel targets for `codec/`, `topology/`, `analyzer/` (sources copied in by the overlay) |
| `docs/root/configuration/listeners/network_filters/cql_proxy_filter.rst` | Envoy docs page |
| `examples/envoy.yaml` | Mirrored-mode config for the local test bed |
| `examples/render-testbed-config.sh` | Renders that config with the host ids of the running test bed |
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
envoy-build run 'bazel test --test_output=errors //contrib/cql_proxy/filters/network/test:cql_topology_test //contrib/cql_proxy/filters/network/test:cql_filter_test //contrib/cql_proxy/filters/network/test:config_test'

# 4. integration tests: pass-through, the §3 experiment, mirrored mode
envoy-build run 'bazel test --test_output=errors //contrib/cql_proxy/filters/network/test:cql_integration_test //contrib/cql_proxy/filters/network/test:cql_reject_integration_test //contrib/cql_proxy/filters/network/test:cql_topology_integration_test'

# 5. the contrib binary; then check envoy/examples/envoy.yaml with it (--mode validate)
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
from `Set_keyspace` results. Not yet published as filter state or dynamic metadata.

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

## Seams for what comes next

Observability is next. Places that are already there:

- `SessionCallbacks::onRequestFrame()` / `onResponseFrame()` fire once per frame header with the
  stream id and opcode. A per-request record keyed by stream id, opened in the first and closed
  in the second, gives latency per request and per opcode without touching the session.
  `EVENT` frames (stream -1) have no request.
- The codec's `framePosition()` gives the byte range of each frame for per-request byte counts.
- `ConnectionState` already has the role and keyspace for access-log fields;
  `onErrorResponse()` has the error code; `onLocalReply()` marks requests the filter answered.
- `CqlFilter::resolveUpstream()` is where the upstream host first becomes known.
- Statement-level fields (operation, table) need the analyzer on `QUERY` / `PREPARE`, which is the
  suspended part; the hook is `Session::analyzeStatement()`.

## Things to know

- **The Java driver sets the compression flag on v5 frames**, where it means nothing. The
  session ignores it for v5, as `topology/` does.
- **Role and `ready`.** With SASL mechanisms other than PLAIN the role stays empty.
- **`Set_keyspace` detection** looks at `RESULT` bodies up to 1 KiB.
- **The test replay orders matter.** `CapturedConnection::lockstep()` and `pipelined()` keep a
  response behind the request with its stream id; drivers reuse stream ids (Java and Node send
  nearly everything on stream 0 and 1), and topology rewriting follows requests by stream id.
