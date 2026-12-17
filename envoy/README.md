# cql_proxy: the Envoy network filter

First skeleton of the filter of PLAN.md §3: a non-terminal `Network::Filter` (read and write)
named `envoy.filters.network.cql_proxy`, placed in front of `envoy.filters.network.tcp_proxy`.
It decodes both directions with `codec/`, keeps per-connection state, emits stats and passes
everything through.

**Nothing here has been compiled against Envoy.** It was written by reading envoyproxy/envoy at
`3509bdc5a7285b6c74948699fdec1c43e39d3bb6`; there is no Envoy build on the dev machine. What was
checked locally, with clang 18 and libc++:

- `cql_session.{h,cc}` and `test/cql_test_utils.{h,cc}` use no Envoy type. They compile with
  Envoy's warning flags and replay all 212 fixture connections in six chunkings, observing and
  rebuilding (byte-identical output, except LZ4 segments, which are written uncompressed).
- `cql_filter.cc` compiles against hand-written stand-ins for the dozen Envoy types it uses, and
  the scenarios of the unit tests give the expected bytes with those stand-ins.
- The config factory, the proto, the BUILD files and every test are unverified.

Nothing in this directory is posted upstream.

## Layout

This directory mirrors the Envoy tree; `overlay.sh` copies it into a checkout.

| Path | What |
|---|---|
| `overlay.sh` | Installs everything into an Envoy checkout |
| `api/contrib/envoy/extensions/filters/network/cql_proxy/v3alpha/` | Config proto and its BUILD |
| `contrib/cql_proxy/filters/network/source/cql_session.{h,cc}` | Protocol state of one connection; Envoy-independent |
| `contrib/cql_proxy/filters/network/source/cql_filter.{h,cc}` | The filter: buffers, callbacks, stats, logs |
| `contrib/cql_proxy/filters/network/source/config.{h,cc}` | Factory and registration |
| `contrib/cql_proxy/filters/network/test/` | Unit, config and integration tests |
| `third_party/cql/BUILD` | Bazel targets for `codec/`, `topology/`, `analyzer/` (sources copied in by the overlay) |
| `docs/root/configuration/listeners/network_filters/cql_proxy_filter.rst` | Envoy docs page |
| `examples/envoy.yaml` | Config for the local test bed |

## Overlay

```sh
envoy/overlay.sh <path-to-envoy-checkout>
```

It copies, never links (on the VM the build container sees `/srv/envoy` but not this repo), and
can be run again after every change here. It refuses a checkout at another commit
(`OVERLAY_SKIP_COMMIT_CHECK=1` overrides).

Copied into the checkout (each directory is replaced as a whole):

- `api/contrib/envoy/extensions/filters/network/cql_proxy/`, `contrib/cql_proxy/`,
  `third_party/cql/BUILD`, the docs page
- `codec/src/cql_codec`, `topology/src/cql_topology`, `analyzer/src/cql_analyzer` →
  `third_party/cql/<name>/`
- 14 fixture connections (350 kB) → `contrib/cql_proxy/filters/network/test/fixtures/`

Edits to Envoy's own files, each one line or block inserted next to an anchor line; if the anchor
is missing the script stops:

| File | Inserted |
|---|---|
| `contrib/contrib_build_config.bzl` | `"envoy.filters.network.cql_proxy": "//contrib/cql_proxy/filters/network/source:config"` |
| `contrib/extensions_metadata.yaml` | the extension: category `envoy.filters.network`, `requires_trusted_downstream_and_upstream`, `alpha` |
| `api/BUILD` (`v3_protos`) | `//contrib/envoy/extensions/filters/network/cql_proxy/v3alpha:pkg` |
| `api/versioning/BUILD` (`active_protos`) | the same |
| `CODEOWNERS` | `/contrib/cql_proxy/` with Envoy's `UNOWNED` placeholder, for the owner check |
| `docs/.../network_filters/network_filters.rst` | `cql_proxy_filter` in the toctree |

`third_party/` is excluded from Envoy's format checks, which is why the libraries go there. They
are plain `cc_library` targets with `includes = ["."]`: `"cql_codec/x.h"` resolves, the libraries
are not built with Envoy's `-Werror` warning set, and their headers count as system headers when
the filter is compiled.

## Build and test on the VM

The VM has the Envoy checkout at `/srv/envoy` and this repo at `/home/build/cql-envoy`
(`make push-repo` in `infra/`). `envoy-build run '<command>'` runs a command in Envoy's build
container with the checkout at `/source`.

```sh
# 1. install (on the VM, outside the container)
~/cql-envoy/envoy/overlay.sh /srv/envoy

# 2. the libraries, then the filter and its factory
envoy-build run 'bazel build //third_party/cql/...'
envoy-build run 'bazel build //contrib/cql_proxy/filters/network/source:config'

# 3. unit and config tests
envoy-build run 'bazel test //contrib/cql_proxy/filters/network/test:cql_filter_test //contrib/cql_proxy/filters/network/test:config_test'

# 4. integration tests: pass-through, then the §3 experiment
envoy-build run 'bazel test //contrib/cql_proxy/filters/network/test:cql_integration_test'
envoy-build run 'bazel test //contrib/cql_proxy/filters/network/test:cql_reject_integration_test'

# 5. the contrib binary (same as `envoy-build contrib`)
envoy-build run 'bazel build //contrib/exe:envoy-static'
```

Add `--test_output=errors` to see failures, and `--test_arg=--gtest_filter=...` for one test.

Checks that have not been run and belong after the first green build:

```sh
envoy-build run 'bazel run //tools/code_format:check_format -- check contrib/cql_proxy api/contrib/envoy/extensions/filters/network/cql_proxy'
envoy-build run './tools/proto_format/proto_format.sh check'   # proto style, api/BUILD, api/versioning/BUILD
envoy-build run 'bazel run //tools/code:check'                 # extension metadata, owners, registration
envoy-build run './ci/do_ci.sh clang-tidy //contrib/cql_proxy/...'
```

The C++ files were formatted with clang-format 18 and Envoy's `.clang-format`; Envoy pins a newer
clang-format, so `check_format ... fix` may still move a few lines. No changelog entry was
written.

### Against the test bed

Not tried; the binary did not exist when this was written.

```sh
# start the test bed as in the top-level README, then:
envoy-build run 'cp -L bazel-bin/contrib/exe/envoy-static /build/envoy-contrib'
/srv/envoy-build/envoy-contrib -c ~/cql-envoy/envoy/examples/envoy.yaml

docker run --rm -it --network host cassandra:5.0 cqlsh 127.0.0.1 19001 -u app_rw -p app_rw_pw
curl -s 127.0.0.1:9901/stats | grep '^cql\.'
```

`examples/envoy.yaml` has a contact port (9042, balanced over the three nodes) and one port per
node (19001 to 19003). Without topology rewriting a driver still learns the real node addresses
from `system.peers` and opens its pools around Envoy; only the connections made to these ports
are seen. cqlsh uses one connection and stays on it.

To try the §3 experiment by hand, add to a `cql_proxy` config:

```yaml
experimental:
  reject_query_substring: forbidden_ks
```

`SELECT * FROM forbidden_ks.t;` in cqlsh should then fail with `Unauthorized` and the next
statement should work on the same connection. Only unprepared `QUERY` frames are looked at.

## What the filter does

**Two ways to handle a direction.** By default `onData()` and `onWrite()` hand each slice of the
buffer to the codec in place and return `Continue`; `tcp_proxy` forwards the received bytes. Only
`STARTUP`, `AUTH_RESPONSE`, `ERROR` (up to 64 KiB) and small `RESULT` frames (up to 1 KiB, to
find `Set_keyspace`) are buffered by the codec; every other body is streamed, header only. When
the session *owns* a direction, the filter drains the buffer, the session writes the stream again
from the decoded frames (keeping the sender's v5 segmentation), and the filter injects that with
`injectReadDataToFilterChain` / `injectWriteDataToFilterChain` and returns `StopIteration`.
Nothing owns a direction unless an `experimental` switch says so. Owning costs two copies of
every byte today (codec to `std::vector`, vector to `Buffer::OwnedImpl`).

**State per connection** (`ConnectionState`): the protocol version of the accepted `STARTUP`,
whether v5 segments are on, the negotiated compression, `ready`, the role from the SASL PLAIN
token (set only when `AUTH_SUCCESS` arrives; the password is never copied), and the keyspace from
`Set_keyspace` results. It is not yet published as filter state or dynamic metadata.

**Decoding errors close the connection** (`NoFlush`, termination detail
`cql_proxy_decode_error`, counted in `decoder_error*`); the buffer with the error is not
forwarded. The alternative, passing the rest of the connection through undecoded, was rejected:
PLAN §4.2 and §5.3 are fail-closed, the proxy is going to enforce policy on what it decodes, and
a client that can make the decoder give up would get an uninspected connection. `postgres_proxy`
also closes when the protocol is violated (`rejectInvalidStartup`, `rejectEncryptionNegotiation`).
Version probes above v5 are not errors: they are forwarded (PLAN §3). Protocol versions below 3
close the connection without a CQL error frame, which a real client would get from Cassandra.

**Stats** are rooted at `cql.<stat_prefix>.`; the list is in the docs page.

**Extension points**, marked `EXTENSION POINT` in the source, compiled, and unreachable until
configuration creates the shared objects:

- Topology (`SessionOptions::topology_state_`): `ConnectionTracker::onRequest()` in
  `Session::onRequestFrame()`, `wantsResponse()` in `Session::wantsResponseBody()`, and
  `onResponse()` with Pass / Replace / Drop / Fail in `Session::onResponseFrame()`, where a
  rewritten body replaces the original in the rebuilt stream. Missing: building the
  `TopologyState` from config and EDS metadata, `setLocalHostId()`, tracker options per driver.
- Authorization (`SessionOptions::statement_cache_`): `StatementCache::analyze()` on `QUERY` and
  `PREPARE` in `Session::analyzeStatement()`; the result reaches
  `CqlFilter::onStatementAnalyzed()`. A denial ends in `Session::rejectRequest()`, the same call
  the experiment uses.

The factory rejects a config that sets `topology.mode` to anything but `PASSTHROUGH`, or
`authorization`, so nobody believes they are in force.

## The §3 experiment

`cql_reject_integration_test` asks whether, with `tcp_proxy` owning the upstream connection, the
filter can withhold one request, answer it with an `ERROR` it builds itself on the same stream,
keep the connection open and keep serving the requests around it. The support in the filter is
`experimental.reject_query_substring`.

### How it is built

- The request direction is owned. `onData()` drains the connection's read buffer, injects the
  rebuilt stream minus the rejected frame toward `tcp_proxy`, and returns `StopIteration`.
- The error is a legacy frame, or in v5 a self-contained segment of its own, framed when it is
  written.
- It is written at once (`injectWriteDataToFilterChain` from `onData()`) only if the server's
  stream, as the filter has seen it, is between two frames (v5: between two segments and not
  inside a frame that spans segments). Otherwise it waits and is appended to the first `onWrite()`
  buffer that ends on such a boundary (`data.add()`, then `Continue`).

### What I expect, from reading the source

- `injectReadDataToFilterChain` runs the read filters after ours with our buffer
  (`FilterManagerImpl::onContinueReading`), so `tcp_proxy::onData` moves it to the upstream; it
  asserts that it consumed everything, and it does.
- `injectWriteDataToFilterChain` runs the write filters after ours (none) and `rawWrite`s, which
  moves the bytes to the end of the connection's write buffer. Everything is on one worker thread,
  so an injected reply cannot interleave *within* a buffer the server sent; it can only land
  between two of them.
- Returning `StopIteration` from `onData()` only ends that pass over the read filters. The next
  read starts again at the first filter, with only new bytes, because we drained the buffer.
- `tcp_proxy` half-close, idle timers and connection teardown do not notice any of this.

So I expect the tests to pass, including the ordering ones.

### What could go wrong

1. **Ordering against upstream bytes in flight.** Buffers from the server end wherever TCP reads
   end, often inside a frame. Injecting then would corrupt the stream (v4: bytes inside another
   frame's body; v5: a segment inside another segment, which fails the CRC and makes the driver
   drop the connection). That is the reason for the boundary rule above, and the tests
   `LocalReplyDoesNotInterleaveWithAResponseInFlight` and `LocalRepliesWaitForALargeResponse` are
   aimed at it. If they fail, the filter's view of the server's stream is not what was written.
2. **Starvation.** A reply waits until an `onWrite()` buffer happens to end on a boundary. Under
   a steady stream of large results that can be long. The fix is to split the buffer at the last
   boundary inside it, which needs byte offsets of frame ends from the codec (it does not report
   them) and means owning the response direction.
3. **Partial frames held by the filter.** When a direction is owned, the bytes of an incomplete
   buffered frame or v5 segment sit in the codec, not in a connection buffer, so watermarks do not
   see them. Today that is at most 64 KiB plus one segment per direction. With topology rewriting
   it becomes up to `max_frame_size` for the responses being rewritten, so that limit has to be
   set well below the 256 MiB default.
4. **Flow control of local replies.** They go into the downstream write buffer. If it passes its
   high watermark, `tcp_proxy` read-disables the *upstream*, which does nothing to a client that
   sends rejected requests and does not read. Replies waiting for a boundary are an unbounded
   queue too. The filter will have to read-disable the downstream itself; not done, not tested.
5. **Segment boundaries on the request side.** Drivers pack several requests into one v5 segment.
   Removing one means writing a new segment with a new CRC for the rest; the test
   `RejectedRequestBetweenPipelinedRequests` covers it with a fake upstream, which does not check
   CRCs, so the bytes are compared with a segment built by the codec. Only real Cassandra proves
   it. A rejected frame larger than one segment is not handled (bodies over 64 KiB are not
   inspected at all, which authorization must turn into a refusal).
6. **LZ4 segments** are written back uncompressed when a direction is owned (legal, larger).
7. **Requests held back during a v5 `STARTUP`.** The codec holds what the client sends between
   `STARTUP` and its answer. When requests are owned, `onWrite()` injects them toward the server
   once the answer has passed: a read-side injection from the write path. `postgres_proxy` does
   the same for its upstream TLS switch, but this exact path only has a unit test here.
8. **Stream id reuse.** The client may reuse the id as soon as it has the error. The server never
   saw the request, so there is nothing to collide with; a response to an *earlier* request on
   the same id cannot be outstanding in a correct client.

Not looked at: per-request access logs and the upstream host (`ReadFilterCallbacks::upstreamHost()`
is set by `tcp_proxy`), `receive_before_connect`, and behaviour while the upstream connection is
still being established (the downstream is read-disabled until then, so `onData()` should not run).

## Things to know

- **A codec quirk worked around.** `ConnectionCodec`'s request tap remembers the body mode asked
  for a `STARTUP` only for one decode call. A `STARTUP` split across reads comes back through
  `onFrame()` even if streaming was asked for. The session always asks for a buffered `STARTUP`.
- **The Java driver sets the compression flag on v5 frames**, where bodies are never compressed
  one by one. The session ignores the flag for v5, as `topology/` does.
- **`max_frame_size`** applies to both directions and defaults to the protocol's 256 MiB.
- **Role and `ready`.** `ready` is set by `READY` or `AUTH_SUCCESS`. With SASL mechanisms other
  than PLAIN the role stays empty.
- **`Set_keyspace` detection** looks at `RESULT` bodies up to 1 KiB. One with more than that in
  warnings or custom payload is missed.
