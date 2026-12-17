# Spike: `generic_proxy` codec or bespoke filter (PLAN §3)

**Method.** Source reading only. Nothing was built or run; there is no Envoy
build environment on this machine.

**Envoy tree read.** `envoyproxy/envoy` `main` at
`3509bdc5a7285b6c74948699fdec1c43e39d3bb6` (commit date 2026-12-16), shallow
clone. All paths below are relative to that tree. Upstream issues and PRs were
not consulted; every claim marked *verified* was read in the source at that SHA.

**Labels.** *Verified* = read in the code at the SHA above. *Inferred* = my
reasoning from that code, not confirmed by a build, test or measurement.

Abbreviation: `GP/` = `source/extensions/filters/network/generic_proxy/`.

---

## 1. Recommendation

**Build a bespoke filter. Do not build on `generic_proxy`.**

Recommended shape: a non-terminal `Network::Filter` (read + write) placed in
front of `envoy.filters.network.tcp_proxy`, the way `postgres_proxy` and
`mysql_proxy` are built, using the Envoy-independent codec library from PLAN
§4.1. `tcp_proxy` supplies the bound 1:1 upstream connection, cluster selection
per listener / filter chain (destination port), flow control, and connection
access logs; the CQL filter decodes, authorizes, rewrites, and answers locally.

### The facts that decide it

1. **`generic_proxy` has no path for a server-pushed frame** (item 5).
   A decoded upstream frame whose stream ID has no pending request is logged at
   error level and dropped (`SharedRequestManager::onDecodingSuccess`,
   `GP/router/upstream.cc`), and that behaviour is covered by a unit test. The
   only way a frame reaches the downstream encoder is through an `ActiveStream`,
   which only a downstream request can create. CQL `EVENT` frames
   (stream −1) drive driver topology and schema refresh (R3, R6), so this is not
   optional. Every workaround lives outside the framework's model (§3, item 5).

2. **The framework has no pass-through path and no backpressure**, which works
   against the §4.1 fast path and the §6.1 budget (item 7, extras B and C).
   Every request becomes a heap-allocated frame plus an `ActiveStream`, a fresh
   L7 filter chain, a route match, an `UpstreamRequest`, and two
   `StreamInfoImpl` objects. All four watermark callbacks in the extension are
   empty bodies, so a slow client reading a large result set buffers without
   bound. `tcp_proxy` plus an inline filter can return `FilterStatus::Continue`
   and forward the buffer untouched, and inherits `tcp_proxy`'s `readDisable`
   flow control.

3. **It is alpha, single-owner, and we cannot ask for changes.**
   `envoy.filters.network.generic_proxy`, its router and its codecs are
   `status: alpha`; every proto under its API directory carries
   `work_in_progress = true`; `CODEOWNERS` lists one owner plus `UNOWNED`.
   Closing gaps 1 and 2 means changing core Envoy code, and this project never
   posts upstream, so we would carry a private patch against an unstable
   interface. The one thing CQL most needs from it, a bound upstream chosen by
   destination port, `tcp_proxy` already provides at `status: stable`.

### What is given up

`generic_proxy` would have supplied, for free: a per-request L7 filter chain
(authz as a separate filter, with request and response seen by the same filter
instance), per-request access logs with formatter commands, tracing spans,
per-code stats, and RDS-driven route matching. A bespoke filter rebuilds the
subset it needs: per-request access-log emission with `%CQL_*%` commands, stats,
and the authz hook. For scale (*verified* line counts of `.h` + `.cc`):
`contrib/postgres_proxy` 2,380 lines, `contrib/mysql_proxy` 2,790 lines,
`redis_proxy` 6,289 lines plus 4,644 in `common/redis`.

### Verdict summary

| # | Capability | Verdict on `generic_proxy` |
|---|---|---|
| 1 | Bound upstream, host by destination port | Works with caveats |
| 2 | Handshake pass-through, multi-step auth | Works |
| 3 | Rewriting responses | Works with caveats (not for EVENT) |
| 4 | Local protocol error, connection stays open | Works |
| 5 | Server-pushed EVENT frames | **Does not fit** |
| 6 | Per-connection state visible to filters | Works with caveats |
| 7 | Per-request overhead | Latency probably fits; throughput and memory at risk (estimate) |
| A | 32k multiplexed stream IDs, out of order | Works with caveats |
| B | v5 segment framing switching on mid-connection | Works with caveats |
| C | Header-only zero-copy forwarding | **Does not fit** as PLAN §4.1 describes it |

---

## 2. What `generic_proxy` is at this SHA (verified)

- **Location: core, not contrib.** `source/extensions/filters/network/generic_proxy/`,
  registered in `source/extensions/extensions_build_config.bzl` together with
  `envoy.filters.generic.router`, `envoy.generic_proxy.codecs.dubbo` and
  `envoy.generic_proxy.codecs.http1`. Only the Kafka codec is in contrib
  (`contrib/generic_proxy/filters/network/source/codecs/kafka/`, `status: wip`).
- **Stability.** `source/extensions/extensions_metadata.yaml`: filter, router,
  dubbo and http1 codecs are all `status: alpha`,
  `security_posture: requires_trusted_downstream_and_upstream`. All seven
  protos under `api/envoy/extensions/filters/network/generic_proxy/` and the
  contrib Kafka proto set `(xds.annotations.v3.file_status).work_in_progress = true`.
- **Codec API** (`GP/interface/codec.h`, `GP/codec_callbacks.h`,
  `GP/interface/stream.h`):
  - `ServerCodec` (one per downstream connection): `setCodecCallbacks`,
    `onConnected`, `decode(Buffer::Instance&, bool)`,
    `encode(const StreamFrame&, EncodingContext&)`,
    `respond(Status, absl::string_view data, const RequestHeaderFrame&)`.
  - `ClientCodec` (one per upstream connection): `setCodecCallbacks`, `decode`,
    `encode`.
  - `CodecFactory::createServerCodec()` / `createClientCodec()` take **no
    arguments**; the two codecs have no framework-provided link to each other.
  - `ServerCodecCallbacks` exposes the downstream `Network::Connection`;
    `ClientCodecCallbacks` exposes only the upstream connection and cluster.
  - Frames: `RequestHeaderFrame` / `ResponseHeaderFrame` (first frame of a
    stream) and `CommonFrame` (later frames), each with
    `FrameFlags{uint64_t stream_id, flags, frame_tags}`. Flags:
    `FLAG_END_STREAM`, `FLAG_ONE_WAY`, `FLAG_DRAIN_CLOSE`, `FLAG_HEARTBEAT`.
  - `CodecFactoryConfig::createProxyFactory()` lets a codec replace the whole
    network filter. No in-tree codec uses it (only a mock in
    `test/.../generic_proxy/config_test.cc`), and `Filter` in `GP/proxy.h` is
    not designed for subclassing (one protected virtual,
    `onDrainCloseAndNoActiveStreams`; codec, stream list and maps are private).
- **L7 filters** (`GP/interface/filter.h`): `DecoderFilter`, `EncoderFilter`,
  `StreamFilter`, created **per request** by `FilterFactoryCb`. The router
  (`GP/router/router.h`) is the terminal decoder filter.
- **Worked examples.** Dubbo and Kafka codecs both decode a full message into a
  typed object and re-serialize it in `encode()`; neither forwards raw bytes.
- **Comparison filters.**
  - `redis_proxy`: core, `status: stable`. Terminal `Network::ReadFilter` with
    its own connection pool and command splitter; upstream connections are
    shared, not bound to a downstream.
  - `postgres_proxy`: contrib, `status: stable`. `mysql_proxy`: contrib,
    `status: alpha`. Both are non-terminal `Network::Filter`s (`onData` +
    `onWrite`) that decode the byte stream and rely on `tcp_proxy` after them
    for the upstream connection.
  - `tcp_proxy`: core, `status: stable`,
    `security_posture: robust_to_untrusted_downstream`.

---

## 3. Per-item detail

### Item 1. Bound upstream connections, host from destination port: works with caveats

**Verified**
- The mode exists: `Router.bind_upstream_connection`
  (`api/.../generic_proxy/router/v3/router.proto`).
- `ProdGenericUpstreamFactory::createGenericUpstream` (`GP/router/upstream.cc`)
  stores one `BoundGenericUpstream` in the downstream connection's filter state
  (`LifeSpan::Connection`) and returns it for every later request on that
  connection. Closing either side closes the other
  (`BoundGenericUpstream::onDownstreamConnectionEvent`, `::onConnectionClose`).
- The upstream is opened **lazily, on the first request**, not when the
  downstream connects: `BoundGenericUpstream::appendUpstreamRequest` calls
  `tryInitialize()`.
- The cluster and host are fixed by the **first** request's route. Later
  requests are still route-matched (`ActiveStream::continueDecoding`,
  `GP/proxy.cc`) but the existing bound upstream is returned regardless of the
  cluster they match.
- Route matching sees only the request frame: the registered matcher inputs are
  host, path, method, property and whole-request (`GP/match.cc`). There is no
  destination-port input.
- The router builds LB subset criteria from the per-request stream info's
  `envoy.lb` dynamic metadata (`RouterFilter::metadataMatchCriteria`).
- In bound mode a route timeout destroys the whole connection pair:
  `RouterFilter::onTimeout` → `completeAndSendLocalReply` → `onFilterComplete` →
  `UpstreamRequest::resetStream` → `cleanUp(true)` →
  `BoundGenericUpstream::cleanUp(true)` closes the upstream, which closes the
  downstream. The route timeout defaults to 15 s
  (`RouteAction.timeout`, `GP/route_impl.cc`); 0 disables it.

**Inferred**
- Lazy opening is acceptable for CQL because the client always speaks first
  (`OPTIONS` or `STARTUP`).
- Destination port can select the node in three ways, none needing a framework
  change: one filter chain per node port (`filter_chain_match.destination_port`)
  each with a static single-cluster route; a codec that reports the local port
  as `host()`; or a decoder filter that writes `envoy.lb` metadata for subset LB.
- The route timeout must be set to 0, or one slow query closes the connection
  and fails every in-flight request on it. A direct driver connection does not
  behave that way (R6).

**Bespoke comparison.** `tcp_proxy` opens the upstream at connection start and
binds it 1:1, with the cluster set per filter chain. *Verified:* `tcp_proxy`
reads `metadata_match` for subset LB (`source/common/tcp_proxy/tcp_proxy.cc`).

### Item 2. Handshake pass-through, multi-step auth: works

**Verified**
- Requests and responses are correlated only by `FrameFlags::streamId()`; the
  framework imposes no semantics on frame content.
- Out-of-order and concurrent request/response pairs in bound mode are
  exercised by `IntegrationTest.MultipleRequests`
  (`test/.../generic_proxy/integration_test.cc`, `defaultConfig(true)`).

**Inferred**
- `OPTIONS`/`SUPPORTED`, `STARTUP`/`AUTHENTICATE`, each
  `AUTH_RESPONSE`/`AUTH_CHALLENGE` round and the final `AUTH_SUCCESS` are
  ordinary request/response pairs carrying a stream ID, so they map onto the
  model with no special handling. Multi-step SASL is just more pairs.

### Item 3. Rewriting responses: works with caveats

**Verified**
- `EncoderFilter::encodeHeaderFrame(ResponseHeaderFrame&)` and
  `encodeCommonFrame(ResponseCommonFrame&)` receive mutable frames
  (`GP/interface/filter.h`); the server codec encodes after the chain
  (`ActiveStream::processResponseHeaderFrame`).
- A `StreamFilter` instance is created per request and sees both that request
  and its response (`FilterChainFactoryCallbacksHelper::addFilter`, `GP/proxy.h`).
- Frame interfaces are generic key/value (`HeaderFrame::get/set/forEach`);
  typed access needs a `dynamic_cast` to the codec's class, as the Dubbo and
  Kafka codecs do, or the `frameTags()` field.

**Inferred**
- Result sets (`system.local`, `system.peers`, `system.peers_v2`) and
  `SUPPORTED` can be rewritten in an encoder filter. The per-request filter
  instance makes "was this the response to a fingerprinted query" easy.
- **EVENT payloads cannot be rewritten in an L7 filter**, because EVENT frames
  never enter a filter chain (item 5). That rewriting would sit in the codec.

### Item 4. Local protocol error, connection stays open: works

**Verified**
- `DecoderFilterCallback::sendLocalReply(Status, data, ResponseUpdateFunction)`
  → `ActiveStream::sendLocalReply` → `ServerCodec::respond(status, data,
  request)` → encoder chain → `sendFrameToDownstream` → `completeStream`
  (`GP/proxy.cc`). Nothing on that path closes the connection;
  `Filter::mayBeDrainClose` closes only on a drain decision.
- `respond()` receives the original request frame, so the reply can carry its
  stream ID. `data` is an opaque `string_view`, and the update callback can
  mutate the frame before it is encoded.
- When a decoder filter replies before the router runs, no `UpstreamRequest`
  exists, so nothing is sent upstream and the bound upstream is untouched
  (`RouterFilter::onFilterComplete` with `upstream_request_ == nullptr`).
- Covered by `FilterTest.ActiveStreamSendLocalReply` and neighbours
  (`test/.../generic_proxy/proxy_test.cc`).

**Inferred**
- `ERROR 0x2100 Unauthorized` and `ERROR 0x2500 Unprepared` (with the prepared
  ID in the body) are both expressible: the codec maps `Status` + `data` to the
  CQL error body.

### Item 5. Server-pushed EVENT frames: does not fit

**Verified**
- `SharedRequestManager::onDecodingSuccess` (`GP/router/upstream.cc`): if the
  stream ID is not in `pending_requests_`, it logs
  `"generic proxy: id {} not found for header frame"` at error level and
  returns. The frame is dropped. The same applies to common frames.
- This is tested as intended behaviour:
  `UpstreamTest.BoundGenericUpstreamDecodingSuccess` sends an `unknown_response`
  on stream 3 and expects no callback (`test/.../router/upstream_test.cc`).
- `ServerCodec::encode` is called from one place,
  `ActiveStream::sendFrameToDownstream`. An `ActiveStream` is created only in
  `Filter::newDownstreamRequest`, from a decoded downstream request.
- `FLAG_ONE_WAY` is request-side only (`FrameFlags::oneWayStream` comment:
  "Only the request header frame's oneWayStream() flag will be used").
- The client codec has no handle to the downstream connection or the server
  codec (`ClientCodecCallbacks`, `CodecFactory::createClientCodec()`).

**Workarounds and their cost (all inferred)**

| Workaround | How | Cost |
|---|---|---|
| A. Model `REGISTER` as a never-ending stream | Client codec marks the `READY` reply to `REGISTER` as not end-of-stream, then re-labels each EVENT as a `ResponseCommonFrame` on that stream. Both codecs must remap the stream ID to a synthetic value, because the driver reuses the wire ID after `READY` and `BoundGenericUpstream::appendUpstreamRequest` closes the connection on a duplicate ID (*verified*). | Route timeout must be 0 or the connection dies after 15 s (item 1). The stream never completes, so its access log and latency sample appear only at disconnect, and it blocks drain-close (`mayBeDrainClose` requires `active_streams_.empty()`, *verified*). Multiple `REGISTER`s need arbitration. Fragile misuse of the streaming model. |
| B. Codec side channel | Server codec plants a handle to the downstream connection in each request frame; the client codec captures it in `encode()` and writes EVENT bytes straight to the downstream. | Bypasses the filter chain, stats and access logs. EVENT rewriting and EDS filtering move into the codec. Lifetime hazard: the client codec lives in upstream-connection filter state and can outlive the downstream. Depends on bound mode's 1:1 pairing, which the codec API does not promise. |
| C. Patch `generic_proxy` | Add a server-push path to `Filter` and the request managers. | Change to core Envoy code. We do not post upstream, so this is a privately carried patch on an alpha interface. |
| D. Replace the filter via `createProxyFactory()` | Supply our own network filter under the `generic_proxy` config. | This is a bespoke filter with extra coupling to `generic_proxy`'s config types; none of its stream handling is reused. |

**Bespoke comparison.** An inline write filter sees every upstream byte,
EVENT included, and can rewrite or drop the frame before it reaches the client.

### Item 6. Per-connection state visible to filters: works with caveats

**Verified**
- L7 filters are constructed per request (`FilterConfigImpl::createFilterChain`
  runs for each `ActiveStream`). A filter instance cannot hold connection state.
- `StreamFilterCallbacks::connection()` returns `const Network::Connection*`
  (`GP/filter_callbacks.h`). Through a const connection, `streamInfo()` and
  `filterState()` are const (`envoy/network/connection.h`,
  `envoy/stream_info/stream_info.h`), so filters get read-only access. The
  router itself uses `const_cast` to get a mutable connection
  (`RouterFilter::kickOffNewUpstreamRequest`).
- The per-request `StreamInfoImpl` is built without an ancestor filter state
  (`ActiveStream::ActiveStream`, `GP/proxy.cc`), so connection-level filter
  state is not reachable through `callbacks.streamInfo().filterState()`.
- The server codec is per downstream connection and has a mutable connection
  (`ServerCodecCallbacks::connection()`).

**Inferred**
- Workable pattern: the server codec owns a per-connection state object (role,
  peer identity, keyspace, protocol version, prepared-statement view) and hands
  a pointer to it on every frame it creates; filters reach it after a
  `dynamic_cast`. This ties every CQL L7 filter to the codec's concrete types,
  which removes most of the benefit of a generic filter chain.
- State that is learned from responses (`AUTH_SUCCESS`, `PREPARED`,
  `SET_KEYSPACE`) is decoded by the *client* codec, a different object. It has
  to be applied when the response passes the encoder chain or the server
  codec's `encode()`.

**Bespoke comparison.** One filter object per connection holds all of it as
plain members.

### Item 7. Per-request overhead: estimate only

Nothing was measured. The path below is *verified* by reading; the costs are
*inferred*.

**Verified per-request work in bound mode** (one single-frame request and its
single-frame response):

- Codec: one heap-allocated frame per direction, moved by `unique_ptr`.
- `Filter::newDownstreamRequest`: `make_unique<ActiveStream>`, which embeds a
  `StreamInfoImpl` (its constructor reads the system and monotonic clocks and
  does `make_shared<FilterStateImpl>`).
- `ActiveStream::initializeFilterChain`: for each configured L7 filter, a
  `std::function` call, a `make_shared` filter and a `make_unique` wrapper.
- `ActiveStream::continueDecoding`: route match through the matcher tree
  (`RouteMatcherImpl::routeEntry`, returns a `shared_ptr`), then
  `getThreadLocalCluster` by name.
- `RouterFilter::kickOffNewUpstreamRequest`: `getThreadLocalCluster` again,
  filter-state lookup by string key, `shared_from_this`,
  `make_unique<UpstreamRequest>` (a second `StreamInfoImpl`) and
  `make_shared<UpstreamInfoImpl>`.
- `RouterFilter::mayRequestStreamEnd`: creates and arms a timer per request
  when the route timeout is non-zero.
- Hash-map insert, find and erase per request in
  `SharedRequestManager::pending_requests_`, plus an erase attempt on
  `BoundGenericUpstream::pending_requests_`.
- `UpstreamRequest::onUpstreamSuccess`: builds a trace context bridge and calls
  `injectContext` even with tracing off (on a `NullSpan`).
- Completion (`ActiveStream::completeStream`): two deferred deletes, stream-info
  finalization, two histogram samples and a per-code counter
  (`GenericFilterStatsHelper::onRequestComplete`), every access logger,
  `onDestroy` on every filter.
- Each `encode()` in the in-tree codecs does a `dynamic_cast` on the frame.

**Inferred**
- Roughly 10 to 15 heap allocations, two `StreamInfoImpl` constructions and
  about 8 to 10 clock reads per request before any CQL work. My estimate is
  single-digit microseconds of CPU per request, with wide error bars.
- **Latency:** that is small against the §6.1 budget (0.2 ms p50, 1 ms p99
  added), which socket syscalls and event-loop scheduling are likely to
  dominate in either design. I expect the latency budget to be met with
  `generic_proxy` at low and moderate load.
- **Throughput per core and memory:** this is where it is likely to lose. The
  fixed per-request cost cannot be skipped for requests that need no
  inspection, and each in-flight request holds an `ActiveStream` and an
  `UpstreamRequest`. A bespoke inline filter's minimum is a header scan and a
  map entry per in-flight stream.
- **Tail latency under load** is exposed to the missing backpressure:
  `onAboveWriteBufferHighWatermark` is an empty body in `GP/proxy.h` and in all
  three places in `GP/router/upstream.h` (*verified*; `FilterTest.BufferWaterMarkTest`
  only checks that calling it does nothing). `tcp_proxy` calls `readDisable`
  (*verified*: 14 lines in `source/common/tcp_proxy/tcp_proxy.cc` reference it).

**What would settle it.** Build Envoy with a minimal pass-through CQL codec for
`generic_proxy` and a minimal inline filter + `tcp_proxy`, then run the P0
baseline workload (`bench/results/2026-12-03-direct.txt`) three ways (direct,
`generic_proxy`, inline) and compare added p50/p99, requests per Envoy core at
saturation, and RSS at high in-flight counts. A CPU profile of the
`generic_proxy` run would show how much of the cost is `ActiveStream`,
`StreamInfoImpl` and filter-chain construction.

### Extra A. 32k multiplexed stream IDs, out-of-order responses: works with caveats

**Verified**
- Stream IDs are `uint64_t`; pending requests are in an
  `absl::flat_hash_map<uint64_t, UpstreamRequestCallbacks*>`
  (`SharedRequestManager`). There is no configured cap on concurrent streams.
- Out-of-order responses in bound mode: `IntegrationTest.MultipleRequests`
  answers stream 2 before stream 1.
- A duplicate in-flight ID closes the downstream connection
  (`BoundGenericUpstream::appendUpstreamRequest`;
  `IntegrationTest.MultipleRequestsWithSameStreamId`).

**Inferred**
- CQL's `int16` stream ID, including negatives, fits by casting.
- Memory per in-flight request is an `ActiveStream` plus an `UpstreamRequest`,
  each with a `StreamInfoImpl`. At tens of thousands in flight on one
  connection this is a large multiple of what a bespoke stream table needs. Not
  measured.

### Extra B. v5 segment framing switching on mid-connection: works with caveats

**Verified**
- `decode(Buffer::Instance&, bool)` gives the codec the raw byte stream and
  `encode()` writes raw bytes through `writeToConnection`. The framework does
  not look at wire framing.
- Each codec sees both directions of its own connection: the server codec
  decodes `STARTUP` and encodes the `READY`/`AUTHENTICATE` reply; the client
  codec encodes `STARTUP` and decodes the reply. `encode()` is synchronous
  ("the generic proxy will assume this is sync encoding", `GP/interface/codec.h`).

**Inferred**
- Each codec can flip to segment mode independently at the right frame, so the
  switch needs no coordination between them.
- Caveats: `encode()` is called once per frame, so the codec emits one segment
  per frame unless it adds its own batching, where a server packs several small
  frames into one segment. Every frame is re-segmented in both directions, so
  CRC24 and CRC32 are verified and recomputed on every hop; untouched segments
  cannot be forwarded as they arrived. A bespoke inline filter can forward a
  whole segment unchanged when no frame in it is altered.
- Relevance: Cassandra 5 is the only target and gocql negotiates v5 by default
  (PLAN §2), so v5 is the hot path from the first release, not a later phase.

### Extra C. Header-only zero-copy forwarding (PLAN §4.1): does not fit

**Verified**
- There is no way to hand bytes to the other side except as a `StreamFrame`
  through an `ActiveStream`. The filter's `onData` always returns
  `StopIteration` (`Filter::onData`, `GP/proxy.cc`).
- `encode()` takes `const StreamFrame&`, so a frame that owns its body buffer
  can only give it up through a `mutable` member or a `const_cast`. Neither
  in-tree codec forwards raw bodies; both re-serialize.
- `Buffer::OwnedImpl::move(rhs, length)` copies when `length` ends inside a
  slice (`source/common/buffer/buffer_impl.cc`, the partial-slice branch calls
  `add(data, copy_size)`), so carving individual frames out of the read buffer
  copies the bytes of any frame that does not end on a slice boundary.

**Inferred**
- A codec can avoid *parsing* the body (header-only decode), but it cannot
  avoid the per-frame object, the per-stream machinery of item 7, or, for
  small frames sharing a slice, a copy. That is not the fast path §4.1 and §6.1
  describe.
- Workaround cost: none available inside the framework; the pass-through path
  would have to be added to `generic_proxy` itself.

**Bespoke comparison (verified mechanism, inferred fit).** A `Network::Filter`
may return `FilterStatus::Continue` from `onData`/`onWrite` and leave the buffer
for `tcp_proxy` to move slice-by-slice (`ConnectionImpl::write`,
`source/common/network/connection_impl.cc`: after the write filters return
`Continue`, `write_buffer_->move(data)`). `postgres_proxy` does exactly this
(`PostgresFilter::onData`/`onWrite`). To withhold or replace bytes the filter
drains the buffer and uses `injectReadDataToFilterChain` /
`injectWriteDataToFilterChain` (`envoy/network/filter.h`); `postgres_proxy`
uses the write-side injection for its error reply.

---

## 4. PLAN.md claims checked

| PLAN claim | Result |
|---|---|
| §3: `generic_proxy` supplies a codec extension point, L7 filter chain, route matching, upstream handling with a bound mode, access logs, tracing, stats | **Correct**, all present at this SHA. |
| §3 **[verify location, stability, codec API]** | Location: **core** (`source/extensions/...`), not contrib. Stability: **alpha**, protos work-in-progress. Codec API: as listed in §2 above. |
| §3 item 1: bound upstream "opened when the downstream connection starts" | **Not how `generic_proxy` does it.** It opens on the first request. Harmless for CQL. |
| §3: "If items 1–6 fit and 7 passes, use generic_proxy" | Item 5 does not fit, so the condition fails without needing item 7. |
| Task framing: redis/postgres/mysql as one kind of "bespoke filter" | They are two different designs. Redis is a terminal filter with a shared pool and lives in core. Postgres and MySQL are inline filters in front of `tcp_proxy` and live in contrib. The second design is the one to copy. |
| §4.4: node port → node via per-node clusters or subset LB on metadata | **Feasible** with `tcp_proxy` (`metadata_match`) and also with the generic router (`envoy.lb` dynamic metadata). |
| §7 P2/P7: codec for v4 first, v5 framing in "breadth" | Not an Envoy claim, but it conflicts with PLAN §2 and the Cassandra-5-only decision: default drivers negotiate v5, so v5 segments are on the hot path from the MVP. |

---

## 5. Unverified until there is a build environment

1. **All of item 7's numbers.** Allocation counts are from reading; the
   microsecond estimate, the throughput gap and per-stream memory are guesses.
2. **The recommended bespoke shape end to end.** The pieces are verified
   individually (`Continue` pass-through, `injectReadDataToFilterChain`,
   `injectWriteDataToFilterChain`, `tcp_proxy` bound upstream). Not verified
   together: swallowing one request in `onData` and injecting a local `ERROR`
   toward the client while `tcp_proxy` keeps the connection open. In-tree,
   `postgres_proxy` injects an error and then closes the connection, so there is
   no precedent for the keep-open case.
3. **Ordering of injected local replies** relative to upstream responses that
   are mid-write, especially inside v5 segments.
4. **`tcp_proxy` behaviours not read in depth:** exact flow-control semantics
   with an inline filter that holds back partial frames; whether
   `receive_before_connect` / `max_early_data_bytes` are needed or useful; what
   upstream-host information is available to a per-request access log.
5. **If `tcp_proxy` proves too rigid** (for example, if the node must be chosen
   after reading `STARTUP`), the fallback is a terminal filter that owns its
   upstream through the TCP connection pool, as `GP/router/upstream.h`
   (`UpstreamBase`) does. Not designed here.
6. **`generic_proxy` runtime behaviour** described from code only: the
   bound-mode route-timeout teardown, the dropped unknown-stream frame, and the
   unbounded buffering were read, not reproduced.
7. **Upstream intent.** No upstream issues, PRs or design docs were read, so
   whether server push or flow control is planned for `generic_proxy` is
   unknown.
