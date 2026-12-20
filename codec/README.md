# cql_codec

CQL native protocol codec (v3, v4, v5) for the Envoy CQL proxy. C++20, standard library
only, no Envoy dependencies. See PLAN.md §4.1.

## Build and test

There is no CMake on the dev machine, so the build is a plain Makefile (GNU make, g++;
clang++ for the fuzzer). Output goes to `build/` (git-ignored).

```sh
make                 # build/libcql_codec.a and build/codec_test
make test            # all tests, against ../fixtures
make test-asan       # same, with ASan + UBSan
make test-lz4-ref    # read the LZ4 compressor's output back with the system's liblz4
build/codec_test ../fixtures fixtures_round_trip   # one test (substring match)

make fuzz            # build/decoder_fuzz (libFuzzer + ASan + UBSan)
make fuzz-run FUZZ_SECONDS=60   # seed build/corpus from ../fixtures, then fuzz
build/decoder_fuzz -max_len=8192 build/corpus      # fuzz without a time limit
```

The fuzzer links clang's bundled libc++ (`-stdlib=libc++`), because clang 18 cannot parse
the C++20 headers of GCC 16's libstdc++. Override with `make fuzz FUZZ_STDLIB=`.

## Layout

| File | What |
|---|---|
| `src/cql_codec/types.h` | `FrameHeader`, opcodes, flags, `Status` |
| `src/cql_codec/wire.h` | `Reader` / `put*` for `[string]`, `[bytes]`, `[value]`, maps |
| `src/cql_codec/frame.{h,cc}` | 9-byte header encode/decode, `appendFrame`, `appendCompressedFrame`, v5 `appendSegment` / `SegmentEncoder`, CRC24 / CRC32, LZ4 compression and decompression, snappy decompression |
| `src/cql_codec/decoder.{h,cc}` | `FrameDecoder`: streaming decoder for one direction (legacy frames, v5 segments, v5 LZ4 segments), with the stream offsets of frames, segments and boundaries |
| `src/cql_codec/connection.{h,cc}` | `ConnectionCodec`: both directions plus the STARTUP tracking that drives the v5 switch to segments |
| `src/cql_codec/messages.{h,cc}` | Typed body parsers and serializers |
| `test/` | Fixture round trips, framing edge cases, message bodies (own mini harness); `lz4_crosscheck.py` for `make test-lz4-ref` |
| `fuzz/` | libFuzzer harness and seed-corpus generator |

All sources are flat under `src/cql_codec/` and include each other as `"cql_codec/x.h"`,
so they can move into one Bazel `cc_library` unchanged.

## Using it

```cpp
class MySink : public cql::FrameSink {
  // Per frame: inspect the body (Buffered) or just pass it along (Streamed).
  cql::BodyMode onHeader(const cql::FrameHeader& h) override;
  void onFrame(const cql::Frame& f) override;                         // Buffered
  void onBodyChunk(const cql::FrameHeader&, cql::Bytes, bool last) override;  // Streamed
  void onSegmentEnd(const cql::SegmentInfo&) override;                // v5 only
};

cql::ConnectionCodec codec(config);          // config.max_frame_size, version range
codec.onRequestData(bytes_from_client, request_sink);
codec.onResponseData(bytes_from_server, response_sink);
```

- Input may arrive in any chunking. A frame (or v5 segment) that lies wholly inside one
  input buffer is handed out as a view into that buffer; only a unit split across calls is
  copied. In `Streamed` mode a body is never buffered (v5: one verified segment at a time).
- The frame length is checked against `max_frame_size` on the header, before body bytes
  are accepted. Versions below 3 are always refused; versions above `max_version` are
  refused unless the sink opts in through `onUnsupportedVersion` (drivers probe with DSE
  versions 0x41/0x42 and need the server's Protocol_error to step down).
- `ConnectionCodec` parses STARTUP, and when the server answers a v5 STARTUP with READY or
  AUTHENTICATE it switches both decoders to segments (LZ4 format if STARTUP asked for
  `COMPRESSION=lz4`). The request decoder is paused between a v5 STARTUP and its answer.
  STARTUP is always buffered by the codec, but the sink gets it in the body mode its
  `onHeader()` returned (one `onFrame()`, or one `onBodyChunk(last = true)` with the whole
  body), however the frame was split across `onRequestData()` calls.
- To write: `appendFrame` (v3/v4), `SegmentEncoder` (v5). Flushing the encoder on every
  `onSegmentEnd` reproduces the sender's segmentation byte for byte (uncompressed format;
  see "Compression" for the LZ4 format).
- Bodies: `parseBodyPrefix` strips tracing id / warnings / custom payload according to the
  frame flags, then `parseMessage` (or a specific `parseX`) gives a typed view. Parsed
  messages point into the body. Parsers are strict (unknown flags, unknown kinds and
  trailing bytes fail); whatever they accept serializes back to the same bytes.

## Stream offsets and where a reply may be inserted

Each `FrameDecoder` numbers the bytes of its direction from 0, the first byte ever passed
to `decode()`. Offsets belong to the byte stream alone: they are the same however the input
is cut into calls, in either body mode, and with or without `pause()`. Only the moment a
callback fires depends on those. Bytes fed to a decoder that has already failed are not
counted.

| Call | Meaning |
|---|---|
| `bytesReceived()` | Bytes passed to `decode()` so far (offset of the next byte to arrive). |
| `bytesConsumed()` | Offset up to which the stream has been dispatched. Between calls: `bytesReceived() - bufferedBytes()`. In a callback: the end of what that callback accounts for (legacy: end of the header in `onHeader`, of the chunk in `onBodyChunk`, of the frame in `onFrame`; v5: the end of the segment being processed). |
| `framePosition()` | `{begin, end, end_known, payload_offset}` of the frame most recently started. Legacy: the frame's own bytes, `end = begin + 9 + length`, known already in `onHeader()`, also for a Streamed body that has not arrived. v5: `begin` / `end` are the start of the segment holding the frame's first byte and the end of the segment holding its last; `end` is unknown (`end_known == false`) for a frame that spans segments until the callback that ends it. `payload_offset` is where the frame header sits in the uncompressed payload of the segment at `begin`. |
| `SegmentInfo::wire_begin`, `wire_end`, `boundary` | Delivered with `onSegmentEnd()`: the segment's extent, and whether no frame is left partially delivered at `wire_end`. |
| `lastBoundary()` | The greatest offset up to `bytesConsumed()` at which nothing is partially delivered: the stream may end there, or complete frames (legacy) or complete segments (v5) of one's own may be inserted there. Legacy: the end of the last complete frame. v5: the end of the last segment after which no multi-segment frame is open; the end of a frame inside a segment that holds more frames is **not** such a point. Starts at 0, advances just before the callback that ends a legacy frame and just before `onSegmentEnd()`, and stays valid after a failure. `atBoundary()` is `lastBoundary() == bytesReceived()`. |

What is inserted at a boundary must use the framing of the bytes that follow it. Between
`decode()` calls that is `framing()`. Inside a callback it may not be settled:
`ConnectionCodec` switches to segments right after the callback that ends the reply to
STARTUP, which is itself a boundary. While the request decoder is paused behind a v5
STARTUP, the framing after its boundary is not known yet either.

Two ways to use this:

```cpp
// Pass-through direction: split the buffer just read at the last boundary inside it.
const uint64_t base = decoder.bytesReceived();
codec.onResponseData(data, sink);
if (decoder.lastBoundary() >= base) {
  const size_t cut = decoder.lastBoundary() - base;   // forward data[0, cut), then the reply
  // framed for decoder.framing(), then data[cut, end)
}
// Otherwise the buffer ended inside a frame; in legacy framing framePosition().end already
// says where the next boundary will be.
```

To stop exactly at the next boundary instead (to take a direction over, or to change what
the callbacks do from there on), call `pause()` from the callback in which the boundary
advances: the end-of-frame callback in legacy framing, `onSegmentEnd()` with `boundary` set
in v5. `decode()` returns with the rest of the input held, `lastBoundary() ==
bytesConsumed()` is the cut, and `resume()` followed by `decode({}, sink)` dispatches what
was held.

## Compression

- **LZ4, v5:** `appendSegment` and `SegmentEncoder` compress each segment in
  `Framing::SegmentsLz4` and send it compressed only if that made it smaller; otherwise it
  is stored (uncompressed length 0), as the spec prescribes. Pass `compress = false` for
  stored segments throughout.
- **LZ4, v3/v4:** `appendCompressedFrame(out, header, plain_body, codec.compression())`
  writes the body as a 4-byte big-endian uncompressed length plus an LZ4 block and sets the
  compression flag, if that makes the frame smaller; otherwise it writes the plain body and
  clears the flag. STARTUP and OPTIONS are never compressed. `compressBody` /
  `lz4CompressBlock` are the pieces underneath.
- **Snappy (v3/v4 only):** decompression only. `appendCompressedFrame` with
  `Compression::Snappy` clears the flag and sends the body uncompressed. That is legal on a
  snappy-negotiated connection because the flag is per frame; such rewritten frames are
  simply larger.
- The compressor is a greedy single-pass hash-table matcher written for this library (no
  third-party code). It runs in linear time, honours the block format's end-of-block rules
  (last 5 bytes literal, no match starting in the last 12 bytes, offsets up to 65535), and
  never emits more than `lz4CompressBound(n)` bytes. It makes different choices than the
  drivers' and Cassandra's compressors, so a captured LZ4 stream does not re-encode byte
  for byte; it decodes to the same frames.

## Coverage

Typed bodies: STARTUP, OPTIONS, READY, SUPPORTED, AUTHENTICATE, AUTH_RESPONSE,
AUTH_CHALLENGE, AUTH_SUCCESS (plus SASL PLAIN token), QUERY and EXECUTE with all query
parameters (positional and named values, null/unset, paging, serial consistency, timestamp,
v5 keyspace and now-in-seconds), PREPARE, BATCH, REGISTER, RESULT (Void, Rows with metadata
and row cells, Set_keyspace, Prepared with pk_indexes, Schema_change), EVENT, ERROR with the
per-code fields.

Not implemented: snappy compression (decompression only), CQL value decoding by column
type, protocol v6.
