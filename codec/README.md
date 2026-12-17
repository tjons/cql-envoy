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
| `src/cql_codec/frame.{h,cc}` | 9-byte header encode/decode, `appendFrame`, v5 `appendSegment` / `SegmentEncoder`, CRC24 / CRC32, LZ4 and snappy decompression |
| `src/cql_codec/decoder.{h,cc}` | `FrameDecoder`: streaming decoder for one direction (legacy frames, v5 segments, v5 LZ4 segments) |
| `src/cql_codec/connection.{h,cc}` | `ConnectionCodec`: both directions plus the STARTUP tracking that drives the v5 switch to segments |
| `src/cql_codec/messages.{h,cc}` | Typed body parsers and serializers |
| `test/` | Fixture round trips, framing edge cases, message bodies (own mini harness) |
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
- To write: `appendFrame` (v3/v4), `SegmentEncoder` (v5). Flushing the encoder on every
  `onSegmentEnd` reproduces the sender's segmentation byte for byte.
- Bodies: `parseBodyPrefix` strips tracing id / warnings / custom payload according to the
  frame flags, then `parseMessage` (or a specific `parseX`) gives a typed view. Parsed
  messages point into the body. Parsers are strict (unknown flags, unknown kinds and
  trailing bytes fail); whatever they accept serializes back to the same bytes.

## Coverage

Typed bodies: STARTUP, OPTIONS, READY, SUPPORTED, AUTHENTICATE, AUTH_RESPONSE,
AUTH_CHALLENGE, AUTH_SUCCESS (plus SASL PLAIN token), QUERY and EXECUTE with all query
parameters (positional and named values, null/unset, paging, serial consistency, timestamp,
v5 keyspace and now-in-seconds), PREPARE, BATCH, REGISTER, RESULT (Void, Rows with metadata
and row cells, Set_keyspace, Prepared with pk_indexes, Schema_change), EVENT, ERROR with the
per-code fields.

Not implemented: compression on the write side (frames this library writes are
uncompressed; in the v5 LZ4 format payloads are stored uncompressed, which the format
allows), CQL value decoding by column type, protocol v6.
