// libFuzzer harness for the CQL codec.
//
// Input layout: byte 0 selects the mode, byte 1 seeds the chunking, the rest is wire data.
//   mode bit 0     direction (0 request, 1 response)
//   mode bits 1-2  0 legacy frames, 1 v5 segments, 2 v5 LZ4 segments, 3 whole connection
//   mode bit 3     segment modes only: the data is not raw wire bytes but a list of records
//                  (control byte: bit 7 self-contained, bits 0-6 length; then the payload)
//                  that the harness wraps into segments with correct CRCs, so mutations
//                  reach the code behind the CRC checks
// In "whole connection" mode the data is a list of records, each one control byte (bit 7:
// 0 request / 1 response, bits 0-6: length) followed by that many bytes, fed through
// ConnectionCodec so the handshake-driven framing switch is exercised.
//
// Properties checked (abort on violation), besides the sanitizers:
//   1. Decoding does not depend on how the input is chunked, nor on the body mode: the
//      same frames come out, followed by the same error (or none).
//   2. Any body the typed parsers accept serializes back to exactly the same bytes.
//   3. Re-encoding the decoded frames and decoding again yields the same frames.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

#include "cql_codec/connection.h"
#include "cql_codec/messages.h"

using namespace cql;

namespace {

[[noreturn]] void die(const char* what) {
  std::fprintf(stderr, "PROPERTY VIOLATED: %s\n", what);
  std::abort();
}

struct Rec {
  FrameHeader h;
  Buffer body;
  bool operator==(const Rec& o) const {
    return h.version == o.h.version && h.response == o.h.response && h.flags == o.h.flags &&
           h.stream == o.h.stream && h.opcode == o.h.opcode && h.length == o.h.length &&
           body == o.body;
  }
};

void checkTyped(const FrameHeader& h, Bytes body) {
  if (h.version > kMaxVersion) {
    return;
  }
  BodyPrefix prefix;
  Bytes message;
  Message msg;
  if (parseBodyPrefix(h, body, prefix, message) && parseMessage(h, message, msg)) {
    Buffer again;
    serializeBodyPrefix(h, prefix, again);
    serializeMessage(h, msg, again);
    if (again.size() != body.size() || !std::equal(again.begin(), again.end(), body.begin())) {
      die("typed body does not re-serialize to the same bytes");
    }
    if (const auto* r = std::get_if<Result>(&msg); r && r->kind == ResultKind::Rows) {
      RowReader rr(r->rows.row_data);
      Value cell;
      int64_t n = 0;
      while (rr.next(cell)) {
        n++;
      }
      if (n != int64_t{r->rows.row_count} * r->rows.metadata.column_count) {
        die("row cell count does not match the metadata");
      }
    }
    if (const auto* a = std::get_if<AuthToken>(&msg); a && a->token.hasData()) {
      PlainCredentials creds;
      parsePlainCredentials(a->token.data, creds);
    }
  }
  // Decompressors have no oracle here; they just must not misbehave.
  Buffer plain;
  decompressBody(Compression::Lz4, body, 1 << 20, plain);
  decompressBody(Compression::Snappy, body, 1 << 20, plain);
}

class Sink : public FrameSink {
public:
  Sink(BodyMode mode, bool typed) : mode_(mode), typed_(typed) {}
  BodyMode onHeader(const FrameHeader&) override {
    chunk_.clear();
    return mode_;
  }
  void onFrame(const Frame& f) override { add(f.header, f.body); }
  void onBodyChunk(const FrameHeader& h, Bytes chunk, bool last) override {
    chunk_.insert(chunk_.end(), chunk.begin(), chunk.end());
    if (last) {
      add(h, chunk_);
    }
  }
  void onSegmentEnd(const SegmentInfo&) override { segment_ends.push_back(frames.size()); }
  bool onUnsupportedVersion(const FrameHeader& h) override { return h.version & 1; }

  std::vector<Rec> frames;
  std::vector<size_t> segment_ends; // frames.size() at each segment end

private:
  void add(const FrameHeader& h, Bytes body) {
    if (h.length != body.size()) {
      die("body size differs from the header length");
    }
    frames.push_back({h, Buffer(body.begin(), body.end())});
    if (typed_) {
      checkTyped(h, body);
    }
  }
  BodyMode mode_;
  bool typed_;
  Buffer chunk_;
};

DecoderConfig config() {
  DecoderConfig c;
  c.max_frame_size = 1 << 20;
  return c;
}

struct Outcome {
  std::vector<Rec> frames;
  std::vector<size_t> segment_ends;
  ErrorCode error = ErrorCode::Ok;
};

Outcome runSingle(Direction dir, Framing framing, Bytes data, BodyMode mode, uint32_t seed,
                  bool typed) {
  FrameDecoder d(dir, config());
  d.setFraming(framing);
  Sink sink(mode, typed);
  Status s;
  if (seed == 0) {
    s = d.decode(data, sink);
  } else {
    uint32_t x = seed;
    for (size_t p = 0; p < data.size() && s.ok();) {
      x = x * 1103515245 + 12345;
      const size_t n = std::min<size_t>(1 + (x >> 16) % (seed % 64 + 1), data.size() - p);
      s = d.decode(data.subspan(p, n), sink);
      p += n;
    }
  }
  return {std::move(sink.frames), std::move(sink.segment_ends), s.code};
}

void fuzzSingle(Direction dir, Framing framing, Bytes data, uint8_t seed) {
  const Outcome ref = runSingle(dir, framing, data, BodyMode::Buffered, 0, true);
  const Outcome chunked = runSingle(dir, framing, data, BodyMode::Buffered, seed | 1u, false);
  const Outcome streamed = runSingle(dir, framing, data, BodyMode::Streamed, seed | 1u, false);
  const Outcome bytewise = runSingle(dir, framing, data, BodyMode::Streamed, 64, false);
  for (const Outcome* o : {&chunked, &streamed, &bytewise}) {
    if (!(o->frames == ref.frames) || o->error != ref.error) {
      die("result depends on chunking or body mode");
    }
  }
  // Re-encode what was decoded and decode it again.
  Buffer wire;
  if (framing == Framing::Legacy) {
    for (const Rec& r : ref.frames) {
      appendFrame(wire, r.h, r.body);
    }
  } else {
    SegmentEncoder enc(wire, framing);
    size_t next_end = 0;
    for (size_t i = 0; i < ref.frames.size(); i++) {
      enc.addFrame(ref.frames[i].h, ref.frames[i].body);
      while (next_end < ref.segment_ends.size() && ref.segment_ends[next_end] <= i + 1) {
        if (ref.segment_ends[next_end] == i + 1) {
          enc.flush();
        }
        next_end++;
      }
    }
    enc.flush();
  }
  // Forwarded frames of unsupported versions need the same sink decision; Sink is stateless
  // about that, so a second pass sees the same frames.
  const Outcome again = runSingle(dir, framing, wire, BodyMode::Buffered, 0, false);
  if (again.error != ErrorCode::Ok || !(again.frames == ref.frames)) {
    die("re-encoded stream does not decode to the same frames");
  }
}

struct ConnOutcome {
  std::vector<Rec> req, resp;
  ErrorCode req_error = ErrorCode::Ok, resp_error = ErrorCode::Ok;
};

// `split` > 0 feeds each record in pieces of that size.
ConnOutcome runConnection(Bytes data, BodyMode mode, size_t split, bool typed) {
  ConnectionCodec codec(config());
  Sink req(mode, typed), resp(mode, typed);
  ConnOutcome out;
  size_t p = 0;
  while (p < data.size()) {
    const uint8_t ctl = data[p++];
    const size_t n = std::min<size_t>(ctl & 0x7F, data.size() - p);
    const Bytes chunk = data.subspan(p, n);
    p += n;
    const bool response = ctl & 0x80;
    for (size_t q = 0; q < n || (q == 0 && n == 0);) {
      const size_t m = split ? std::min(split, n - q) : n;
      const Bytes piece = chunk.subspan(q, m);
      if (response) {
        out.resp_error = codec.onResponseData(piece, resp).code;
      } else {
        out.req_error = codec.onRequestData(piece, req).code;
      }
      q += m;
      if (n == 0) {
        break;
      }
    }
    // Release anything the request side was holding for the handshake.
    if (codec.requestBacklog() > 0 && out.req_error == ErrorCode::Ok) {
      out.req_error = codec.onRequestData({}, req).code;
    }
  }
  out.req = std::move(req.frames);
  out.resp = std::move(resp.frames);
  return out;
}

void fuzzConnection(Bytes data, uint8_t seed) {
  const ConnOutcome ref = runConnection(data, BodyMode::Buffered, 0, true);
  const ConnOutcome split = runConnection(data, BodyMode::Streamed, seed % 5 + 1, false);
  if (!(split.req == ref.req) || !(split.resp == ref.resp) || split.req_error != ref.req_error ||
      split.resp_error != ref.resp_error) {
    die("connection result depends on chunking or body mode");
  }
}

} // namespace

namespace {
Buffer wrapSegments(Bytes data, Framing framing) {
  Buffer wire;
  size_t p = 0;
  while (p < data.size()) {
    const uint8_t ctl = data[p++];
    const size_t n = std::min<size_t>(ctl & 0x7F, data.size() - p);
    appendSegment(wire, data.subspan(p, n), ctl & 0x80, framing);
    p += n;
  }
  return wire;
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) {
    return 0;
  }
  const uint8_t mode = data[0];
  const uint8_t seed = data[1];
  const Bytes wire(data + 2, size - 2);
  const Direction dir = (mode & 1) ? Direction::Response : Direction::Request;
  switch ((mode >> 1) & 3) {
  case 0:
    fuzzSingle(dir, Framing::Legacy, wire, seed);
    break;
  case 1:
  case 2: {
    const Framing framing = ((mode >> 1) & 3) == 1 ? Framing::Segments : Framing::SegmentsLz4;
    if (mode & 8) {
      const Buffer wrapped = wrapSegments(wire, framing);
      fuzzSingle(dir, framing, wrapped, seed);
    } else {
      fuzzSingle(dir, framing, wire, seed);
    }
    break;
  }
  case 3:
    fuzzConnection(wire, seed);
    break;
  }
  return 0;
}
