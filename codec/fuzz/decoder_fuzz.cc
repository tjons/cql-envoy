// libFuzzer harness for the CQL codec.
//
// Input layout: byte 0 selects the mode, byte 1 seeds the chunking, the rest is wire data.
//   mode bit 0     direction (0 request, 1 response)
//   mode bits 1-2  0 legacy frames, 1 v5 segments, 2 v5 LZ4 segments, 3 whole connection
//   mode bit 3     segment modes only: the data is not raw wire bytes but a list of records
//                  (control byte: bit 7 self-contained, bits 0-6 length; then the payload)
//                  that the harness wraps into segments with correct CRCs, so mutations
//                  reach the code behind the CRC checks
//   mode bit 4     compressor mode, overrides the others: the data is plain input for the
//                  LZ4 compressor (seed bit 7: repeated up to 64 times first, to get inputs
//                  larger than one v5 segment out of a small fuzz input)
// In "whole connection" mode the data is a list of records, each one control byte (bit 7:
// 0 request / 1 response, bits 0-6: length) followed by that many bytes, fed through
// ConnectionCodec so the handshake-driven framing switch is exercised.
//
// Properties checked (abort on violation), besides the sanitizers:
//   1. Decoding does not depend on how the input is chunked, nor on the body mode: the
//      same frames come out, followed by the same error (or none).
//   2. Any body the typed parsers accept serializes back to exactly the same bytes.
//   3. Re-encoding the decoded frames and decoding again yields the same frames (in the
//      LZ4 segment format this goes through the compressor).
//   4. Stream offsets: the positions reported for frames and segments and the sequence of
//      boundaries are the same for every chunking and body mode; between decode() calls
//      bytesConsumed() == bytesReceived() - bufferedBytes() and atBoundary() is the same as
//      lastBoundary() == bytesReceived(); units tile the stream. A frame (legacy) or
//      segment (v5) of our own inserted at any reported boundary decodes in place and
//      leaves everything else as it was, including the error the stream ends with.
//   5. Compressor: whatever lz4CompressBlock() emits stays within lz4CompressBound(), obeys
//      the block format's end-of-block rules, and decompresses to the input; the same
//      through appendCompressedFrame() (v4 body form) and through SegmentEncoder in the LZ4
//      segment format, where a segment is compressed only if that made it smaller.
#include <algorithm>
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

// Offsets reported for a frame (at its end) or a segment.
struct Pos {
  uint64_t begin, end;
  uint32_t payload_offset;
  bool flag; // frame: arrived in a segment; segment: SegmentInfo::boundary
  bool operator==(const Pos& o) const {
    return begin == o.begin && end == o.end && payload_offset == o.payload_offset && flag == o.flag;
  }
};
// A value lastBoundary() took, and how many frames were complete by then.
struct Boundary {
  uint64_t offset;
  size_t frames;
  bool segmented;
  bool operator==(const Boundary& o) const {
    return offset == o.offset && frames == o.frames && segmented == o.segmented;
  }
};

class Sink : public FrameSink {
public:
  Sink(BodyMode mode, bool typed, const FrameDecoder* decoder = nullptr)
      : mode_(mode), typed_(typed), d_(decoder) {}
  BodyMode onHeader(const FrameHeader& h) override {
    chunk_.clear();
    if (d_) {
      const FramePosition& p = d_->framePosition();
      header_pos_ = p;
      if (d_->framing() == Framing::Legacy) {
        if (!p.end_known || p.end != p.begin + kFrameHeaderSize + h.length ||
            d_->bytesConsumed() != p.begin + kFrameHeaderSize || d_->lastBoundary() != p.begin) {
          die("legacy frame position is wrong at onHeader");
        }
      } else if (p.end_known && p.end != d_->bytesConsumed()) {
        die("segment frame position is wrong at onHeader");
      }
    }
    return mode_;
  }
  void onFrame(const Frame& f) override { add(f.header, f.body); }
  void onBodyChunk(const FrameHeader& h, Bytes chunk, bool last) override {
    chunk_.insert(chunk_.end(), chunk.begin(), chunk.end());
    if (last) {
      add(h, chunk_);
    }
  }
  void onSegmentEnd(const SegmentInfo& s) override {
    segment_ends.push_back(frames.size());
    if (!d_) {
      return;
    }
    const uint64_t prev_end = segment_pos.empty() ? first_segment_begin_ : segment_pos.back().end;
    if (s.wire_end - s.wire_begin != s.wire_size || s.wire_end != d_->bytesConsumed() ||
        (!segment_pos.empty() && s.wire_begin != prev_end) || (s.self_contained && !s.boundary) ||
        (d_->lastBoundary() == s.wire_end) != s.boundary) {
      die("segment position is wrong");
    }
    // The shrink rule, as far as a receiver can see it (stored payloads have equal sizes).
    const size_t hsize = d_->framing() == Framing::SegmentsLz4 ? kSegmentHeaderSizeLz4 : kSegmentHeaderSize;
    if (!s.compressed && s.wire_size != hsize + s.payload_size + kSegmentTrailerSize) {
      die("stored segment size is wrong");
    }
    for (size_t i = seg_first_frame_; i < frame_pos.size(); i++) {
      if (frame_pos[i].end != s.wire_end || frame_pos[i].begin > s.wire_begin) {
        die("a frame does not end with the segment that completed it");
      }
    }
    seg_first_frame_ = frame_pos.size();
    segment_pos.push_back({s.wire_begin, s.wire_end, 0, s.boundary});
    if (s.boundary) {
      boundaries.push_back({s.wire_end, frames.size(), true});
    }
  }
  bool onUnsupportedVersion(const FrameHeader& h) override { return h.version & 1; }

  std::vector<Rec> frames;
  std::vector<size_t> segment_ends; // frames.size() at each segment end
  std::vector<Pos> frame_pos, segment_pos;
  std::vector<Boundary> boundaries;

private:
  void add(const FrameHeader& h, Bytes body) {
    if (h.length != body.size()) {
      die("body size differs from the header length");
    }
    frames.push_back({h, Buffer(body.begin(), body.end())});
    if (typed_) {
      checkTyped(h, body);
    }
    if (!d_) {
      return;
    }
    const FramePosition& p = d_->framePosition();
    const bool segmented = d_->framing() != Framing::Legacy;
    if (!p.end_known || p.begin != header_pos_.begin || p.payload_offset != header_pos_.payload_offset ||
        (header_pos_.end_known && header_pos_.end != p.end) || p.end != d_->bytesConsumed()) {
      die("frame position is wrong at the end of the frame");
    }
    frame_pos.push_back({p.begin, p.end, p.payload_offset, segmented});
    if (!segmented) {
      if (d_->lastBoundary() != p.end) {
        die("the end of a legacy frame is not a boundary");
      }
      boundaries.push_back({p.end, frames.size(), false});
      seg_first_frame_ = frame_pos.size();
    } else if (d_->lastBoundary() > p.begin) {
      die("boundary inside a segment");
    }
  }
  BodyMode mode_;
  bool typed_;
  const FrameDecoder* d_;
  Buffer chunk_;
  FramePosition header_pos_;
  size_t seg_first_frame_ = 0;
  uint64_t first_segment_begin_ = 0;
};

// What must hold between two decode() calls.
void checkBetweenCalls(const FrameDecoder& d, uint64_t fed, uint64_t& last_boundary) {
  if (d.lastBoundary() < last_boundary) {
    die("lastBoundary() went backwards");
  }
  last_boundary = d.lastBoundary();
  if (!d.status().ok()) {
    return;
  }
  if (d.bytesReceived() != fed || d.bytesConsumed() != d.bytesReceived() - d.bufferedBytes() ||
      d.lastBoundary() > d.bytesConsumed()) {
    die("offset bookkeeping is inconsistent between calls");
  }
  if (d.atBoundary() != (d.lastBoundary() == d.bytesReceived())) {
    die("atBoundary() disagrees with lastBoundary()");
  }
}

DecoderConfig config() {
  DecoderConfig c;
  c.max_frame_size = 1 << 20;
  return c;
}

struct Outcome {
  std::vector<Rec> frames;
  std::vector<size_t> segment_ends;
  ErrorCode error = ErrorCode::Ok;
  std::vector<Pos> frame_pos, segment_pos;
  std::vector<Boundary> boundaries;
  uint64_t last_boundary = 0;
};

Outcome runSingle(Direction dir, Framing framing, Bytes data, BodyMode mode, uint32_t seed,
                  bool typed) {
  FrameDecoder d(dir, config());
  d.setFraming(framing);
  Sink sink(mode, typed, &d);
  Status s;
  uint64_t last_boundary = 0;
  if (seed == 0) {
    s = d.decode(data, sink);
    checkBetweenCalls(d, data.size(), last_boundary);
  } else {
    uint32_t x = seed;
    for (size_t p = 0; p < data.size() && s.ok();) {
      x = x * 1103515245 + 12345;
      const size_t n = std::min<size_t>(1 + (x >> 16) % (seed % 64 + 1), data.size() - p);
      s = d.decode(data.subspan(p, n), sink);
      p += n;
      checkBetweenCalls(d, p, last_boundary);
    }
  }
  // Units tile the stream: frames in legacy framing, segments in v5.
  uint64_t at = 0;
  for (const Pos& p : framing == Framing::Legacy ? sink.frame_pos : sink.segment_pos) {
    if (p.begin != at || p.end <= p.begin || p.end > data.size()) {
      die("reported units do not tile the stream");
    }
    at = p.end;
  }
  if (s.ok() && d.atBoundary() && at != data.size()) {
    die("reported units do not cover a stream that ended cleanly");
  }
  return {std::move(sink.frames),    std::move(sink.segment_ends), s.code,
          std::move(sink.frame_pos), std::move(sink.segment_pos),  std::move(sink.boundaries),
          d.lastBoundary()};
}

// Inserts a frame of our own at one of the reported boundaries (or at offset 0) and checks
// that it comes out in place with everything else unchanged.
void fuzzSplice(Direction dir, Framing framing, Bytes data, const Outcome& ref, uint8_t seed) {
  Boundary at{0, 0, framing != Framing::Legacy};
  if (!ref.boundaries.empty() && seed % (ref.boundaries.size() + 1) != 0) {
    at = ref.boundaries[seed % (ref.boundaries.size() + 1) - 1];
  }
  FrameHeader h;
  h.version = 4;
  h.response = dir == Direction::Response;
  h.stream = 0x7EEE;
  h.opcode = static_cast<uint8_t>(dir == Direction::Response ? Opcode::Result : Opcode::Query);
  const Buffer body(1 + seed % 40, seed);
  Buffer own;
  if (framing == Framing::Legacy) {
    appendFrame(own, h, body);
  } else {
    Buffer payload;
    appendFrame(payload, h, body);
    appendSegment(own, payload, true, framing, seed & 1);
  }
  Buffer spliced(data.begin(), data.begin() + static_cast<ptrdiff_t>(at.offset));
  spliced.insert(spliced.end(), own.begin(), own.end());
  spliced.insert(spliced.end(), data.begin() + static_cast<ptrdiff_t>(at.offset), data.end());
  const Outcome got = runSingle(dir, framing, spliced, BodyMode::Buffered, seed | 1u, false);
  h.length = static_cast<uint32_t>(body.size());
  std::vector<Rec> want = ref.frames;
  want.insert(want.begin() + static_cast<ptrdiff_t>(at.frames), Rec{h, body});
  if (got.error != ref.error || !(got.frames == want)) {
    die("a frame inserted at a reported boundary changed how the stream decodes");
  }
  if (got.last_boundary != ref.last_boundary + own.size()) {
    die("boundaries did not shift by the size of the inserted unit");
  }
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
    if (!(o->frame_pos == ref.frame_pos) || !(o->segment_pos == ref.segment_pos) ||
        !(o->boundaries == ref.boundaries) || o->last_boundary != ref.last_boundary) {
      die("reported offsets depend on chunking or body mode");
    }
  }
  fuzzSplice(dir, framing, data, ref, seed);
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
  std::vector<Pos> req_pos, resp_pos, req_seg, resp_seg;
  uint64_t req_boundary = 0, resp_boundary = 0;
};

// `split` > 0 feeds each record in pieces of that size.
ConnOutcome runConnection(Bytes data, BodyMode mode, size_t split, bool typed) {
  ConnectionCodec codec(config());
  Sink req(mode, typed, &codec.request()), resp(mode, typed, &codec.response());
  ConnOutcome out;
  uint64_t fed_req = 0, fed_resp = 0;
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
    (response ? fed_resp : fed_req) += n;
    checkBetweenCalls(codec.request(), fed_req, out.req_boundary);
    checkBetweenCalls(codec.response(), fed_resp, out.resp_boundary);
  }
  out.req_pos = std::move(req.frame_pos);
  out.resp_pos = std::move(resp.frame_pos);
  out.req_seg = std::move(req.segment_pos);
  out.resp_seg = std::move(resp.segment_pos);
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
  if (!(split.req_pos == ref.req_pos) || !(split.resp_pos == ref.resp_pos) ||
      !(split.req_seg == ref.req_seg) || !(split.resp_seg == ref.resp_seg) ||
      split.req_boundary != ref.req_boundary || split.resp_boundary != ref.resp_boundary) {
    die("connection offsets depend on chunking or body mode");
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

namespace {

// Strict reading of an LZ4 block, written independently of lz4DecompressBlock(): it also
// enforces the end-of-block rules that the reference decoder relies on.
bool lz4StrictDecode(Bytes in, size_t expect_size, Buffer& out) {
  out.clear();
  size_t ip = 0, last_match_start = 0;
  bool any_match = false;
  for (;;) {
    if (ip >= in.size()) {
      return false;
    }
    const uint8_t token = in[ip++];
    size_t lit = token >> 4;
    if (lit == 15) {
      uint8_t b;
      do {
        if (ip >= in.size()) {
          return false;
        }
        b = in[ip++];
        lit += b;
      } while (b == 255);
    }
    if (lit > in.size() - ip) {
      return false;
    }
    out.insert(out.end(), in.begin() + static_cast<ptrdiff_t>(ip),
               in.begin() + static_cast<ptrdiff_t>(ip + lit));
    ip += lit;
    if (ip == in.size()) {
      return (token & 0x0F) == 0 && (!any_match || (lit >= 5 && last_match_start + 12 <= out.size())) &&
             out.size() == expect_size;
    }
    if (in.size() - ip < 2) {
      return false;
    }
    const size_t offset = in[ip] | static_cast<size_t>(in[ip + 1]) << 8;
    ip += 2;
    if (offset == 0 || offset > out.size()) {
      return false;
    }
    size_t mlen = token & 0x0F;
    if (mlen == 15) {
      uint8_t b;
      do {
        if (ip >= in.size()) {
          return false;
        }
        b = in[ip++];
        mlen += b;
      } while (b == 255);
    }
    mlen += 4;
    any_match = true;
    last_match_start = out.size();
    if (mlen > expect_size - std::min(expect_size, out.size())) {
      return false;
    }
    for (size_t i = 0; i < mlen; i++) {
      out.push_back(out[out.size() - offset]);
    }
  }
}

void fuzzCompressor(Bytes data, uint8_t mode, uint8_t seed) {
  Buffer big;
  Bytes plain = data;
  if ((seed & 0x80) && !data.empty()) {
    const size_t copies = 1 + seed % 64;
    for (size_t i = 0; i < copies; i++) {
      big.insert(big.end(), data.begin(), data.end());
      if (i % 3 == 2) {
        big.push_back(static_cast<uint8_t>(i)); // shift the repeats off a fixed period
      }
    }
    plain = big;
  }

  // The bare block.
  Buffer block;
  if (!lz4CompressBlock(plain, block)) {
    die("lz4CompressBlock refused a small input");
  }
  if (block.size() > lz4CompressBound(plain.size())) {
    die("compressed block exceeds lz4CompressBound");
  }
  Buffer back(plain.size());
  if (!lz4DecompressBlock(block, back.data(), back.size()) ||
      !std::equal(plain.begin(), plain.end(), back.begin())) {
    die("block does not decompress to the input");
  }
  Buffer strict;
  if (!lz4StrictDecode(block, plain.size(), strict) ||
      !std::equal(plain.begin(), plain.end(), strict.begin())) {
    die("block breaks the LZ4 format rules");
  }

  // v4 body form.
  Buffer cbody;
  if (!compressBody(Compression::Lz4, plain, cbody) ||
      !decompressBody(Compression::Lz4, cbody, plain.size(), back) ||
      !std::equal(plain.begin(), plain.end(), back.begin()) || back.size() != plain.size()) {
    die("compressBody does not round-trip");
  }
  const Direction dir = (mode & 1) ? Direction::Response : Direction::Request;
  FrameHeader h;
  h.version = 4;
  h.response = dir == Direction::Response;
  h.flags = static_cast<uint8_t>(seed & 0x0F);
  h.stream = 5;
  h.opcode = static_cast<uint8_t>(dir == Direction::Response ? Opcode::Result : Opcode::Query);
  {
    Buffer wire = {0xEE};
    const bool compressed = appendCompressedFrame(wire, h, plain, Compression::Lz4);
    const FrameHeader got = decodeFrameHeader(wire.data() + 1);
    const Bytes body = Bytes(wire).subspan(1 + kFrameHeaderSize);
    if (wire[0] != 0xEE || got.length != body.size() ||
        compressed != ((got.flags & FrameFlags::Compression) != 0) ||
        (got.flags | FrameFlags::Compression) != (h.flags | FrameFlags::Compression) ||
        got.stream != h.stream || got.opcode != h.opcode) {
      die("appendCompressedFrame wrote a wrong header");
    }
    if (compressed) {
      if (body.size() >= plain.size() || !decompressBody(Compression::Lz4, body, plain.size(), back) ||
          back.size() != plain.size() || !std::equal(plain.begin(), plain.end(), back.begin())) {
        die("appendCompressedFrame body does not round-trip or did not shrink");
      }
    } else if (body.size() != plain.size() || !std::equal(plain.begin(), plain.end(), body.begin())) {
      die("appendCompressedFrame changed an uncompressed body");
    }
  }

  // v5 LZ4 segments: the input cut into frames, flushed here and there.
  h.version = 5;
  h.flags = 0;
  std::vector<Rec> want;
  Buffer wire;
  {
    SegmentEncoder enc(wire, Framing::SegmentsLz4, !(mode & 2));
    uint32_t x = seed | 0x100u;
    for (size_t p = 0; p < plain.size() || want.empty();) {
      x = x * 1103515245 + 12345;
      size_t n = (x >> 16) % 3 == 0 ? plain.size() - p : (x >> 18) % 2000;
      n = std::min(n, plain.size() - p);
      h.length = static_cast<uint32_t>(n);
      want.push_back({h, Buffer(plain.begin() + static_cast<ptrdiff_t>(p),
                                plain.begin() + static_cast<ptrdiff_t>(p + n))});
      enc.addFrame(h, plain.subspan(p, n));
      if ((x >> 20) % 4 == 0) {
        enc.flush();
      }
      p += n;
    }
    enc.flush();
  }
  class SegSink : public Sink {
  public:
    using Sink::Sink;
    void onSegmentEnd(const SegmentInfo& s) override {
      Sink::onSegmentEnd(s);
      const size_t on_wire = s.wire_size - kSegmentHeaderSizeLz4 - kSegmentTrailerSize;
      if (s.compressed ? on_wire >= s.payload_size : on_wire != s.payload_size) {
        die("a segment was sent compressed although it did not shrink");
      }
      compressed += s.compressed ? 1 : 0;
    }
    size_t compressed = 0;
  };
  DecoderConfig cfg;
  cfg.max_frame_size = 4u << 20;
  FrameDecoder d(dir, cfg);
  d.setFraming(Framing::SegmentsLz4);
  SegSink sink((seed & 1) ? BodyMode::Streamed : BodyMode::Buffered, false, &d);
  Status st;
  const size_t step = (seed & 2) ? 1 + seed % 97 : wire.size() + 1;
  for (size_t p = 0; p < wire.size() && st.ok(); p += step) {
    st = d.decode(Bytes(wire).subspan(p, std::min(step, wire.size() - p)), sink);
  }
  if (!st.ok() || !d.atBoundary() || !(sink.frames == want) || d.lastBoundary() != wire.size()) {
    die("LZ4 segments written by SegmentEncoder do not decode to the same frames");
  }
  if ((mode & 2) && sink.compressed != 0) {
    die("SegmentEncoder compressed although told not to");
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) {
    return 0;
  }
  const uint8_t mode = data[0];
  const uint8_t seed = data[1];
  const Bytes wire(data + 2, size - 2);
  if (mode & 0x10) {
    fuzzCompressor(wire, mode, seed);
    return 0;
  }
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
