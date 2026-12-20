// Round-trips every captured connection in fixtures/ through the codec.
//
// Each stream is decoded and re-encoded three ways (one byte at a time, one frame/segment
// at a time, the whole stream as one buffer) and in both body modes (buffered frames,
// streamed chunks). The re-encoded bytes must equal the capture, the frame headers must
// match the golden summary written by tools/cqldump.py, and every body must survive a
// typed parse + serialize unchanged.
//
// The same runs check the stream offsets the decoder reports (identical in every feed and
// body mode, and consistent with the captured bytes), splice a locally made frame into the
// response stream at every reported boundary, and push every body and every segment through
// the LZ4 compressor and back.
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>

#include "cql_codec/connection.h"
#include "cql_codec/messages.h"
#include "test.h"

namespace fs = std::filesystem;
using namespace cql;

namespace {

Buffer readFile(const fs::path& p) {
  std::ifstream f(p, std::ios::binary);
  return Buffer(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

struct FrameRec {
  FrameHeader header;
  Buffer body;
  bool operator==(const FrameRec& o) const {
    return header.version == o.header.version && header.response == o.header.response &&
           header.flags == o.header.flags && header.stream == o.header.stream &&
           header.opcode == o.header.opcode && header.length == o.header.length &&
           body == o.body;
  }
};

// Offsets reported for one frame: at its onHeader() and at the callback that ends it.
struct FramePos {
  uint64_t begin = 0, end = 0, end_at_header = 0;
  bool end_known_at_header = false;
  uint32_t payload_offset = 0;
  bool segmented = false;
  bool operator==(const FramePos&) const = default;
};
struct SegmentPos {
  uint64_t begin = 0, end = 0;
  bool boundary = false, self_contained = false;
  bool operator==(const SegmentPos&) const = default;
};

struct TypedStats {
  std::map<std::string, int> parsed;       // by "OPCODE" or "RESULT/kind"
  std::map<std::string, int> failed;       // typed parse failed or did not round-trip
  int compressed_bodies = 0;               // v3/v4 bodies with the compression flag
  int decompressed = 0;                    // ... that decompressed and parsed
  void merge(const TypedStats& o) {
    for (auto& [k, v] : o.parsed) parsed[k] += v;
    for (auto& [k, v] : o.failed) failed[k] += v;
    compressed_bodies += o.compressed_bodies;
    decompressed += o.decompressed;
  }
};

// Decodes one direction: records frames, re-encodes them, checks typed round trips.
class Recorder : public FrameSink {
public:
  Recorder(ConnectionCodec& codec, FrameDecoder& decoder, BodyMode mode)
      : codec_(codec), decoder_(decoder), mode_(mode) {}

  BodyMode onHeader(const FrameHeader& h) override {
    chunk_body_.clear();
    const FramePosition& p = decoder_.framePosition();
    const bool segmented = decoder_.framing() != Framing::Legacy;
    cur_ = FramePos{p.begin, 0, p.end, p.end_known, p.payload_offset, segmented};
    if (!segmented) {
      // Legacy: the whole extent is known from the header, before any body byte.
      CHECK(p.end_known);
      CHECK_EQ(p.end, p.begin + kFrameHeaderSize + h.length);
      CHECK_EQ(decoder_.bytesConsumed(), p.begin + kFrameHeaderSize);
      CHECK_EQ(decoder_.lastBoundary(), p.begin);
    }
    return mode_;
  }
  void onFrame(const Frame& f) override {
    CHECK(f.framing == decoder_.framing());
    handle(f.header, f.body);
  }
  void onBodyChunk(const FrameHeader& h, Bytes chunk, bool last) override {
    chunk_body_.insert(chunk_body_.end(), chunk.begin(), chunk.end());
    if (decoder_.framing() == Framing::Legacy) {
      // The chunk ends at bytesConsumed(); the frame is not a boundary until its last chunk.
      CHECK_EQ(decoder_.bytesConsumed(),
               cur_.begin + kFrameHeaderSize + chunk_body_.size());
      CHECK_EQ(decoder_.lastBoundary(), last ? cur_.end_at_header : cur_.begin);
    }
    if (last) {
      handle(h, chunk_body_);
    }
  }
  bool onUnsupportedVersion(const FrameHeader&) override {
    unsupported_versions++;
    return true; // forward, as a proxy that lets the server answer would
  }
  void onSegmentEnd(const SegmentInfo& s) override {
    segments++;
    compressed_segments += s.compressed ? 1 : 0;
    multi_frame_segments += frames_in_segment_ > 1 ? 1 : 0;
    non_self_contained += s.self_contained ? 0 : 1;
    frames_in_segment_ = 0;
    if (encoder_) {
      encoder_->flush();
    }
    if (lz4_encoder_) {
      lz4_encoder_->flush();
    }
    wire_pos_ += s.wire_size;
    boundaries.push_back(wire_pos_);

    CHECK_EQ(s.wire_end, wire_pos_);
    CHECK_EQ(s.wire_end - s.wire_begin, uint64_t{s.wire_size});
    CHECK_EQ(decoder_.bytesConsumed(), s.wire_end);
    CHECK(s.boundary || !s.self_contained);
    CHECK_EQ(decoder_.lastBoundary() == s.wire_end, s.boundary);
    // Frames that ended in this segment end at its end.
    for (size_t i = seg_first_frame_; i < positions.size(); i++) {
      CHECK_EQ(positions[i].end, s.wire_end);
      CHECK(positions[i].begin <= s.wire_begin);
      CHECK(!s.self_contained || positions[i].begin == s.wire_begin);
    }
    seg_first_frame_ = positions.size();
    segment_positions.push_back({s.wire_begin, s.wire_end, s.boundary, s.self_contained});
    if (s.boundary) {
      injection_points.push_back(s.wire_end);
    }
  }

  // Also write the segment-framed part of the stream again in the LZ4 format, whatever
  // format it arrived in.
  void alsoEncodeLz4() { want_lz4_ = true; }

  std::vector<FrameRec> frames;
  Buffer out;                     // re-encoded stream
  std::vector<size_t> boundaries; // input offsets at which a frame / segment ends
  std::vector<FramePos> positions;          // one per frame, as reported by the decoder
  std::vector<SegmentPos> segment_positions; // one per segment
  std::vector<uint64_t> injection_points;    // every value lastBoundary() took
  Buffer out_lz4;                 // alsoEncodeLz4(): the segment-framed frames, LZ4 format
  std::vector<FrameRec> segment_frames; // alsoEncodeLz4(): the frames written to out_lz4
  TypedStats typed;
  int segments = 0, compressed_segments = 0, multi_frame_segments = 0, non_self_contained = 0;
  int unsupported_versions = 0;

private:
  void handle(const FrameHeader& h, Bytes body) {
    CHECK_EQ(size_t{h.length}, body.size());
    frames.push_back({h, Buffer(body.begin(), body.end())});
    const Framing framing = decoder_.framing();
    const FramePosition& p = decoder_.framePosition();
    CHECK(p.end_known);
    CHECK_EQ(p.begin, cur_.begin);
    cur_.end = p.end;
    positions.push_back(cur_);
    if (framing == Framing::Legacy) {
      appendFrame(out, h, body);
      wire_pos_ += kFrameHeaderSize + body.size();
      boundaries.push_back(wire_pos_);
      CHECK_EQ(p.end, wire_pos_);
      CHECK_EQ(decoder_.bytesConsumed(), p.end);
      CHECK_EQ(decoder_.lastBoundary(), p.end);
      injection_points.push_back(p.end);
      seg_first_frame_ = positions.size();
    } else {
      if (!encoder_) {
        encoder_.emplace(out, framing);
      }
      encoder_->addFrame(h, body);
      frames_in_segment_++;
      // Inside a segment the end of a frame is not a boundary.
      CHECK(decoder_.lastBoundary() <= p.begin);
      if (want_lz4_) {
        if (!lz4_encoder_) {
          lz4_encoder_.emplace(out_lz4, Framing::SegmentsLz4);
        }
        lz4_encoder_->addFrame(h, body);
        segment_frames.push_back(frames.back());
      }
    }
    checkTyped(h, body);
  }

  void checkTyped(const FrameHeader& h, Bytes body) {
    std::string key = opcodeName(h.opcode) ? opcodeName(h.opcode) : "?";
    Buffer plain;
    if (h.version > kMaxVersion) {
      typed.parsed["(unsupported-version probes, body not parsed)"]++;
      return;
    }
    const bool compressed = (h.flags & FrameFlags::Compression) && h.version < 5;
    if (compressed) {
      typed.compressed_bodies++;
      if (!decompressBody(codec_.compression(), body, 64 << 20, plain)) {
        typed.failed[key + " (decompress)"]++;
        return;
      }
      body = plain;
    }
    BodyPrefix prefix;
    Bytes message;
    Message msg;
    if (!parseBodyPrefix(h, body, prefix, message) || !parseMessage(h, message, msg)) {
      typed.failed[key + " (parse)"]++;
      return;
    }
    Buffer again;
    serializeBodyPrefix(h, prefix, again);
    serializeMessage(h, msg, again);
    if (again.size() != body.size() || !std::equal(again.begin(), again.end(), body.begin())) {
      typed.failed[key + " (reserialize)"]++;
      return;
    }
    if (const auto* r = std::get_if<Result>(&msg)) {
      static const char* kinds[] = {"?", "Void", "Rows", "Set_keyspace", "Prepared",
                                    "Schema_change"};
      key += std::string("/") + kinds[r->kind >= 1 && r->kind <= 5 ? r->kind : 0];
    }
    if (const auto* e = std::get_if<Error>(&msg)) {
      char buf[16];
      std::snprintf(buf, sizeof buf, "/0x%04x", e->code);
      key += buf;
    }
    if (const auto* ev = std::get_if<Event>(&msg)) {
      key += "/" + std::string(ev->type);
    }
    if (!prefix.warnings.empty()) {
      typed.parsed["(frames with warnings)"]++;
    }
    if (prefix.tracing_id) {
      typed.parsed["(frames with tracing id)"]++;
    }
    typed.parsed[key]++;
    typed.decompressed += compressed ? 1 : 0;
  }

  ConnectionCodec& codec_;
  FrameDecoder& decoder_;
  BodyMode mode_;
  Buffer chunk_body_;
  std::optional<SegmentEncoder> encoder_;
  std::optional<SegmentEncoder> lz4_encoder_;
  bool want_lz4_ = false;
  FramePos cur_;
  size_t seg_first_frame_ = 0;
  int frames_in_segment_ = 0;
  size_t wire_pos_ = 0;
};

enum class Feed { Bytewise, Units, Whole };
const char* feedName(Feed f) {
  return f == Feed::Bytewise ? "byte-at-a-time" : f == Feed::Units ? "frame-at-a-time" : "one-buffer";
}

struct Run {
  ConnectionCodec codec;
  Recorder req, resp;
  Status req_status, resp_status;
  Run(BodyMode mode)
      : req(codec, codec.request(), mode), resp(codec, codec.response(), mode) {}
};

std::vector<size_t> chunkEnds(Feed feed, size_t size, const std::vector<size_t>& units) {
  std::vector<size_t> ends;
  if (feed == Feed::Bytewise) {
    for (size_t i = 1; i <= size; i++) ends.push_back(i);
  } else if (feed == Feed::Units) {
    ends = units;
  } else if (size > 0) {
    ends.push_back(size);
  }
  return ends;
}

// Feeds both directions. Requests go first; when the request decoder pauses after a v5
// STARTUP, responses are fed until the server's reply releases it, as a proxy would.
void feedConnection(Run& run, Bytes req, Bytes resp, const std::vector<size_t>& req_ends,
                    const std::vector<size_t>& resp_ends) {
  size_t qi = 0, ri = 0, qpos = 0, rpos = 0;
  // Offset bookkeeping that must hold between any two decode calls.
  auto checkOffsets = [](const FrameDecoder& d, size_t fed) {
    if (!d.status().ok()) {
      return;
    }
    CHECK_EQ(d.bytesReceived(), uint64_t{fed});
    CHECK_EQ(d.bytesConsumed(), d.bytesReceived() - d.bufferedBytes());
    CHECK(d.lastBoundary() <= d.bytesConsumed());
    CHECK_EQ(d.atBoundary(), d.lastBoundary() == d.bytesReceived());
  };
  auto feedResp = [&] {
    run.resp_status = run.codec.onResponseData(resp.subspan(rpos, resp_ends[ri] - rpos), run.resp);
    rpos = resp_ends[ri++];
    checkOffsets(run.codec.response(), rpos);
    checkOffsets(run.codec.request(), qpos);
  };
  while (qi < req_ends.size() && run.req_status.ok() && run.resp_status.ok()) {
    if (run.codec.request().paused()) {
      if (ri == resp_ends.size()) {
        break; // STARTUP never answered
      }
      feedResp();
      if (!run.codec.request().paused()) {
        run.req_status = run.codec.onRequestData({}, run.req); // release what was held
      }
      continue;
    }
    run.req_status = run.codec.onRequestData(req.subspan(qpos, req_ends[qi] - qpos), run.req);
    qpos = req_ends[qi++];
    checkOffsets(run.codec.request(), qpos);
  }
  while (ri < resp_ends.size() && run.resp_status.ok()) {
    feedResp();
  }
  if (run.req_status.ok()) {
    run.req_status = run.codec.onRequestData({}, run.req);
    checkOffsets(run.codec.request(), qpos);
  }
}

struct GoldenLine {
  int version, stream, length;
  std::string opcode, flags;
};

// Parses "> v5 s=   128 AUTH_RESPONSE  f=-   len=     21 ..." lines.
void readGolden(const fs::path& p, std::vector<GoldenLine>& req, std::vector<GoldenLine>& resp) {
  std::ifstream f(p);
  std::string line;
  while (std::getline(f, line)) {
    if (line.empty() || (line[0] != '>' && line[0] != '<')) {
      continue;
    }
    GoldenLine g;
    char op[32], fl[16];
    if (std::sscanf(line.c_str() + 1, " v%d s=%d %31s f=%15s len=%d", &g.version, &g.stream, op,
                    fl, &g.length) != 5) {
      CHECK_MSG(false, "unparseable golden line: " << line);
      continue;
    }
    g.opcode = op;
    g.flags = fl;
    (line[0] == '>' ? req : resp).push_back(g);
  }
}

std::string flagString(uint8_t flags) {
  std::string s;
  if (flags & FrameFlags::Compression) s += 'C';
  if (flags & FrameFlags::Tracing) s += 'T';
  if (flags & FrameFlags::CustomPayload) s += 'P';
  if (flags & FrameFlags::Warning) s += 'W';
  if (flags & FrameFlags::Beta) s += 'B';
  return s.empty() ? "-" : s;
}

void compareGolden(const std::string& what, const std::vector<FrameRec>& frames,
                   const std::vector<GoldenLine>& golden) {
  CHECK_MSG(frames.size() == golden.size(),
            what << ": " << frames.size() << " frames, golden has " << golden.size());
  for (size_t i = 0; i < std::min(frames.size(), golden.size()); i++) {
    const FrameHeader& h = frames[i].header;
    const GoldenLine& g = golden[i];
    const bool same = h.version == g.version && h.stream == g.stream &&
                      static_cast<int>(h.length) == g.length && g.opcode == opcodeName(h.opcode) &&
                      g.flags == flagString(h.flags);
    CHECK_MSG(same, what << ": frame " << i << " differs from the golden summary");
    if (!same) {
      return;
    }
  }
}

struct DirTotals {
  int conns = 0;
  size_t req_frames = 0, resp_frames = 0, req_bytes = 0, resp_bytes = 0;
  int segments = 0, compressed_segments = 0, multi_frame_segments = 0, non_self_contained = 0;
  int runs = 0, identical = 0, semantic_only = 0, unsupported_versions = 0;
  bool golden_checked = false;
  TypedStats typed;
  // Offsets.
  size_t positions_checked = 0, segment_positions_checked = 0, offset_runs_equal = 0;
  size_t injection_points = 0, spliced_ok = 0, spliced_conns = 0;
  // Compression.
  size_t bodies_compressed = 0, body_plain_bytes = 0, body_lz4_bytes = 0;
  size_t v4_frames_recompressed = 0, v4_frames_sent_compressed = 0;
  size_t lz4_segments_written = 0, lz4_segments_compressed = 0;
  size_t lz4_plain_bytes = 0, lz4_our_wire_bytes = 0, lz4_captured_wire_bytes = 0;
};

uint64_t le(const uint8_t* p, size_t n) {
  uint64_t v = 0;
  for (size_t i = 0; i < n; i++) {
    v |= uint64_t{p[i]} << (8 * i);
  }
  return v;
}

// Checks the offsets of the reference run against the captured bytes themselves, without
// going through the decoder: frames and segments must tile the stream, a frame header or a
// segment header must be found at every reported start.
void checkPositionsAgainstCapture(const std::string& what, const Recorder& r, Bytes wire,
                                  Framing framing, DirTotals& totals) {
  CHECK_EQ(r.positions.size(), r.frames.size());
  const size_t seg_hsize = framing == Framing::SegmentsLz4 ? kSegmentHeaderSizeLz4 : kSegmentHeaderSize;
  uint64_t at = 0;
  size_t si = 0;
  bool ok = true;
  for (size_t i = 0; i < r.positions.size() && ok; i++) {
    const FramePos& p = r.positions[i];
    const FrameHeader& h = r.frames[i].header;
    uint8_t raw[kFrameHeaderSize];
    encodeFrameHeader(h, raw);
    if (!p.segmented) {
      ok = p.begin == at && p.end == p.begin + kFrameHeaderSize + h.length && p.end <= wire.size() &&
           p.end_known_at_header && p.end_at_header == p.end && p.payload_offset == 0 &&
           std::memcmp(wire.data() + p.begin, raw, kFrameHeaderSize) == 0;
      at = p.end;
    } else {
      // Find the segment the frame starts in; segments are in stream order.
      while (si < r.segment_positions.size() && r.segment_positions[si].begin < p.begin) {
        si++;
      }
      ok = si < r.segment_positions.size() && r.segment_positions[si].begin == p.begin;
      if (ok) {
        const SegmentPos& sp = r.segment_positions[si];
        ok = sp.self_contained ? (p.end == sp.end && p.end_known_at_header && p.end_at_header == p.end)
                               : (p.payload_offset == 0 && p.end >= sp.end);
        // In the uncompressed format the frame header can be read straight off the wire
        // (unless a multi-segment frame's header is itself split, which needs < 9 bytes of
        // payload in a non-final segment and does not occur).
        if (ok && framing == Framing::Segments) {
          const size_t off = sp.begin + seg_hsize + p.payload_offset;
          ok = off + kFrameHeaderSize <= sp.end &&
               std::memcmp(wire.data() + off, raw, kFrameHeaderSize) == 0;
        }
      }
    }
    CHECK_MSG(ok, what << ": frame " << i << " is not where the decoder says (begin " << p.begin
                       << ", end " << p.end << ")");
    totals.positions_checked += ok ? 1 : 0;
  }
  // Segments start where the legacy frames stop and tile the rest of the stream; each
  // start holds a segment header whose length field agrees with the reported extent.
  for (size_t i = 0; i < r.segment_positions.size() && ok; i++) {
    const SegmentPos& sp = r.segment_positions[i];
    ok = sp.begin == at && sp.end <= wire.size() && sp.begin + seg_hsize <= sp.end;
    if (ok) {
      const uint64_t hdr = le(wire.data() + sp.begin, seg_hsize - 3);
      const uint64_t len = hdr & kMaxSegmentPayload;
      const bool self_contained = (hdr >> (framing == Framing::SegmentsLz4 ? 34 : 17)) & 1;
      ok = sp.end - sp.begin == seg_hsize + len + kSegmentTrailerSize &&
           self_contained == sp.self_contained &&
           le(wire.data() + sp.begin + seg_hsize - 3, 3) == crc24(wire.subspan(sp.begin, seg_hsize - 3));
    }
    CHECK_MSG(ok, what << ": segment " << i << " is not where the decoder says");
    at = sp.end;
    totals.segment_positions_checked += ok ? 1 : 0;
  }
  CHECK_MSG(!ok || at == wire.size(), what << ": reported units do not cover the stream");
  // Injection points are strictly increasing and each is the end of a frame (legacy) or of
  // a segment after which no frame is open.
  for (size_t i = 1; i < r.injection_points.size(); i++) {
    CHECK(r.injection_points[i - 1] < r.injection_points[i]);
  }
  CHECK(r.injection_points.empty() || r.injection_points.back() == wire.size());
}

// Writes the response stream again with a locally made ERROR frame inserted at offset 0 and
// at every boundary the decoder reported (framed for what follows that offset), and checks
// that the result decodes to the original frames with the inserted ones exactly in place.
void checkSplice(const std::string& what, const Run& ref, Bytes req, Bytes resp, DirTotals& totals) {
  const Recorder& r = ref.resp;
  const Framing seg_framing = ref.codec.response().framing();
  const uint64_t switch_at =
      r.segment_positions.empty() ? UINT64_MAX : r.segment_positions.front().begin;
  FrameHeader eh;
  eh.version = r.frames.empty() ? uint8_t{4} : std::min(r.frames[0].header.version, kMaxVersion);
  eh.response = true;
  eh.stream = 0x7EEE; // not a stream id any capture uses for STARTUP
  eh.opcode = static_cast<uint8_t>(Opcode::Error);
  Error e;
  e.code = ErrorCodes::Unauthorized;
  e.message = "inserted by the proxy";
  Buffer ebody;
  serializeError(e, eh.version, ebody);
  eh.length = static_cast<uint32_t>(ebody.size());
  const FrameRec inserted{eh, ebody};

  std::vector<uint64_t> points{0};
  points.insert(points.end(), r.injection_points.begin(), r.injection_points.end());
  Buffer spliced;
  std::vector<FrameRec> expect;
  size_t fi = 0;
  uint64_t prev = 0;
  for (uint64_t at : points) {
    spliced.insert(spliced.end(), resp.begin() + static_cast<ptrdiff_t>(prev),
                   resp.begin() + static_cast<ptrdiff_t>(at));
    prev = at;
    while (fi < r.frames.size() && r.positions[fi].end <= at) {
      expect.push_back(r.frames[fi++]);
    }
    if (at >= switch_at) {
      Buffer frame;
      appendFrame(frame, eh, ebody);
      appendSegment(spliced, frame, true, seg_framing);
    } else {
      appendFrame(spliced, eh, ebody);
    }
    expect.push_back(inserted);
  }
  CHECK(prev == resp.size() && fi == r.frames.size());
  Run run(BodyMode::Buffered);
  feedConnection(run, req, spliced, chunkEnds(Feed::Whole, req.size(), {}),
                 chunkEnds(Feed::Whole, spliced.size(), {}));
  const bool ok = run.req_status.ok() && run.resp_status.ok() && run.resp.frames == expect &&
                  run.req.frames == ref.req.frames && run.codec.response().atBoundary();
  CHECK_MSG(ok, what << ": response with a frame inserted at each of " << points.size()
                     << " boundaries does not decode as expected: " << run.resp_status.message);
  totals.injection_points += points.size();
  totals.spliced_ok += ok ? points.size() : 0;
  totals.spliced_conns++;
}

// Pushes every frame body of one direction through the LZ4 compressor: as a bare block, in
// the v3/v4 body form, and (v3/v4 frames) as a recompressed frame stream that must decode
// back to the same plain bodies. Also decodes the LZ4-format rendition of the segment part.
void checkCompression(const std::string& what, const Recorder& r, Direction dir,
                      Compression negotiated, DirTotals& totals, Buffer* recompressed_out) {
  Buffer block, plain, back, v4_stream;
  std::vector<FrameRec> v4_expect;
  for (const FrameRec& f : r.frames) {
    // The body as captured (possibly already compressed by the driver: incompressible input).
    block.clear();
    bool ok = lz4CompressBlock(f.body, block) && block.size() <= lz4CompressBound(f.body.size());
    back.assign(f.body.size(), 0);
    ok = ok && lz4DecompressBlock(block, back.data(), back.size()) && back == f.body;
    Buffer cbody;
    ok = ok && compressBody(Compression::Lz4, f.body, cbody) &&
         decompressBody(Compression::Lz4, cbody, f.body.size(), back) && back == f.body;
    CHECK_MSG(ok, what << ": a body of " << f.body.size() << " bytes does not survive LZ4");
    totals.bodies_compressed++;
    totals.body_plain_bytes += f.body.size();
    totals.body_lz4_bytes += block.size();

    if (f.header.version >= 5 || f.header.version < kMinVersion) {
      continue;
    }
    // v3/v4: recover the plain body, then write the frame as a rewriting proxy would.
    Bytes body = f.body;
    if (f.header.flags & FrameFlags::Compression) {
      if (!decompressBody(negotiated, body, 64 << 20, plain)) {
        CHECK_MSG(false, what << ": captured compressed body does not decompress");
        continue;
      }
      body = plain;
    }
    const bool compressed = appendCompressedFrame(v4_stream, f.header, body, Compression::Lz4);
    totals.v4_frames_recompressed++;
    totals.v4_frames_sent_compressed += compressed ? 1 : 0;
    FrameRec want{f.header, Buffer(body.begin(), body.end())};
    want.header.flags = static_cast<uint8_t>(want.header.flags & ~FrameFlags::Compression);
    want.header.length = static_cast<uint32_t>(body.size());
    v4_expect.push_back(std::move(want));
  }
  // Decode the recompressed v3/v4 stream with a bare decoder and undo the compression.
  struct Plain : FrameSink {
    void onFrame(const Frame& f) override {
      FrameRec rec{f.header, Buffer(f.body.begin(), f.body.end())};
      // (The Java driver sets the flag on v5 frames too, where it means nothing.)
      if ((f.header.flags & FrameFlags::Compression) && f.header.version < 5) {
        Buffer p;
        bad += decompressBody(Compression::Lz4, f.body, 64 << 20, p) ? 0 : 1;
        rec.body = std::move(p);
        rec.header.flags = static_cast<uint8_t>(rec.header.flags & ~FrameFlags::Compression);
        rec.header.length = static_cast<uint32_t>(rec.body.size());
      }
      frames.push_back(std::move(rec));
    }
    bool onUnsupportedVersion(const FrameHeader&) override { return true; }
    std::vector<FrameRec> frames;
    int bad = 0;
  };
  {
    FrameDecoder d(dir);
    Plain sink;
    const Status st = d.decode(v4_stream, sink);
    CHECK_MSG(st.ok() && sink.bad == 0 && d.atBoundary() && sink.frames == v4_expect,
              what << ": recompressed v3/v4 frames do not decode to the same bodies");
  }
  if (recompressed_out) {
    *recompressed_out = std::move(v4_stream);
  }
  if (!r.out_lz4.empty()) {
    FrameDecoder d(dir);
    d.setFraming(Framing::SegmentsLz4);
    struct Seg : Plain {
      void onSegmentEnd(const SegmentInfo& s) override {
        segments++;
        compressed += s.compressed ? 1 : 0;
        plain_bytes += s.payload_size;
        wire_bytes += s.wire_size;
      }
      size_t segments = 0, compressed = 0, plain_bytes = 0, wire_bytes = 0;
    } sink;
    const Status st = d.decode(r.out_lz4, sink);
    CHECK_MSG(st.ok() && d.atBoundary() && sink.frames == r.segment_frames,
              what << ": LZ4-format segments written by the encoder do not decode to the same frames: "
                   << st.message);
    CHECK_EQ(sink.segments, r.segment_positions.size());
    totals.lz4_segments_written += sink.segments;
    totals.lz4_segments_compressed += sink.compressed;
    totals.lz4_plain_bytes += sink.plain_bytes;
    totals.lz4_our_wire_bytes += sink.wire_bytes;
  }
}

void writeFile(const fs::path& p, const Buffer& b) {
  std::ofstream f(p, std::ios::binary);
  f.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
}

void runConnection(const fs::path& dir, const std::string& conn, DirTotals& totals) {
  const Buffer req = readFile(dir / (conn + ".request.bin"));
  const Buffer resp = readFile(dir / (conn + ".response.bin"));
  const std::string label = dir.filename().string() + "/" + conn;
  std::vector<GoldenLine> golden_req, golden_resp;
  readGolden(dir / (conn + ".txt"), golden_req, golden_resp);

  // Reference run: whole stream, buffered bodies. Also yields the unit boundaries.
  Run ref(BodyMode::Buffered);
  ref.req.alsoEncodeLz4();
  ref.resp.alsoEncodeLz4();
  feedConnection(ref, req, resp, chunkEnds(Feed::Whole, req.size(), {}),
                 chunkEnds(Feed::Whole, resp.size(), {}));
  CHECK_MSG(ref.req_status.ok(), label << " request: " << ref.req_status.message);
  CHECK_MSG(ref.resp_status.ok(), label << " response: " << ref.resp_status.message);
  if (!ref.req_status.ok() || !ref.resp_status.ok()) {
    return;
  }
  const bool lz4_segments = ref.codec.request().framing() == Framing::SegmentsLz4;

  totals.conns++;
  totals.req_frames += ref.req.frames.size();
  totals.resp_frames += ref.resp.frames.size();
  totals.req_bytes += req.size();
  totals.resp_bytes += resp.size();
  for (const Recorder* r : {&ref.req, &ref.resp}) {
    totals.segments += r->segments;
    totals.compressed_segments += r->compressed_segments;
    totals.multi_frame_segments += r->multi_frame_segments;
    totals.non_self_contained += r->non_self_contained;
    totals.unsupported_versions += r->unsupported_versions;
    totals.typed.merge(r->typed);
  }
  CHECK_MSG(!ref.req.boundaries.empty() && ref.req.boundaries.back() == req.size(),
            label << ": request boundaries do not cover the stream");
  CHECK_MSG(!ref.resp.boundaries.empty() && ref.resp.boundaries.back() == resp.size(),
            label << ": response boundaries do not cover the stream");

  // Offsets: against the captured bytes, then as injection points.
  const Framing final_framing = ref.codec.response().framing();
  checkPositionsAgainstCapture(label + " request", ref.req, req, final_framing, totals);
  checkPositionsAgainstCapture(label + " response", ref.resp, resp, final_framing, totals);
  checkSplice(label, ref, req, resp, totals);

  // Compression: every body, every segment.
  Buffer v4_req, v4_resp;
  checkCompression(label + " request", ref.req, Direction::Request, ref.codec.compression(),
                   totals, &v4_req);
  checkCompression(label + " response", ref.resp, Direction::Response, ref.codec.compression(),
                   totals, &v4_resp);
  if (lz4_segments) {
    for (const Recorder* r : {&ref.req, &ref.resp}) {
      for (const SegmentPos& sp : r->segment_positions) {
        totals.lz4_captured_wire_bytes += sp.end - sp.begin;
      }
    }
  }
  // For test/lz4_crosscheck.py: what this library wrote, to be read back by the reference
  // LZ4 implementation.
  if (const char* dump = std::getenv("CQL_CODEC_DUMP_DIR")) {
    const fs::path base = fs::path(dump) / (dir.filename().string() + "." + conn);
    if (!ref.req.out_lz4.empty() || !ref.resp.out_lz4.empty()) {
      writeFile(base.string() + ".request.v5lz4.bin", ref.req.out_lz4);
      writeFile(base.string() + ".response.v5lz4.bin", ref.resp.out_lz4);
    } else if (ref.codec.version() != 0 && ref.codec.version() < 5 &&
               ref.codec.compression() != Compression::Snappy) {
      writeFile(base.string() + ".request.v4lz4.bin", v4_req);
      writeFile(base.string() + ".response.v4lz4.bin", v4_resp);
    }
  }

  // The golden summary lists compressed v5 segments as opaque SEGMENT lines, so it cannot
  // be compared frame by frame for those captures.
  if (!lz4_segments) {
    compareGolden(label + " request", ref.req.frames, golden_req);
    compareGolden(label + " response", ref.resp.frames, golden_resp);
    totals.golden_checked = true;
  }

  for (Feed feed : {Feed::Bytewise, Feed::Units, Feed::Whole}) {
    for (BodyMode mode : {BodyMode::Buffered, BodyMode::Streamed}) {
      const std::string what =
          label + " [" + feedName(feed) + (mode == BodyMode::Buffered ? ", buffered]" : ", streamed]");
      Run run(mode);
      feedConnection(run, req, resp, chunkEnds(feed, req.size(), ref.req.boundaries),
                     chunkEnds(feed, resp.size(), ref.resp.boundaries));
      totals.runs++;
      CHECK_MSG(run.req_status.ok(), what << " request: " << run.req_status.message);
      CHECK_MSG(run.resp_status.ok(), what << " response: " << run.resp_status.message);
      CHECK_MSG(run.codec.request().atBoundary(), what << ": request stream ends inside a frame");
      CHECK_MSG(run.codec.response().atBoundary(), what << ": response stream ends inside a frame");
      const bool frames_same = run.req.frames == ref.req.frames && run.resp.frames == ref.resp.frames;
      CHECK_MSG(frames_same, what << ": frames differ from the reference run");
      const bool offsets_same =
          run.req.positions == ref.req.positions && run.resp.positions == ref.resp.positions &&
          run.req.segment_positions == ref.req.segment_positions &&
          run.resp.segment_positions == ref.resp.segment_positions &&
          run.req.injection_points == ref.req.injection_points &&
          run.resp.injection_points == ref.resp.injection_points;
      CHECK_MSG(offsets_same, what << ": reported offsets differ from the reference run");
      totals.offset_runs_equal += offsets_same ? 1 : 0;
      CHECK_MSG(run.req.typed.failed.empty() && run.resp.typed.failed.empty(),
                what << ": typed body round trip failed");

      if (!lz4_segments) {
        const bool same = run.req.out == req && run.resp.out == resp;
        CHECK_MSG(run.req.out == req, what << ": re-encoded request differs from the capture");
        CHECK_MSG(run.resp.out == resp, what << ": re-encoded response differs from the capture");
        totals.identical += same && frames_same ? 1 : 0;
        continue;
      }
      // LZ4 segments: this library's compressor makes other choices than the sender's, so
      // its output cannot match the capture byte for byte. Check that it decodes back to
      // the same frames instead.
      Run again(BodyMode::Buffered);
      feedConnection(again, run.req.out, run.resp.out,
                     chunkEnds(Feed::Whole, run.req.out.size(), {}),
                     chunkEnds(Feed::Whole, run.resp.out.size(), {}));
      const bool same = again.req_status.ok() && again.resp_status.ok() &&
                        again.req.frames == ref.req.frames && again.resp.frames == ref.resp.frames;
      CHECK_MSG(same, what << ": re-encoded stream does not decode to the same frames");
      totals.semantic_only += same && frames_same ? 1 : 0;
    }
  }
}

} // namespace

TEST(fixtures_round_trip) {
  if (g_fixtures_dir.empty() || !fs::is_directory(g_fixtures_dir)) {
    CHECK_MSG(false, "fixtures directory not given or missing: '" << g_fixtures_dir << "'");
    return;
  }
  std::vector<fs::path> dirs;
  for (const auto& e : fs::directory_iterator(g_fixtures_dir)) {
    if (e.is_directory()) {
      dirs.push_back(e.path());
    }
  }
  std::sort(dirs.begin(), dirs.end());
  CHECK(!dirs.empty());
  TypedStats all;
  std::printf("  %-20s %5s %11s %11s %9s %s\n", "fixture", "conns", "req frames", "resp frames",
              "segments", "result (6 runs per connection: 3 feeds x 2 body modes)");
  for (const auto& dir : dirs) {
    std::vector<std::string> conns;
    for (const auto& e : fs::directory_iterator(dir)) {
      const std::string name = e.path().filename().string();
      const std::string suffix = ".request.bin";
      if (name.size() > suffix.size() && name.ends_with(suffix)) {
        conns.push_back(name.substr(0, name.size() - suffix.size()));
      }
    }
    std::sort(conns.begin(), conns.end());
    if (conns.empty()) {
      std::printf("  %-20s no connNN.request.bin files, skipped\n", dir.filename().string().c_str());
      continue;
    }
    DirTotals t;
    for (const auto& c : conns) {
      runConnection(dir, c, t);
    }
    CHECK_MSG(t.conns == static_cast<int>(conns.size()),
              dir.filename().string() << ": not every connection decoded");
    char result[160];
    if (t.semantic_only > 0 || t.compressed_segments > 0) {
      std::snprintf(result, sizeof result,
                    "%d/%d decode + re-decode equal (LZ4 segments: %d of %d compressed; not byte-identical)",
                    t.semantic_only, t.runs, t.compressed_segments, t.segments);
    } else {
      std::snprintf(result, sizeof result, "%d/%d byte-identical%s%s", t.identical, t.runs,
                    t.golden_checked ? ", golden headers match" : "",
                    t.typed.compressed_bodies
                        ? " (compressed bodies kept opaque for re-encode)"
                        : "");
    }
    std::printf("  %-20s %5d %11zu %11zu %9d %s\n", dir.filename().string().c_str(), t.conns,
                t.req_frames, t.resp_frames, t.segments, result);
    if (t.typed.compressed_bodies) {
      std::printf("  %-20s       %d compressed v4 bodies, %d decompressed and parsed\n", "",
                  t.typed.compressed_bodies, t.typed.decompressed);
    }
    if (t.unsupported_versions) {
      std::printf("  %-20s       %d frames with an unsupported version (driver probes), forwarded\n",
                  "", t.unsupported_versions);
    }
    if (t.multi_frame_segments || t.non_self_contained) {
      std::printf("  %-20s       %d multi-frame segments, %d non-self-contained segments\n", "",
                  t.multi_frame_segments, t.non_self_contained);
    }
    std::printf("  %-20s       offsets: %zu frames + %zu segments located in the capture, %zu/%d runs "
                "report the same; %zu/%zu boundaries take an inserted frame\n",
                "", t.positions_checked, t.segment_positions_checked, t.offset_runs_equal, t.runs,
                t.spliced_ok, t.injection_points);
    CHECK_EQ(t.positions_checked, t.req_frames + t.resp_frames);
    CHECK_EQ(t.segment_positions_checked, static_cast<size_t>(t.segments));
    CHECK_EQ(t.offset_runs_equal, static_cast<size_t>(t.runs));
    CHECK_EQ(t.spliced_ok, t.injection_points);
    std::printf("  %-20s       lz4: %zu bodies round-trip (%zu -> %zu bytes)", "",
                t.bodies_compressed, t.body_plain_bytes, t.body_lz4_bytes);
    if (t.v4_frames_recompressed) {
      std::printf("; %zu v3/v4 frames rewritten, %zu compressed", t.v4_frames_recompressed,
                  t.v4_frames_sent_compressed);
    }
    if (t.lz4_segments_written) {
      std::printf("; %zu segments rewritten in LZ4 format, %zu compressed (%zu -> %zu wire bytes",
                  t.lz4_segments_written, t.lz4_segments_compressed, t.lz4_plain_bytes,
                  t.lz4_our_wire_bytes);
      if (t.lz4_captured_wire_bytes) {
        std::printf(", sender: %zu", t.lz4_captured_wire_bytes);
      }
      std::printf(")");
    }
    std::printf("\n");
    all.merge(t.typed);
  }
  std::printf("  typed bodies parsed and re-serialized identically (reference runs):\n");
  for (const auto& [k, v] : all.parsed) {
    std::printf("    %-34s %6d\n", k.c_str(), v);
  }
  for (const auto& [k, v] : all.failed) {
    std::printf("    FAILED %-27s %6d\n", k.c_str(), v);
  }
  CHECK(all.failed.empty());
}
