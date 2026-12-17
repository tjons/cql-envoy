// Framing edge cases: truncation, size limits, versions, CRCs, multi-segment frames,
// pause/resume and the connection-level handshake tracking.
#include <algorithm>
#include <cstring>
#include <random>

#include "cql_codec/connection.h"
#include "cql_codec/messages.h"
#include "test.h"

using namespace cql;

namespace {

struct Got {
  FrameHeader header;
  Buffer body;
  Framing framing;
};

class Collector : public FrameSink {
public:
  explicit Collector(BodyMode mode = BodyMode::Buffered) : mode_(mode) {}
  BodyMode onHeader(const FrameHeader&) override {
    headers++;
    chunk_.clear();
    return mode_;
  }
  void onFrame(const Frame& f) override {
    frames.push_back({f.header, Buffer(f.body.begin(), f.body.end()), f.framing});
    last_body_ptr = f.body.data();
    if (on_frame) {
      on_frame(f.header);
    }
  }
  void onBodyChunk(const FrameHeader& h, Bytes chunk, bool last) override {
    chunks++;
    max_chunk = std::max(max_chunk, chunk.size());
    chunk_.insert(chunk_.end(), chunk.begin(), chunk.end());
    if (last) {
      frames.push_back({h, chunk_, Framing::Legacy});
      if (on_frame) {
        on_frame(h);
      }
    }
  }
  void onSegmentEnd(const SegmentInfo& s) override { segments.push_back(s); }
  bool onUnsupportedVersion(const FrameHeader&) override { return forward_unsupported; }

  std::vector<Got> frames;
  std::vector<SegmentInfo> segments;
  std::function<void(const FrameHeader&)> on_frame;
  const uint8_t* last_body_ptr = nullptr;
  int headers = 0, chunks = 0;
  size_t max_chunk = 0;
  bool forward_unsupported = false;

private:
  BodyMode mode_;
  Buffer chunk_;
};

FrameHeader header(uint8_t version, Opcode op, int16_t stream = 1, bool response = false,
                   uint8_t flags = 0) {
  FrameHeader h;
  h.version = version;
  h.response = response;
  h.flags = flags;
  h.stream = stream;
  h.opcode = static_cast<uint8_t>(op);
  return h;
}

Buffer pattern(size_t n, uint32_t seed = 1) {
  Buffer b(n);
  uint32_t x = seed;
  for (auto& c : b) {
    x = x * 1664525 + 1013904223;
    c = static_cast<uint8_t>(x >> 24);
  }
  return b;
}

Buffer frame(const FrameHeader& h, Bytes body) {
  Buffer out;
  appendFrame(out, h, body);
  return out;
}

// A 9-byte header with an arbitrary raw length field and no body.
Buffer rawHeader(uint8_t version_byte, uint8_t opcode, uint32_t length) {
  return {version_byte, 0, 0, 1, opcode, static_cast<uint8_t>(length >> 24),
          static_cast<uint8_t>(length >> 16), static_cast<uint8_t>(length >> 8),
          static_cast<uint8_t>(length)};
}

Status feedChunks(FrameDecoder& d, Bytes data, FrameSink& sink, size_t chunk) {
  Status s;
  for (size_t p = 0; p < data.size() && s.ok(); p += chunk) {
    s = d.decode(data.subspan(p, std::min(chunk, data.size() - p)), sink);
  }
  return s;
}

} // namespace

TEST(crc_vectors) {
  // Values from tools/cqldump.py (crc24) and zlib seeded with FA 2D 55 CA (crc32).
  const uint8_t h3[] = {0x1e, 0x00, 0x02};
  const uint8_t z3[] = {0, 0, 0};
  const uint8_t h5[] = {1, 2, 3, 4, 5};
  CHECK_EQ(crc24(h3), 0x949a4bu);
  CHECK_EQ(crc24(z3), 0x7de777u);
  CHECK_EQ(crc24(h5), 0x319669u);
  CHECK_EQ(crc32Payload({}), 0x44777ed3u);
  CHECK_EQ(crc32Payload(asBytes("123456789")), 0xe2a261a7u);
}

TEST(header_encode_decode) {
  FrameHeader h = header(4, Opcode::Result, -1, true, FrameFlags::Warning | FrameFlags::Tracing);
  h.length = 0x01020304;
  uint8_t raw[kFrameHeaderSize];
  encodeFrameHeader(h, raw);
  const uint8_t want[] = {0x84, 0x0a, 0xff, 0xff, 0x08, 1, 2, 3, 4};
  CHECK(std::memcmp(raw, want, sizeof want) == 0);
  const FrameHeader back = decodeFrameHeader(raw);
  CHECK_EQ(int{back.version}, 4);
  CHECK(back.response);
  CHECK_EQ(int{back.stream}, -1);
  CHECK_EQ(back.length, 0x01020304u);
  CHECK_EQ(int{back.flags}, 0x0a);
}

TEST(truncated_frame_waits_for_more) {
  const Buffer body = pattern(100);
  const Buffer wire = frame(header(4, Opcode::Query), body);
  for (size_t cut : {size_t{0}, size_t{1}, size_t{8}, size_t{9}, size_t{50}, wire.size() - 1}) {
    FrameDecoder d(Direction::Request);
    Collector c;
    CHECK(d.decode(Bytes(wire).first(cut), c).ok());
    CHECK_EQ(c.frames.size(), size_t{0});
    // A partial header is held; once whole it is consumed and only body bytes are held.
    CHECK_EQ(d.bufferedBytes(), cut < 9 ? cut : cut - 9);
    CHECK_EQ(d.atBoundary(), cut == 0);
    CHECK_EQ(c.headers, cut >= 9 ? 1 : 0); // the header is announced as soon as it is whole
    CHECK(d.decode(Bytes(wire).subspan(cut), c).ok());
    CHECK_EQ(c.frames.size(), size_t{1});
    CHECK(c.frames[0].body == body);
    CHECK(d.atBoundary());
  }
}

TEST(truncated_frame_streamed) {
  const Buffer body = pattern(100);
  const Buffer wire = frame(header(4, Opcode::Query), body);
  FrameDecoder d(Direction::Request);
  Collector c(BodyMode::Streamed);
  CHECK(d.decode(Bytes(wire).first(60), c).ok());
  CHECK_EQ(c.chunks, 1);                    // the 51 body bytes available so far
  CHECK_EQ(d.bufferedBytes(), size_t{0});   // nothing is held back in streamed mode
  CHECK(!d.atBoundary());
  CHECK_EQ(c.frames.size(), size_t{0});
  CHECK(d.decode(Bytes(wire).subspan(60), c).ok());
  CHECK_EQ(c.frames.size(), size_t{1});
  CHECK(c.frames[0].body == body);
  CHECK(d.atBoundary());
}

TEST(zero_copy_when_frame_is_in_one_buffer) {
  Buffer wire = frame(header(4, Opcode::Query), pattern(64));
  appendFrame(wire, header(4, Opcode::Options, 2), {});
  appendFrame(wire, header(4, Opcode::Query, 3), pattern(32));
  FrameDecoder d(Direction::Request);
  Collector c;
  std::vector<const uint8_t*> ptrs;
  c.on_frame = [&](const FrameHeader&) { ptrs.push_back(c.last_body_ptr); };
  CHECK(d.decode(wire, c).ok());
  CHECK_EQ(c.frames.size(), size_t{3});
  CHECK(ptrs[0] == wire.data() + 9);            // view into the caller's buffer
  CHECK(ptrs[2] == wire.data() + 9 + 64 + 9 + 9);
  CHECK_EQ(d.bufferedBytes(), size_t{0});
}

TEST(oversize_length_rejected_on_header) {
  DecoderConfig cfg;
  cfg.max_frame_size = 1024;
  {
    FrameDecoder d(Direction::Request, cfg);
    Collector c;
    // Only the header is sent: the frame must be refused before any body arrives.
    const Status s = d.decode(rawHeader(0x04, 0x07, 1025), c);
    CHECK(s.code == ErrorCode::FrameTooLarge);
    CHECK_EQ(c.headers, 0);
    CHECK_EQ(int{d.lastHeader().stream}, 1);
    // The error is sticky.
    CHECK(d.decode(frame(header(4, Opcode::Options), {}), c).code == ErrorCode::FrameTooLarge);
    CHECK_EQ(c.frames.size(), size_t{0});
  }
  {
    FrameDecoder d(Direction::Request, cfg);
    Collector c;
    CHECK(d.decode(frame(header(4, Opcode::Query), pattern(1024)), c).ok());
    CHECK_EQ(c.frames.size(), size_t{1});
  }
  for (uint32_t len : {0x80000000u, 0xFFFFFFFFu, 0x7FFFFFFFu}) {
    FrameDecoder d(Direction::Request); // default limit (256 MiB)
    Collector c(BodyMode::Streamed);
    CHECK(d.decode(rawHeader(0x04, 0x07, len), c).code == ErrorCode::FrameTooLarge);
  }
  {
    // One header byte at a time: still refused on the ninth byte.
    FrameDecoder d(Direction::Request, cfg);
    Collector c;
    const Buffer h = rawHeader(0x04, 0x07, 4096);
    CHECK(feedChunks(d, Bytes(h).first(8), c, 1).ok());
    CHECK(d.decode(Bytes(h).subspan(8), c).code == ErrorCode::FrameTooLarge);
  }
}

TEST(bad_version_rejected) {
  for (uint8_t v : {uint8_t{0}, uint8_t{1}, uint8_t{2}, uint8_t{6}, uint8_t{0x41}, uint8_t{0x42},
                    uint8_t{0x7f}}) {
    FrameDecoder d(Direction::Request);
    Collector c;
    const Status s = d.decode(rawHeader(v, 0x05, 0), c);
    CHECK_MSG(s.code == ErrorCode::UnsupportedVersion, "version " << int{v});
    CHECK_EQ(c.frames.size(), size_t{0});
  }
  for (uint8_t v : {uint8_t{3}, uint8_t{4}, uint8_t{5}}) {
    FrameDecoder d(Direction::Request);
    Collector c;
    CHECK(d.decode(rawHeader(v, 0x05, 0), c).ok());
    CHECK_EQ(c.frames.size(), size_t{1});
  }
  {
    // Configured range narrower than the library's.
    DecoderConfig cfg;
    cfg.min_version = 4;
    cfg.max_version = 4;
    FrameDecoder d(Direction::Request, cfg);
    Collector c;
    CHECK(d.decode(rawHeader(5, 0x05, 0), c).code == ErrorCode::UnsupportedVersion);
  }
}

TEST(unsupported_version_can_be_forwarded) {
  {
    // A sink may opt in to receive version probes (DSE 0x42 here) and pass them on.
    FrameDecoder d(Direction::Request);
    Collector c;
    c.forward_unsupported = true;
    CHECK(d.decode(rawHeader(0x42, 0x05, 0), c).ok());
    CHECK_EQ(c.frames.size(), size_t{1});
    CHECK_EQ(int{c.frames[0].header.version}, 0x42);
  }
  for (uint8_t v : {uint8_t{0}, uint8_t{1}, uint8_t{2}}) {
    // v1/v2 have an 8-byte header: never framed, whatever the sink says.
    FrameDecoder d(Direction::Request);
    Collector c;
    c.forward_unsupported = true;
    CHECK(d.decode(rawHeader(v, 0x05, 0), c).code == ErrorCode::UnsupportedVersion);
  }
}

TEST(wrong_direction_and_opcode) {
  {
    FrameDecoder d(Direction::Request);
    Collector c;
    CHECK(d.decode(rawHeader(0x84, 0x08, 0), c).code == ErrorCode::WrongDirection);
  }
  {
    FrameDecoder d(Direction::Response);
    Collector c;
    CHECK(d.decode(rawHeader(0x04, 0x07, 0), c).code == ErrorCode::WrongDirection);
  }
  for (uint8_t op : {uint8_t{0x04}, uint8_t{0x11}, uint8_t{0xff}, uint8_t{0x08} /* RESULT */}) {
    FrameDecoder d(Direction::Request);
    Collector c;
    CHECK(d.decode(rawHeader(0x04, op, 0), c).code == ErrorCode::UnknownOpcode);
  }
  {
    FrameDecoder d(Direction::Response);
    Collector c;
    CHECK(d.decode(rawHeader(0x84, 0x07 /* QUERY */, 0), c).code == ErrorCode::UnknownOpcode);
  }
  {
    DecoderConfig cfg;
    cfg.validate_opcode = false;
    FrameDecoder d(Direction::Request, cfg);
    Collector c;
    CHECK(d.decode(rawHeader(0x04, 0x11, 0), c).ok());
    CHECK_EQ(c.frames.size(), size_t{1});
  }
}

TEST(pause_and_resume) {
  Buffer wire;
  for (int16_t i = 0; i < 3; i++) {
    appendFrame(wire, header(4, Opcode::Query, i), pattern(20, i));
  }
  FrameDecoder d(Direction::Request);
  Collector c;
  c.on_frame = [&](const FrameHeader& h) {
    if (h.stream == 0) {
      d.pause();
    }
  };
  CHECK(d.decode(wire, c).ok());
  CHECK_EQ(c.frames.size(), size_t{1});
  CHECK_EQ(d.bufferedBytes(), size_t{2 * 29});
  CHECK(d.decode({}, c).ok()); // still paused
  CHECK_EQ(c.frames.size(), size_t{1});
  // More input while paused is held too.
  const Buffer extra = frame(header(4, Opcode::Options, 9), {});
  CHECK(d.decode(Bytes(extra).first(4), c).ok());
  d.resume();
  CHECK(d.decode(Bytes(extra).subspan(4), c).ok());
  CHECK_EQ(c.frames.size(), size_t{4});
  CHECK_EQ(int{c.frames[3].header.stream}, 9);
  CHECK(d.atBoundary());
}

TEST(pause_overflow_is_bounded) {
  DecoderConfig cfg;
  cfg.max_frame_size = 1024;
  FrameDecoder d(Direction::Request, cfg);
  Collector c;
  d.pause();
  const Buffer junk(64 * 1024, 0);
  Status s;
  for (int i = 0; i < 16 && s.ok(); i++) {
    s = d.decode(junk, c);
  }
  CHECK(s.code == ErrorCode::BufferOverflow);
}

TEST(framing_switch_only_at_boundary) {
  FrameDecoder d(Direction::Request);
  Collector c;
  const Buffer wire = frame(header(5, Opcode::Query), pattern(20));
  CHECK(d.decode(Bytes(wire).first(12), c).ok());
  d.setFraming(Framing::Segments);
  CHECK(d.status().code == ErrorCode::InvalidState);
}

// ---- v5 segments ----

namespace {

Buffer segmentStream(const std::vector<std::pair<FrameHeader, Buffer>>& frames, Framing framing,
                     bool flush_each) {
  Buffer out;
  SegmentEncoder enc(out, framing);
  for (const auto& [h, b] : frames) {
    enc.addFrame(h, b);
    if (flush_each) {
      enc.flush();
    }
  }
  enc.flush();
  return out;
}

FrameDecoder segmentDecoder(Direction dir, Framing framing, DecoderConfig cfg = {}) {
  FrameDecoder d(dir, cfg);
  d.setFraming(framing);
  return d;
}

} // namespace

TEST(segment_layout) {
  // One self-contained segment holding an empty OPTIONS frame, checked byte by byte.
  Buffer out;
  SegmentEncoder enc(out);
  enc.addFrame(header(5, Opcode::Options, 1), {});
  enc.flush();
  CHECK_EQ(out.size(), size_t{6 + 9 + 4});
  // header: length 9, self-contained bit 17 -> 09 00 02, then CRC24 little-endian
  CHECK_EQ(int{out[0]}, 0x09);
  CHECK_EQ(int{out[1]}, 0x00);
  CHECK_EQ(int{out[2]}, 0x02);
  const uint32_t c24 = crc24(Bytes(out).first(3));
  CHECK_EQ(uint32_t{out[3]} | uint32_t{out[4]} << 8 | uint32_t{out[5]} << 16, c24);
  const uint32_t c32 = crc32Payload(Bytes(out).subspan(6, 9));
  CHECK_EQ(uint32_t{out[15]} | uint32_t{out[16]} << 8 | uint32_t{out[17]} << 16 |
               uint32_t{out[18]} << 24,
           c32);
}

TEST(segment_encoder_coalesces_until_flush) {
  std::vector<std::pair<FrameHeader, Buffer>> frames;
  for (int16_t i = 0; i < 5; i++) {
    frames.push_back({header(5, Opcode::Query, i), pattern(100, i)});
  }
  for (Framing framing : {Framing::Segments, Framing::SegmentsLz4}) {
    const Buffer one = segmentStream(frames, framing, false);
    FrameDecoder d = segmentDecoder(Direction::Request, framing);
    Collector c;
    CHECK(d.decode(one, c).ok());
    CHECK_EQ(c.frames.size(), size_t{5});
    CHECK_EQ(c.segments.size(), size_t{1});
    CHECK(c.segments[0].self_contained);
    CHECK_EQ(c.segments[0].wire_size, one.size());

    const Buffer each = segmentStream(frames, framing, true);
    FrameDecoder d2 = segmentDecoder(Direction::Request, framing);
    Collector c2;
    CHECK(d2.decode(each, c2).ok());
    CHECK_EQ(c2.frames.size(), size_t{5});
    CHECK_EQ(c2.segments.size(), size_t{5});
  }
  // Frames that do not fit together start a new segment.
  std::vector<std::pair<FrameHeader, Buffer>> big;
  big.push_back({header(5, Opcode::Query, 1), pattern(80000)});
  big.push_back({header(5, Opcode::Query, 2), pattern(80000)});
  const Buffer two = segmentStream(big, Framing::Segments, false);
  FrameDecoder d = segmentDecoder(Direction::Request, Framing::Segments);
  Collector c;
  CHECK(d.decode(two, c).ok());
  CHECK_EQ(c.segments.size(), size_t{2});
  CHECK_EQ(c.frames.size(), size_t{2});
}

TEST(segment_size_boundaries) {
  // A frame that exactly fills a segment stays self-contained; one byte more splits it.
  for (size_t body : {kMaxSegmentPayload - 9, kMaxSegmentPayload - 8}) {
    std::vector<std::pair<FrameHeader, Buffer>> frames;
    frames.push_back({header(5, Opcode::Query, 7), pattern(body)});
    const Buffer wire = segmentStream(frames, Framing::Segments, false);
    FrameDecoder d = segmentDecoder(Direction::Request, Framing::Segments);
    Collector c;
    CHECK(d.decode(wire, c).ok());
    CHECK_EQ(c.frames.size(), size_t{1});
    CHECK(c.frames[0].body == frames[0].second);
    if (body == kMaxSegmentPayload - 9) {
      CHECK_EQ(c.segments.size(), size_t{1});
      CHECK(c.segments[0].self_contained);
    } else {
      CHECK_EQ(c.segments.size(), size_t{2});
      CHECK(!c.segments[0].self_contained);
      CHECK_EQ(c.segments[0].payload_size, kMaxSegmentPayload);
      CHECK_EQ(c.segments[1].payload_size, size_t{1});
    }
  }
}

TEST(multi_segment_frame_all_feeds) {
  std::vector<std::pair<FrameHeader, Buffer>> frames;
  frames.push_back({header(5, Opcode::Result, 1, true), pattern(50, 1)});
  frames.push_back({header(5, Opcode::Result, 2, true), pattern(300000, 2)}); // 3 segments
  frames.push_back({header(5, Opcode::Result, 3, true), pattern(70, 3)});
  frames.push_back({header(5, Opcode::Result, 4, true), pattern(kMaxSegmentPayload * 2, 4)});
  for (Framing framing : {Framing::Segments, Framing::SegmentsLz4}) {
    const Buffer wire = segmentStream(frames, framing, true);
    std::mt19937 rng(42);
    for (int feed = 0; feed < 4; feed++) {
      for (BodyMode mode : {BodyMode::Buffered, BodyMode::Streamed}) {
        FrameDecoder d = segmentDecoder(Direction::Response, framing);
        Collector c(mode);
        Status s;
        if (feed == 0) {
          s = feedChunks(d, wire, c, 1);
        } else if (feed == 1) {
          s = d.decode(wire, c);
        } else if (feed == 2) {
          s = feedChunks(d, wire, c, 4096);
        } else {
          for (size_t p = 0; p < wire.size() && s.ok();) {
            const size_t n = std::min<size_t>(1 + rng() % 70000, wire.size() - p);
            s = d.decode(Bytes(wire).subspan(p, n), c);
            p += n;
          }
        }
        CHECK_MSG(s.ok(), s.message);
        CHECK(d.atBoundary());
        CHECK_EQ(c.frames.size(), frames.size());
        for (size_t i = 0; i < std::min(c.frames.size(), frames.size()); i++) {
          CHECK_EQ(int{c.frames[i].header.stream}, int{frames[i].first.stream});
          CHECK(c.frames[i].body == frames[i].second);
        }
        // 1 + 3 + 1 + 3 segments (300009 and 262151 bytes each need three).
        CHECK_EQ(c.segments.size(), size_t{8});
        if (mode == BodyMode::Streamed) {
          CHECK(c.max_chunk <= kMaxSegmentPayload); // never more than one segment at a time
        }
        // Re-encoding with the same segmentation gives the same bytes.
        Buffer again;
        SegmentEncoder enc(again, framing);
        for (const auto& f : c.frames) {
          enc.addFrame(f.header, f.body);
          enc.flush();
        }
        CHECK(again == wire);
      }
    }
  }
}

TEST(multi_segment_frame_with_split_header) {
  // The 9-byte frame header itself straddles two non-self-contained segments.
  const Buffer body = pattern(40);
  const Buffer whole = frame(header(5, Opcode::Result, 5, true), body);
  Buffer wire;
  appendSegment(wire, Bytes(whole).first(4), false, Framing::Segments);
  appendSegment(wire, Bytes(whole).subspan(4, 10), false, Framing::Segments);
  appendSegment(wire, Bytes(whole).subspan(14), false, Framing::Segments);
  for (BodyMode mode : {BodyMode::Buffered, BodyMode::Streamed}) {
    FrameDecoder d = segmentDecoder(Direction::Response, Framing::Segments);
    Collector c(mode);
    CHECK(feedChunks(d, wire, c, 3).ok());
    CHECK_EQ(c.frames.size(), size_t{1});
    CHECK(c.frames[0].body == body);
    CHECK(d.atBoundary());
  }
}

TEST(bad_segment_crcs) {
  std::vector<std::pair<FrameHeader, Buffer>> frames;
  frames.push_back({header(5, Opcode::Query, 1), pattern(100)});
  for (Framing framing : {Framing::Segments, Framing::SegmentsLz4}) {
    const Buffer good = segmentStream(frames, framing, false);
    const size_t hsize = framing == Framing::Segments ? 6 : 8;
    // Every single-bit flip in the header (length/flag bits and the CRC24 itself).
    for (size_t bit = 0; bit < hsize * 8; bit++) {
      Buffer bad = good;
      bad[bit / 8] ^= static_cast<uint8_t>(1 << (bit % 8));
      FrameDecoder d = segmentDecoder(Direction::Request, framing);
      Collector c;
      CHECK(d.decode(bad, c).code == ErrorCode::BadHeaderCrc);
      CHECK_EQ(c.frames.size(), size_t{0});
    }
    // A flip anywhere in the payload or the CRC32 trailer.
    for (size_t pos : {hsize, hsize + 50, good.size() - 5, good.size() - 4, good.size() - 1}) {
      Buffer bad = good;
      bad[pos] ^= 0x10;
      FrameDecoder d = segmentDecoder(Direction::Request, framing);
      Collector c;
      CHECK(feedChunks(d, bad, c, 7).code == ErrorCode::BadPayloadCrc);
      CHECK_EQ(c.frames.size(), size_t{0}); // nothing is delivered from an unverified segment
    }
    // Truncated segment: no error, no frame, not at a boundary.
    FrameDecoder d = segmentDecoder(Direction::Request, framing);
    Collector c;
    CHECK(d.decode(Bytes(good).first(good.size() - 1), c).ok());
    CHECK_EQ(c.frames.size(), size_t{0});
    CHECK(!d.atBoundary());
  }
}

TEST(malformed_segment_contents) {
  const Buffer whole = frame(header(5, Opcode::Query, 1), pattern(40));
  auto decodeOne = [](const Buffer& wire, DecoderConfig cfg = {}) {
    FrameDecoder d = segmentDecoder(Direction::Request, Framing::Segments, cfg);
    Collector c;
    return d.decode(wire, c).code;
  };
  {
    // Self-contained segment that stops in the middle of a frame body.
    Buffer wire;
    appendSegment(wire, Bytes(whole).first(whole.size() - 1), true, Framing::Segments);
    CHECK(decodeOne(wire) == ErrorCode::BadSegment);
  }
  {
    // ... or in the middle of a frame header.
    Buffer wire;
    Buffer payload = whole;
    payload.insert(payload.end(), whole.begin(), whole.begin() + 5);
    appendSegment(wire, payload, true, Framing::Segments);
    CHECK(decodeOne(wire) == ErrorCode::BadSegment);
  }
  {
    // Self-contained segment while a multi-segment frame is still open.
    Buffer wire;
    appendSegment(wire, Bytes(whole).first(20), false, Framing::Segments);
    appendSegment(wire, whole, true, Framing::Segments);
    CHECK(decodeOne(wire) == ErrorCode::BadSegment);
  }
  {
    // Bytes past the end of a multi-segment frame.
    Buffer wire;
    Buffer payload = whole;
    payload.push_back(0);
    appendSegment(wire, Bytes(payload).first(20), false, Framing::Segments);
    appendSegment(wire, Bytes(payload).subspan(20), false, Framing::Segments);
    CHECK(decodeOne(wire) == ErrorCode::BadSegment);
  }
  {
    // Frame-level checks still apply inside segments.
    Buffer wire;
    appendSegment(wire, rawHeader(0x02, 0x05, 0), true, Framing::Segments);
    CHECK(decodeOne(wire) == ErrorCode::UnsupportedVersion);
    wire.clear();
    appendSegment(wire, rawHeader(0x85, 0x08, 0), true, Framing::Segments);
    CHECK(decodeOne(wire) == ErrorCode::WrongDirection);
  }
  {
    // max_frame_size applies to a multi-segment frame as soon as its header is seen.
    DecoderConfig cfg;
    cfg.max_frame_size = 1000;
    Buffer wire;
    appendSegment(wire, rawHeader(0x05, 0x07, 500000), false, Framing::Segments);
    CHECK(decodeOne(wire, cfg) == ErrorCode::FrameTooLarge);
  }
  {
    // LZ4 format: a segment that claims compression but is not valid LZ4.
    Buffer wire;
    const Buffer junk = pattern(30);
    uint8_t hdr[8];
    const uint64_t h = uint64_t{30} | uint64_t{100} << 17 | uint64_t{1} << 34;
    for (int i = 0; i < 5; i++) {
      hdr[i] = static_cast<uint8_t>(h >> (8 * i));
    }
    const uint32_t c24 = crc24({hdr, 5});
    for (int i = 0; i < 3; i++) {
      hdr[5 + i] = static_cast<uint8_t>(c24 >> (8 * i));
    }
    wire.insert(wire.end(), hdr, hdr + 8);
    wire.insert(wire.end(), junk.begin(), junk.end());
    const uint32_t c32 = crc32Payload(junk);
    for (int i = 0; i < 4; i++) {
      wire.push_back(static_cast<uint8_t>(c32 >> (8 * i)));
    }
    FrameDecoder d = segmentDecoder(Direction::Request, Framing::SegmentsLz4);
    Collector c;
    CHECK(d.decode(wire, c).code == ErrorCode::BadCompression);
  }
}

// ---- decompression ----

TEST(lz4_block) {
  // "abcabcabcabcabcX": literals "abc", match offset 3 length 12, then literal "X".
  const uint8_t block[] = {0x38, 'a', 'b', 'c', 0x03, 0x00, 0x10, 'X'};
  uint8_t out[16];
  CHECK(lz4DecompressBlock(block, out, 16));
  CHECK(std::memcmp(out, "abcabcabcabcabcX", 16) == 0);
  CHECK(!lz4DecompressBlock(block, out, 15)); // wrong declared size
  CHECK(!lz4DecompressBlock(Bytes(block).first(5), out, 16)); // truncated
  const uint8_t bad_offset[] = {0x38, 'a', 'b', 'c', 0x04, 0x00, 0x10, 'X'};
  CHECK(!lz4DecompressBlock(bad_offset, out, 16)); // offset before the start of output
  const uint8_t zero_offset[] = {0x38, 'a', 'b', 'c', 0x00, 0x00, 0x10, 'X'};
  CHECK(!lz4DecompressBlock(zero_offset, out, 16));

  // v4 body form: 4-byte big-endian length, then the block.
  Buffer body = {0, 0, 0, 16};
  body.insert(body.end(), block, block + sizeof block);
  Buffer plain;
  CHECK(decompressBody(Compression::Lz4, body, 1024, plain));
  CHECK_EQ(plain.size(), size_t{16});
  CHECK(!decompressBody(Compression::Lz4, body, 8, plain));       // over the caller's limit
  body[0] = 0x7f;                                                  // absurd declared length
  CHECK(!decompressBody(Compression::Lz4, body, 0xFFFFFFFF, plain));
}

TEST(snappy_stream) {
  // length 16; literal "abc"; copy (1-byte offset form) offset 3 length 11; literal "bX".
  const uint8_t s[] = {16, 0x08, 'a', 'b', 'c', 0x1d, 0x03, 0x04, 'b', 'X'};
  Buffer out;
  CHECK(snappyDecompress(s, 1024, out));
  CHECK(asStringView(out) == "abcabcabcabcabbX");
  CHECK(!snappyDecompress(s, 8, out));                // over the caller's limit
  CHECK(!snappyDecompress(Bytes(s).first(6), 1024, out)); // truncated
  const uint8_t bad[] = {16, 0x08, 'a', 'b', 'c', 0x1d, 0x09, 0x04, 'b', 'X'};
  CHECK(!snappyDecompress(bad, 1024, out)); // copy from before the start
}

// ---- connection-level handshake ----

namespace {

Buffer startupFrame(uint8_t version, std::string_view compression = {}, int16_t stream = 1) {
  Startup s;
  s.options.emplace_back("CQL_VERSION", "3.0.0");
  if (!compression.empty()) {
    s.options.emplace_back("COMPRESSION", compression);
  }
  Buffer body;
  serializeStartup(s, body);
  return frame(header(version, Opcode::Startup, stream), body);
}

} // namespace

TEST(connection_v5_switches_after_ready) {
  ConnectionCodec codec;
  Collector req, resp;
  // The client (wrongly) pipelines a segment right behind STARTUP: it must be held until
  // the server's answer says how to frame it.
  Buffer rq = startupFrame(5);
  const size_t startup_size = rq.size();
  {
    SegmentEncoder enc(rq);
    enc.addFrame(header(5, Opcode::Query, 2), pattern(30));
    enc.flush();
  }
  CHECK(codec.onRequestData(rq, req).ok());
  CHECK_EQ(req.frames.size(), size_t{1});
  CHECK(codec.startupPending());
  CHECK(codec.request().paused());
  CHECK_EQ(codec.request().bufferedBytes(), rq.size() - startup_size);

  // READY, then the first segment-framed response, in one read.
  Buffer rs = frame(header(5, Opcode::Ready, 1, true), {});
  {
    SegmentEncoder enc(rs);
    enc.addFrame(header(5, Opcode::Result, 2, true), pattern(12));
    enc.flush();
  }
  CHECK(codec.onResponseData(rs, resp).ok());
  CHECK_EQ(resp.frames.size(), size_t{2});
  CHECK(codec.startupAccepted());
  CHECK(codec.response().framing() == Framing::Segments);
  CHECK(!codec.request().paused());
  CHECK(codec.requestBacklog() > 0);
  CHECK(codec.onRequestData({}, req).ok());
  CHECK_EQ(req.frames.size(), size_t{2});
  CHECK(req.frames[1].framing == Framing::Segments);
  CHECK_EQ(codec.requestBacklog(), size_t{0});
}

TEST(connection_v5_error_reply_keeps_legacy_framing) {
  ConnectionCodec codec;
  Collector req, resp;
  CHECK(codec.onRequestData(startupFrame(5), req).ok());
  CHECK(codec.request().paused());
  Error e;
  e.code = ErrorCodes::ProtocolError;
  e.message = "nope";
  Buffer body;
  serializeError(e, 5, body);
  CHECK(codec.onResponseData(frame(header(5, Opcode::Error, 1, true), body), resp).ok());
  CHECK(!codec.startupAccepted());
  CHECK(!codec.request().paused());
  CHECK(codec.request().framing() == Framing::Legacy);
  // The client may retry with a lower version on the same connection.
  CHECK(codec.onRequestData(startupFrame(4), req).ok());
  CHECK(!codec.request().paused()); // v4 never switches framing, so no need to wait
  CHECK(codec.onResponseData(frame(header(4, Opcode::Ready, 1, true), {}), resp).ok());
  CHECK(codec.startupAccepted());
  CHECK_EQ(int{codec.version()}, 4);
  CHECK(codec.response().framing() == Framing::Legacy);
}

TEST(connection_ready_for_register_does_not_switch_twice) {
  // READY also answers REGISTER; only the reply to STARTUP may change framing.
  ConnectionCodec codec;
  Collector req, resp;
  CHECK(codec.onRequestData(startupFrame(4), req).ok());
  CHECK(codec.onResponseData(frame(header(4, Opcode::Ready, 1, true), {}), resp).ok());
  CHECK(codec.onResponseData(frame(header(4, Opcode::Ready, 7, true), {}), resp).ok());
  CHECK(codec.response().framing() == Framing::Legacy);
  CHECK_EQ(resp.frames.size(), size_t{2});
}

TEST(connection_supported_on_startup_stream_is_not_the_reply) {
  // The Java driver sends OPTIONS and STARTUP on the same stream id. If SUPPORTED is
  // decoded after STARTUP it must not be taken for STARTUP's answer.
  ConnectionCodec codec;
  Collector req, resp;
  Buffer rq = frame(header(5, Opcode::Options, 0), {});
  const Buffer st = startupFrame(5, {}, 0);
  rq.insert(rq.end(), st.begin(), st.end());
  CHECK(codec.onRequestData(rq, req).ok());
  Supported sup;
  Buffer body;
  serializeSupported(sup, body);
  CHECK(codec.onResponseData(frame(header(5, Opcode::Supported, 0, true), body), resp).ok());
  CHECK(codec.startupPending());
  CHECK(codec.request().paused());
  Authenticate a;
  a.authenticator = "org.apache.cassandra.auth.PasswordAuthenticator";
  body.clear();
  serializeAuthenticate(a, body);
  CHECK(codec.onResponseData(frame(header(5, Opcode::Authenticate, 0, true), body), resp).ok());
  CHECK(codec.startupAccepted());
  CHECK(codec.request().framing() == Framing::Segments);
}

TEST(connection_compression_negotiation) {
  {
    ConnectionCodec codec;
    Collector req, resp;
    CHECK(codec.onRequestData(startupFrame(4, "snappy"), req).ok());
    CHECK(codec.compression() == Compression::Snappy);
    CHECK(!codec.request().paused());
  }
  {
    ConnectionCodec codec;
    Collector req, resp;
    CHECK(codec.onRequestData(startupFrame(5, "lz4"), req).ok());
    CHECK(codec.onResponseData(frame(header(5, Opcode::Ready, 1, true), {}), resp).ok());
    CHECK(codec.compression() == Compression::Lz4);
    CHECK(codec.request().framing() == Framing::SegmentsLz4);
    CHECK(codec.response().framing() == Framing::SegmentsLz4);
  }
  {
    // v5 has no snappy: a server accepting it is not something we can frame.
    ConnectionCodec codec;
    Collector req, resp;
    CHECK(codec.onRequestData(startupFrame(5, "snappy"), req).ok());
    const Status s = codec.onResponseData(frame(header(5, Opcode::Ready, 1, true), {}), resp);
    CHECK(s.code == ErrorCode::BadHandshake);
  }
}

TEST(connection_malformed_startup) {
  {
    ConnectionCodec codec;
    Collector req;
    const Buffer junk = {0x00, 0x05, 0x00}; // claims 5 map entries, has none
    const Status s = codec.onRequestData(frame(header(4, Opcode::Startup), junk), req);
    CHECK(s.code == ErrorCode::BadHandshake);
    CHECK_EQ(req.frames.size(), size_t{0});
  }
  {
    ConnectionCodec codec;
    Collector req;
    Buffer wire = startupFrame(4);
    wire[1] |= FrameFlags::Compression;
    CHECK(codec.onRequestData(wire, req).code == ErrorCode::BadHandshake);
  }
  {
    // STARTUP is inspected even when the caller asked for streamed bodies.
    ConnectionCodec codec;
    Collector req(BodyMode::Streamed);
    CHECK(codec.onRequestData(startupFrame(5, "lz4"), req).ok());
    CHECK_EQ(req.frames.size(), size_t{1});
    CHECK(codec.compression() == Compression::Lz4);
    CHECK(codec.request().paused());
  }
}
