// Framing edge cases: truncation, size limits, versions, CRCs, multi-segment frames,
// pause/resume and the connection-level handshake tracking.
#include <algorithm>
#include <chrono>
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

Status feedChunksCodec(ConnectionCodec& codec, Bytes data, FrameSink& sink, size_t chunk) {
  Status s;
  for (size_t p = 0; p < data.size() && s.ok(); p += chunk) {
    s = codec.onRequestData(data.subspan(p, std::min(chunk, data.size() - p)), sink);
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

// ---- STARTUP split across reads ----

namespace {

// Rebuilds the byte stream the way a forwarding proxy does: the header when it is announced
// with a Streamed body, then the chunks; a Buffered frame in one piece.
class RebuildSink : public FrameSink {
public:
  explicit RebuildSink(BodyMode mode) : mode_(mode) {}
  BodyMode onHeader(const FrameHeader& h) override {
    headers++;
    if (mode_ == BodyMode::Streamed) {
      uint8_t raw[kFrameHeaderSize];
      encodeFrameHeader(h, raw);
      out.insert(out.end(), raw, raw + kFrameHeaderSize);
    }
    return mode_;
  }
  void onFrame(const Frame& f) override {
    frames++;
    appendFrame(out, f.header, f.body);
  }
  void onBodyChunk(const FrameHeader&, Bytes chunk, bool last) override {
    chunks++;
    lasts += last ? 1 : 0;
    out.insert(out.end(), chunk.begin(), chunk.end());
  }
  Buffer out;
  int headers = 0, frames = 0, chunks = 0, lasts = 0;

private:
  BodyMode mode_;
};

} // namespace

TEST(connection_startup_split_keeps_body_mode) {
  // The mode the sink chose for STARTUP in onHeader() must hold when the rest of the frame
  // arrives in a later onRequestData() call.
  for (uint8_t version : {uint8_t{4}, uint8_t{5}}) {
    for (BodyMode mode : {BodyMode::Streamed, BodyMode::Buffered}) {
      for (std::string_view compression : {std::string_view{}, std::string_view{"lz4"}}) {
        const Buffer wire = startupFrame(version, compression);
        for (size_t cut = 0; cut <= wire.size(); cut++) {
          ConnectionCodec codec;
          RebuildSink sink(mode);
          CHECK(codec.onRequestData(Bytes(wire).first(cut), sink).ok());
          CHECK(codec.onRequestData(Bytes(wire).subspan(cut), sink).ok());
          const bool streamed = mode == BodyMode::Streamed;
          CHECK_MSG(sink.headers == 1 && sink.frames == (streamed ? 0 : 1) &&
                        sink.chunks == (streamed ? 1 : 0) && sink.lasts == sink.chunks,
                    "v" << int{version} << (streamed ? " streamed" : " buffered") << " cut at "
                        << cut << ": " << sink.headers << " headers, " << sink.frames
                        << " frames, " << sink.chunks << " chunks");
          CHECK_MSG(sink.out == wire, "v" << int{version} << (streamed ? " streamed" : " buffered")
                                          << " cut at " << cut << ": rebuilt stream differs");
          CHECK(codec.startupPending());
          CHECK(codec.compression() ==
                (compression.empty() ? Compression::None : Compression::Lz4));
          CHECK_EQ(codec.request().paused(), version >= 5);
        }
        // One byte per call.
        ConnectionCodec codec;
        RebuildSink sink(mode);
        for (uint8_t b : wire) {
          CHECK(codec.onRequestData(Bytes(&b, 1), sink).ok());
        }
        CHECK(sink.out == wire);
        CHECK_EQ(sink.frames, mode == BodyMode::Streamed ? 0 : 1);
      }
    }
  }
}

TEST(connection_startup_split_across_segments_keeps_body_mode) {
  // A STARTUP too large for one v5 segment (only possible after the switch, where the
  // server will refuse it) is still buffered for inspection across calls.
  Startup s;
  const std::string big(60000, 'x');
  s.options.emplace_back("CQL_VERSION", "3.0.0");
  s.options.emplace_back("A", big);
  s.options.emplace_back("B", big);
  s.options.emplace_back("C", big);
  Buffer body;
  serializeStartup(s, body);
  Buffer expect;
  appendFrame(expect, header(5, Opcode::Startup, 9), body);
  for (BodyMode mode : {BodyMode::Streamed, BodyMode::Buffered}) {
    ConnectionCodec codec;
    codec.request().setFraming(Framing::Segments);
    Buffer wire;
    SegmentEncoder enc(wire);
    enc.addFrame(header(5, Opcode::Startup, 9), body);
    enc.flush();
    RebuildSink sink(mode);
    CHECK(feedChunksCodec(codec, wire, sink, 50000).ok());
    CHECK_EQ(sink.headers, 1);
    CHECK_EQ(sink.frames, mode == BodyMode::Streamed ? 0 : 1);
    CHECK_EQ(sink.chunks, mode == BodyMode::Streamed ? 1 : 0);
    CHECK(sink.out == expect);
  }
}

// ---- stream offsets ----

namespace {

// Records what the decoder reports about positions at each callback.
class OffsetSink : public FrameSink {
public:
  OffsetSink(FrameDecoder& d, BodyMode mode) : d_(d), mode_(mode) {}
  BodyMode onHeader(const FrameHeader&) override {
    at_header.push_back(d_.framePosition());
    boundary_at_header.push_back(d_.lastBoundary());
    return mode_;
  }
  void onFrame(const Frame&) override { end(); }
  void onBodyChunk(const FrameHeader&, Bytes, bool last) override {
    chunk_ends.push_back(d_.bytesConsumed());
    if (last) {
      end();
    }
  }
  void onSegmentEnd(const SegmentInfo& s) override {
    segments.push_back(s);
    boundary_at_segment_end.push_back(d_.lastBoundary());
  }

  std::vector<FramePosition> at_header, at_end;
  std::vector<uint64_t> boundary_at_header, boundary_at_end, boundary_at_segment_end, chunk_ends;
  std::vector<SegmentInfo> segments;

private:
  void end() {
    at_end.push_back(d_.framePosition());
    boundary_at_end.push_back(d_.lastBoundary());
  }
  FrameDecoder& d_;
  BodyMode mode_;
};

} // namespace

TEST(offsets_legacy_frames) {
  // Three frames: 9 + 100, 9 + 0, 9 + 50 bytes -> [0,109) [109,118) [118,177).
  Buffer wire = frame(header(4, Opcode::Query, 1), pattern(100));
  appendFrame(wire, header(4, Opcode::Options, 2), {});
  appendFrame(wire, header(4, Opcode::Query, 3), pattern(50));
  const uint64_t begins[] = {0, 109, 118}, ends[] = {109, 118, 177};
  for (BodyMode mode : {BodyMode::Buffered, BodyMode::Streamed}) {
    for (size_t chunk : {size_t{1}, size_t{7}, size_t{64}, wire.size()}) {
      FrameDecoder d(Direction::Request);
      OffsetSink s(d, mode);
      CHECK_EQ(d.lastBoundary(), uint64_t{0});
      for (size_t p = 0; p < wire.size(); p += chunk) {
        CHECK(d.decode(Bytes(wire).subspan(p, std::min(chunk, wire.size() - p)), s).ok());
        CHECK_EQ(d.bytesReceived(), uint64_t{std::min(p + chunk, wire.size())});
        CHECK_EQ(d.bytesConsumed(), d.bytesReceived() - d.bufferedBytes());
        CHECK_EQ(d.atBoundary(), d.lastBoundary() == d.bytesReceived());
      }
      CHECK_EQ(s.at_header.size(), size_t{3});
      CHECK_EQ(s.at_end.size(), size_t{3});
      for (size_t i = 0; i < 3 && i < s.at_end.size(); i++) {
        // Known in full at the header, whatever has arrived of the body.
        CHECK_EQ(s.at_header[i].begin, begins[i]);
        CHECK_EQ(s.at_header[i].end, ends[i]);
        CHECK(s.at_header[i].end_known);
        CHECK_EQ(s.at_header[i].payload_offset, 0u);
        CHECK_EQ(s.at_end[i].begin, begins[i]);
        CHECK_EQ(s.at_end[i].end, ends[i]);
        // The boundary moves with the callback that ends the frame, not before.
        CHECK_EQ(s.boundary_at_header[i], begins[i]);
        CHECK_EQ(s.boundary_at_end[i], ends[i]);
      }
      CHECK_EQ(d.lastBoundary(), uint64_t{177});
      if (mode == BodyMode::Streamed) {
        CHECK_EQ(s.chunk_ends.back(), uint64_t{177});
        for (uint64_t e : s.chunk_ends) {
          CHECK(e <= 177 && e > 9);
        }
      }
    }
  }
}

TEST(offsets_streamed_frame_end_known_before_body) {
  // Only the header and a little of a large Streamed body have arrived: the end of the
  // frame, i.e. the next place something could be inserted, is already known.
  const Buffer wire = frame(header(4, Opcode::Result, 1, true), pattern(100000));
  FrameDecoder d(Direction::Response);
  OffsetSink s(d, BodyMode::Streamed);
  CHECK(d.decode(Bytes(wire).first(20), s).ok());
  CHECK_EQ(d.framePosition().begin, uint64_t{0});
  CHECK(d.framePosition().end_known);
  CHECK_EQ(d.framePosition().end, uint64_t{100009});
  CHECK_EQ(d.bytesConsumed(), uint64_t{20});
  CHECK_EQ(d.lastBoundary(), uint64_t{0});
  CHECK(!d.atBoundary());
  CHECK(d.decode(Bytes(wire).subspan(20), s).ok());
  CHECK_EQ(d.lastBoundary(), uint64_t{100009});
}

TEST(offsets_segments) {
  // seg A: two small frames (self-contained); B, C, D: one frame of 300000 bytes over
  // three segments; seg E: one small frame.
  for (Framing framing : {Framing::Segments, Framing::SegmentsLz4}) {
    const size_t hs = framing == Framing::SegmentsLz4 ? 8 : 6;
    const Buffer big = pattern(300000, 2);
    Buffer wire;
    SegmentEncoder enc(wire, framing);
    enc.addFrame(header(5, Opcode::Result, 1, true), pattern(50, 1));
    enc.addFrame(header(5, Opcode::Result, 2, true), pattern(20, 3));
    enc.flush();
    enc.addFrame(header(5, Opcode::Result, 3, true), big);
    enc.addFrame(header(5, Opcode::Result, 4, true), pattern(70, 4));
    enc.flush();
    const uint64_t a_end = hs + 59 + 29 + 4;
    const uint64_t b_end = a_end + hs + kMaxSegmentPayload + 4;
    const uint64_t c_end = b_end + hs + kMaxSegmentPayload + 4;
    const uint64_t d_end = c_end + hs + (300009 - 2 * kMaxSegmentPayload) + 4;
    const uint64_t e_end = d_end + hs + 79 + 4;
    CHECK_EQ(uint64_t{wire.size()}, e_end);
    for (BodyMode mode : {BodyMode::Buffered, BodyMode::Streamed}) {
      for (size_t chunk : {size_t{1}, size_t{5000}, wire.size()}) {
        FrameDecoder d = segmentDecoder(Direction::Response, framing);
        OffsetSink s(d, mode);
        std::vector<uint64_t> boundaries{d.lastBoundary()};
        for (size_t p = 0; p < wire.size(); p += chunk) {
          CHECK(d.decode(Bytes(wire).subspan(p, std::min(chunk, wire.size() - p)), s).ok());
          CHECK_EQ(d.bytesConsumed(), d.bytesReceived() - d.bufferedBytes());
          CHECK_EQ(d.atBoundary(), d.lastBoundary() == d.bytesReceived());
          if (d.lastBoundary() != boundaries.back()) {
            boundaries.push_back(d.lastBoundary());
          }
        }
        CHECK_EQ(s.segments.size(), size_t{5});
        CHECK_EQ(s.at_end.size(), size_t{4});
        if (s.segments.size() != 5 || s.at_end.size() != 4) {
          continue;
        }
        const uint64_t seg_ends[] = {a_end, b_end, c_end, d_end, e_end};
        const bool seg_boundary[] = {true, false, false, true, true};
        for (size_t i = 0; i < 5; i++) {
          CHECK_EQ(s.segments[i].wire_begin, i == 0 ? 0 : seg_ends[i - 1]);
          CHECK_EQ(s.segments[i].wire_end, seg_ends[i]);
          CHECK_EQ(s.segments[i].boundary, seg_boundary[i]);
          // lastBoundary() has moved to the segment's end by onSegmentEnd(), if it moves.
          CHECK_EQ(s.boundary_at_segment_end[i],
                   seg_boundary[i] ? seg_ends[i] : (i == 0 ? 0 : a_end));
        }
        // Frames 1 and 2 share segment A: same extent, different payload offsets; the end
        // of frame 1 is not a boundary.
        CHECK_EQ(s.at_header[0].begin, uint64_t{0});
        CHECK_EQ(s.at_header[0].end, a_end);
        CHECK(s.at_header[0].end_known);
        CHECK_EQ(s.at_header[0].payload_offset, 0u);
        CHECK_EQ(s.at_header[1].begin, uint64_t{0});
        CHECK_EQ(s.at_header[1].end, a_end);
        CHECK_EQ(s.at_header[1].payload_offset, 59u);
        CHECK_EQ(s.boundary_at_end[0], uint64_t{0});
        CHECK_EQ(s.boundary_at_end[1], uint64_t{0});
        // Frame 3 spans B..D: its end is unknown until its last segment.
        CHECK_EQ(s.at_header[2].begin, a_end);
        CHECK(!s.at_header[2].end_known);
        CHECK_EQ(s.at_header[2].end, uint64_t{0});
        CHECK_EQ(s.at_end[2].begin, a_end);
        CHECK(s.at_end[2].end_known);
        CHECK_EQ(s.at_end[2].end, d_end);
        CHECK_EQ(s.boundary_at_end[2], a_end);
        CHECK_EQ(s.at_end[3].begin, d_end);
        CHECK_EQ(s.at_end[3].end, e_end);
        // Fed one byte at a time, every boundary is observed between calls: exactly the
        // segment ends where no frame is open.
        if (chunk == 1) {
          const std::vector<uint64_t> want{0, a_end, d_end, e_end};
          CHECK(boundaries == want);
        }
      }
    }

    // Inserting a segment at the reported boundaries works; at the other segment ends
    // (inside the multi-segment frame) it does not.
    Buffer extra_frame, extra;
    appendFrame(extra_frame, header(5, Opcode::Error, 99, true), pattern(30, 9));
    appendSegment(extra, extra_frame, true, framing);
    for (uint64_t at : {uint64_t{0}, a_end, b_end, c_end, d_end, e_end}) {
      Buffer spliced(wire.begin(), wire.begin() + static_cast<ptrdiff_t>(at));
      spliced.insert(spliced.end(), extra.begin(), extra.end());
      spliced.insert(spliced.end(), wire.begin() + static_cast<ptrdiff_t>(at), wire.end());
      FrameDecoder d = segmentDecoder(Direction::Response, framing);
      Collector c;
      const Status st = d.decode(spliced, c);
      const bool legal = at != b_end && at != c_end;
      CHECK_EQ(st.ok(), legal);
      if (legal) {
        CHECK_EQ(c.frames.size(), size_t{5});
        CHECK(d.atBoundary());
      } else {
        CHECK(st.code == ErrorCode::BadSegment);
        // Everything up to the last good boundary is still vouched for.
        CHECK_EQ(d.lastBoundary(), a_end);
      }
    }
  }
}

TEST(offsets_split_header_and_pause) {
  // Multi-segment frame whose 9-byte header straddles two segments: it begins in the first.
  const Buffer whole = frame(header(5, Opcode::Result, 5, true), pattern(40));
  Buffer wire;
  appendSegment(wire, Bytes(whole).first(4), false, Framing::Segments);
  appendSegment(wire, Bytes(whole).subspan(4, 10), false, Framing::Segments);
  appendSegment(wire, Bytes(whole).subspan(14), false, Framing::Segments);
  {
    FrameDecoder d = segmentDecoder(Direction::Response, Framing::Segments);
    OffsetSink s(d, BodyMode::Streamed);
    CHECK(feedChunks(d, wire, s, 3).ok());
    CHECK_EQ(s.at_header.size(), size_t{1});
    CHECK_EQ(s.at_header[0].begin, uint64_t{0});
    CHECK(!s.at_header[0].end_known);
    CHECK_EQ(s.at_end[0].end, uint64_t{wire.size()});
    CHECK_EQ(s.segments.size(), size_t{3});
    CHECK(!s.segments[0].boundary && !s.segments[1].boundary && s.segments[2].boundary);
    CHECK_EQ(s.segments[1].wire_begin, uint64_t{6 + 4 + 4});
  }
  // Bytes held by pause() are received but not consumed, and offsets stay absolute.
  Buffer two = frame(header(4, Opcode::Query, 1), pattern(10));
  appendFrame(two, header(4, Opcode::Query, 2), pattern(10));
  FrameDecoder d(Direction::Request);
  Collector c;
  c.on_frame = [&](const FrameHeader&) { d.pause(); };
  CHECK(d.decode(two, c).ok());
  CHECK_EQ(c.frames.size(), size_t{1});
  CHECK_EQ(d.bytesReceived(), uint64_t{38});
  CHECK_EQ(d.bytesConsumed(), uint64_t{19});
  CHECK_EQ(d.lastBoundary(), uint64_t{19});
  CHECK(!d.atBoundary());
  c.on_frame = nullptr;
  d.resume();
  CHECK(d.decode({}, c).ok());
  CHECK_EQ(d.framePosition().begin, uint64_t{19});
  CHECK_EQ(d.framePosition().end, uint64_t{38});
  CHECK_EQ(d.lastBoundary(), uint64_t{38});
  // A refused header: begin points at it, the boundary stays in front of it.
  const Buffer bad = rawHeader(0x04, 0x07, 0x7FFFFFFF);
  DecoderConfig cfg;
  cfg.max_frame_size = 1000;
  FrameDecoder d2(Direction::Request, cfg);
  Buffer w2 = frame(header(4, Opcode::Query, 1), pattern(10));
  w2.insert(w2.end(), bad.begin(), bad.end());
  CHECK(d2.decode(w2, c).code == ErrorCode::FrameTooLarge);
  CHECK_EQ(d2.lastBoundary(), uint64_t{19});
  CHECK_EQ(d2.framePosition().begin, uint64_t{19});
  CHECK(!d2.framePosition().end_known);
}

TEST(offsets_connection_framing_switch) {
  // READY and the first segment arrive in one read. The end of READY is a boundary, and
  // what is inserted there must already be a segment: between calls framing() says so.
  ConnectionCodec codec;
  Collector req, resp;
  CHECK(codec.onRequestData(startupFrame(5), req).ok());
  const Buffer ready = frame(header(5, Opcode::Ready, 1, true), {});
  CHECK(codec.onResponseData(ready, resp).ok());
  CHECK_EQ(codec.response().lastBoundary(), uint64_t{9});
  CHECK(codec.response().framing() == Framing::Segments);
  Buffer seg;
  SegmentEncoder enc(seg);
  enc.addFrame(header(5, Opcode::Result, 2, true), pattern(12));
  enc.addFrame(header(5, Opcode::Result, 3, true), pattern(12));
  enc.flush();
  // Half a segment: the boundary stays at the end of READY.
  CHECK(codec.onResponseData(Bytes(seg).first(20), resp).ok());
  CHECK_EQ(codec.response().lastBoundary(), uint64_t{9});
  CHECK(codec.response().bytesConsumed() > 9);
  CHECK(codec.onResponseData(Bytes(seg).subspan(20), resp).ok());
  CHECK_EQ(codec.response().lastBoundary(), uint64_t{9 + seg.size()});
  const ConnectionCodec& const_codec = codec;
  CHECK_EQ(const_codec.request().lastBoundary(), const_codec.request().bytesReceived());
}

// ---- LZ4 compression ----

namespace {

// Strict reading of an LZ4 block, independent of lz4DecompressBlock(): besides decoding it
// enforces the end-of-block rules the reference decoder relies on (the last sequence is
// literals only and has at least 5 of them unless the whole block is literals; the last
// match starts at least 12 bytes before the end of the output).
bool lz4StrictDecode(Bytes in, size_t expect_size, Buffer& out) {
  out.clear();
  size_t ip = 0;
  size_t last_match_start = SIZE_MAX;
  bool any_match = false;
  for (;;) {
    if (ip >= in.size()) {
      return false; // a block ends with a literal-only sequence, never before a token
    }
    const uint8_t token = in[ip++];
    size_t lit = token >> 4;
    if (lit == 15) {
      uint8_t b;
      do {
        if (ip >= in.size()) return false;
        b = in[ip++];
        lit += b;
      } while (b == 255);
    }
    if (lit > in.size() - ip) return false;
    out.insert(out.end(), in.begin() + static_cast<ptrdiff_t>(ip),
               in.begin() + static_cast<ptrdiff_t>(ip + lit));
    ip += lit;
    if (ip == in.size()) {
      if ((token & 0x0F) != 0) return false;
      if (any_match && lit < 5) return false;
      if (any_match && last_match_start + 12 > out.size()) return false;
      return out.size() == expect_size;
    }
    if (in.size() - ip < 2) return false;
    const size_t offset = in[ip] | static_cast<size_t>(in[ip + 1]) << 8;
    ip += 2;
    if (offset == 0 || offset > out.size()) return false;
    size_t mlen = token & 0x0F;
    if (mlen == 15) {
      uint8_t b;
      do {
        if (ip >= in.size()) return false;
        b = in[ip++];
        mlen += b;
      } while (b == 255);
    }
    mlen += 4;
    any_match = true;
    last_match_start = out.size();
    for (size_t i = 0; i < mlen; i++) {
      out.push_back(out[out.size() - offset]);
    }
    if (out.size() > expect_size) return false;
  }
}

// Returns the compressed size, after checking the block every way available.
size_t lz4RoundTrip(Bytes plain, const char* what) {
  Buffer block = {0xAA, 0xBB}; // the compressor appends
  CHECK_MSG(lz4CompressBlock(plain, block), what);
  CHECK(block[0] == 0xAA && block[1] == 0xBB);
  const Bytes b = Bytes(block).subspan(2);
  CHECK_MSG(b.size() <= lz4CompressBound(plain.size()), what << ": above the bound");
  Buffer back(plain.size());
  const bool own = lz4DecompressBlock(b, back.data(), back.size()) &&
                   std::equal(plain.begin(), plain.end(), back.begin());
  CHECK_MSG(own, what << ": " << plain.size() << " bytes do not round-trip");
  Buffer strict;
  const bool ok = lz4StrictDecode(b, plain.size(), strict) &&
                  std::equal(plain.begin(), plain.end(), strict.begin());
  CHECK_MSG(ok, what << ": " << plain.size() << " bytes: block breaks the LZ4 format rules");
  return b.size();
}

Buffer textLike(size_t n, uint32_t seed) {
  static const char* words[] = {"SELECT ", "FROM ",  "WHERE ", "system.", "peers_v2 ", "token",
                                "INSERT ", "INTO ",  "VALUES ", "(?, ?) ", "keyspace_name",
                                "= ?",     " AND ",  "users",  "\0\0\0\x04", "\xff\xff\xff\xff"};
  Buffer b;
  uint32_t x = seed;
  while (b.size() < n) {
    x = x * 1664525 + 1013904223;
    const char* w = words[(x >> 24) % 16];
    b.insert(b.end(), w, w + std::strlen(w));
  }
  b.resize(n);
  return b;
}

} // namespace

TEST(lz4_compress_round_trip) {
  // Sizes around every rule of the format: the 12/13-byte minimum, the 15 and 15 + 255k
  // length steps, the 64K offset window, the v5 segment limit.
  const size_t sizes[] = {0,   1,   4,    5,    11,    12,    13,    14,    15,     16,   17,
                          18,  19,  20,   31,   32,    33,    64,    255,   256,    269,  270,
                          271, 274, 275,  524,  525,   526,   1000,  4096,  65535,  65536, 65537,
                          65548, 70000, kMaxSegmentPayload - 1, kMaxSegmentPayload, 300000};
  for (size_t n : sizes) {
    const Buffer zeros(n, 0);
    const size_t z = lz4RoundTrip(zeros, "zeros");
    if (n >= 64) {
      CHECK_MSG(z <= n / 200 + 16, "run of " << n << " zeros compressed to only " << z);
    }
    lz4RoundTrip(pattern(n, static_cast<uint32_t>(n) + 1), "random");
    const size_t t = lz4RoundTrip(textLike(n, static_cast<uint32_t>(n)), "text");
    if (n >= 1000) {
      CHECK_MSG(t < n * 3 / 4, "text of " << n << " bytes compressed to only " << t);
    }
    // Period-n/3 repetition, short periods, and a long literal run before a late match.
    Buffer rep = pattern(n, 7);
    for (size_t i = std::max<size_t>(n / 3, 1); i < n; i++) {
      rep[i] = rep[i - std::max<size_t>(n / 3, 1)];
    }
    lz4RoundTrip(rep, "repeat");
    for (size_t period : {size_t{1}, size_t{2}, size_t{3}, size_t{4}, size_t{5}, size_t{7}}) {
      Buffer p(n);
      for (size_t i = 0; i < n; i++) {
        p[i] = static_cast<uint8_t>('a' + i % period);
      }
      lz4RoundTrip(p, "period");
    }
  }
  // A 40-byte string whose only earlier copy lies exactly at the largest offset the format
  // can express is matched; one byte further away it has to be written as literals. (Zeros
  // in between: they collapse into one match and leave the hash table alone.)
  size_t far_size[2] = {0, 0};
  for (size_t gap : {size_t{65535}, size_t{65536}}) {
    Buffer b(gap + 64, 0);
    const Buffer a = pattern(40, 11);
    std::copy(a.begin(), a.end(), b.begin());
    std::copy(a.begin(), a.end(), b.begin() + static_cast<ptrdiff_t>(gap));
    far_size[gap - 65535] = lz4RoundTrip(b, "far match");
  }
  CHECK_MSG(far_size[1] >= far_size[0] + 30,
            "offset 65535: " << far_size[0] << " bytes, offset 65536: " << far_size[1]);
  // Random mixtures of literals and copies.
  std::mt19937 rng(7);
  for (int i = 0; i < 300; i++) {
    Buffer b;
    const size_t target = rng() % 5000;
    while (b.size() < target) {
      if (b.size() > 8 && rng() % 2) {
        const size_t off = 1 + rng() % b.size();
        const size_t len = 1 + rng() % 600;
        for (size_t k = 0; k < len; k++) {
          b.push_back(b[b.size() - off]);
        }
      } else {
        for (size_t k = 1 + rng() % 40; k > 0; k--) {
          b.push_back(static_cast<uint8_t>(rng()));
        }
      }
    }
    lz4RoundTrip(b, "mixture");
  }
  // The expected bytes for a simple case, so a change of output is noticed: 20 x 'a' is one
  // literal, a 14-byte match at offset 1, and the 5 literals a block must end with.
  Buffer out;
  CHECK(lz4CompressBlock(Buffer(20, 'a'), out));
  const Buffer want = {0x1A, 'a', 0x01, 0x00, 0x50, 'a', 'a', 'a', 'a', 'a'};
  CHECK(out == want);
  out.clear();
  CHECK(lz4CompressBlock({}, out));
  CHECK(out == Buffer{0x00});
}

TEST(lz4_compress_is_linear) {
  // Inputs that punish a compressor with quadratic match searching: 32 MiB each of a
  // single byte, of a short period, and of noise. Bounded by a generous wall-clock limit.
  const size_t n = 32u << 20;
  Buffer in(n, 'x'), out;
  const auto t0 = std::chrono::steady_clock::now();
  CHECK(lz4CompressBlock(in, out));
  CHECK(out.size() < n / 200);
  for (size_t i = 0; i < n; i++) {
    in[i] = static_cast<uint8_t>("abcabd"[i % 6]);
  }
  out.clear();
  CHECK(lz4CompressBlock(in, out));
  Buffer back(n);
  CHECK(lz4DecompressBlock(out, back.data(), n) && back == in);
  in = pattern(n, 3);
  out.clear();
  CHECK(lz4CompressBlock(in, out));
  CHECK(out.size() <= lz4CompressBound(n));
  CHECK(lz4DecompressBlock(out, back.data(), n) && back == in);
  const double secs =
      std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  CHECK_MSG(secs < 20.0, "compressing 3 x 32 MiB took " << secs << " s");
}

TEST(lz4_segment_layout) {
  // A compressible payload: 8-byte header = 17 bits compressed length, 17 bits uncompressed
  // length, self-contained flag at bit 34, CRC24 of those 5 bytes; CRC32 of the compressed
  // bytes behind the payload.
  Buffer payload;
  appendFrame(payload, header(5, Opcode::Query, 1), textLike(5000, 1));
  for (bool self_contained : {true, false}) {
    Buffer out;
    appendSegment(out, payload, self_contained, Framing::SegmentsLz4);
    uint64_t h = 0;
    for (int i = 0; i < 5; i++) {
      h |= uint64_t{out[i]} << (8 * i);
    }
    const size_t clen = h & 0x1FFFF, ulen = (h >> 17) & 0x1FFFF;
    CHECK_EQ(ulen, payload.size());
    CHECK(clen < payload.size());
    CHECK_EQ(out.size(), 8 + clen + 4);
    CHECK_EQ(((h >> 34) & 1) != 0, self_contained);
    CHECK_EQ(h >> 35, uint64_t{0});
    CHECK_EQ(uint32_t{out[5]} | uint32_t{out[6]} << 8 | uint32_t{out[7]} << 16,
             crc24(Bytes(out).first(5)));
    const uint8_t* t = out.data() + 8 + clen;
    CHECK_EQ(uint32_t{t[0]} | uint32_t{t[1]} << 8 | uint32_t{t[2]} << 16 | uint32_t{t[3]} << 24,
             crc32Payload(Bytes(out).subspan(8, clen)));
    Buffer strict;
    CHECK(lz4StrictDecode(Bytes(out).subspan(8, clen), ulen, strict) && strict == payload);
  }
  {
    // The decoder reports it as compressed and yields the frame.
    Buffer out;
    appendSegment(out, payload, true, Framing::SegmentsLz4);
    FrameDecoder d = segmentDecoder(Direction::Request, Framing::SegmentsLz4);
    Collector c;
    CHECK(d.decode(out, c).ok());
    CHECK_EQ(c.frames.size(), size_t{1});
    CHECK_EQ(c.segments.size(), size_t{1});
    CHECK(c.segments[0].compressed);
    CHECK_EQ(c.segments[0].payload_size, payload.size());
    CHECK_EQ(c.segments[0].wire_size, out.size());
  }
  // A payload that does not shrink is stored: uncompressed length 0, length = payload size.
  // So is everything with `compress` off, and an empty payload.
  const Buffer noise = pattern(3000, 5);
  struct Case {
    Bytes payload;
    bool compress;
  };
  for (const Case& cs : {Case{noise, true}, Case{payload, false}, Case{{}, true}}) {
    Buffer out;
    appendSegment(out, cs.payload, true, Framing::SegmentsLz4, cs.compress);
    uint64_t h = 0;
    for (int i = 0; i < 5; i++) {
      h |= uint64_t{out[i]} << (8 * i);
    }
    CHECK_EQ(h & 0x1FFFF, uint64_t{cs.payload.size()});
    CHECK_EQ((h >> 17) & 0x1FFFF, uint64_t{0});
    CHECK_EQ(out.size(), 8 + cs.payload.size() + 4);
    CHECK(std::equal(cs.payload.begin(), cs.payload.end(), out.begin() + 8));
  }
  // The uncompressed format never compresses, whatever the flag.
  Buffer plain_out;
  appendSegment(plain_out, payload, true, Framing::Segments, true);
  CHECK_EQ(plain_out.size(), 6 + payload.size() + 4);

  // SegmentEncoder: a large compressible frame goes out as full-size payload slices, each
  // compressed on its own, and comes back whole.
  const Buffer big = textLike(400000, 9);
  for (bool compress : {true, false}) {
    Buffer wire;
    SegmentEncoder enc(wire, Framing::SegmentsLz4, compress);
    enc.addFrame(header(5, Opcode::Query, 1), big);
    enc.addFrame(header(5, Opcode::Query, 2), textLike(100, 2));
    enc.flush();
    FrameDecoder d = segmentDecoder(Direction::Request, Framing::SegmentsLz4);
    Collector c;
    CHECK(feedChunks(d, wire, c, 3000).ok());
    CHECK_EQ(c.frames.size(), size_t{2});
    CHECK(c.frames.size() == 2 && c.frames[0].body == big);
    CHECK_EQ(c.segments.size(), size_t{5});
    size_t total = 0;
    for (const SegmentInfo& s : c.segments) {
      CHECK_EQ(s.compressed, compress);
      total += s.payload_size;
    }
    CHECK_EQ(total, 400009 + 109);
    CHECK_EQ(c.segments[0].payload_size, kMaxSegmentPayload);
    CHECK_EQ(wire.size() < 400000 / 2, compress);
  }
}

TEST(compressed_frame_v4) {
  const Buffer text = textLike(3000, 4);
  // LZ4: flag set, body = 4-byte big-endian plain length + block, header length to match.
  {
    Buffer out;
    CHECK(appendCompressedFrame(out, header(4, Opcode::Query, 7, false, FrameFlags::Tracing), text,
                                Compression::Lz4));
    const FrameHeader h = decodeFrameHeader(out.data());
    CHECK_EQ(int{h.flags}, FrameFlags::Tracing | FrameFlags::Compression);
    CHECK_EQ(size_t{h.length}, out.size() - kFrameHeaderSize);
    CHECK(h.length < text.size());
    CHECK_EQ(int{h.stream}, 7);
    const Bytes body = Bytes(out).subspan(kFrameHeaderSize);
    CHECK_EQ(uint32_t{body[0]} << 24 | uint32_t{body[1]} << 16 | uint32_t{body[2]} << 8 | body[3],
             uint32_t{3000});
    Buffer strict, plain;
    CHECK(lz4StrictDecode(body.subspan(4), text.size(), strict) && strict == text);
    CHECK(decompressBody(Compression::Lz4, body, 1 << 20, plain) && plain == text);
    // It is one well-formed frame for the decoder.
    FrameDecoder d(Direction::Request);
    Collector c;
    CHECK(d.decode(out, c).ok() && d.atBoundary());
    CHECK_EQ(c.frames.size(), size_t{1});
  }
  // Everything else goes out uncompressed with the flag cleared, even if it came in set:
  // snappy (not implemented), no compression, a body that does not shrink, an empty body,
  // STARTUP.
  struct Case {
    Compression c;
    Opcode op;
    Buffer body;
  };
  const Case cases[] = {{Compression::Snappy, Opcode::Query, text},
                        {Compression::None, Opcode::Query, text},
                        {Compression::Lz4, Opcode::Query, pattern(500)},
                        {Compression::Lz4, Opcode::Query, {}},
                        {Compression::Lz4, Opcode::Query, {1, 2, 3}},
                        {Compression::Lz4, Opcode::Startup, text}};
  for (const Case& cs : cases) {
    Buffer out;
    const uint8_t flags = FrameFlags::Compression | FrameFlags::Warning;
    CHECK(!appendCompressedFrame(out, header(4, cs.op, 3, false, flags), cs.body, cs.c));
    CHECK(out == frame(header(4, cs.op, 3, false, FrameFlags::Warning), cs.body));
  }
  // v5: bodies are never compressed; the frame is written as appendFrame() writes it.
  Buffer out;
  CHECK(!appendCompressedFrame(out, header(5, Opcode::Query, 3, false, FrameFlags::Compression),
                               text, Compression::Lz4));
  CHECK(out == frame(header(5, Opcode::Query, 3, false, FrameFlags::Compression), text));
  // compressBody: LZ4 only.
  Buffer cb;
  CHECK(compressBody(Compression::Lz4, text, cb));
  CHECK(!compressBody(Compression::Snappy, text, cb));
  CHECK(!compressBody(Compression::None, text, cb));
}

TEST(offsets_stop_at_next_boundary) {
  // The recipe for a caller that must change what it does with a direction at the next
  // legal point (take over the byte stream, insert a reply): pause() from the callback in
  // which the boundary advances. decode() then returns with the rest of the input held, and
  // lastBoundary() == bytesConsumed() tells how much of the buffer lies before the cut.
  struct StopSink : FrameSink {
    explicit StopSink(FrameDecoder& d) : d_(d) {}
    BodyMode onHeader(const FrameHeader&) override { return BodyMode::Streamed; }
    void onFrame(const Frame&) override {}
    void onBodyChunk(const FrameHeader&, Bytes, bool last) override {
      frames += last ? 1 : 0;
      if (last && d_.framing() == Framing::Legacy && armed) {
        d_.pause();
      }
    }
    void onSegmentEnd(const SegmentInfo& s) override {
      if (s.boundary && armed) {
        d_.pause();
      }
    }
    FrameDecoder& d_;
    bool armed = false;
    int frames = 0;
  };
  for (Framing framing : {Framing::Legacy, Framing::Segments, Framing::SegmentsLz4}) {
    // A large frame (three segments in v5), then two small ones.
    Buffer wire;
    uint64_t first_end = 0;
    if (framing == Framing::Legacy) {
      appendFrame(wire, header(4, Opcode::Result, 1, true), pattern(300000));
      first_end = wire.size();
      appendFrame(wire, header(4, Opcode::Result, 2, true), pattern(10));
      appendFrame(wire, header(4, Opcode::Result, 3, true), pattern(10));
    } else {
      SegmentEncoder enc(wire, framing);
      enc.addFrame(header(5, Opcode::Result, 1, true), pattern(300000));
      first_end = wire.size();
      enc.addFrame(header(5, Opcode::Result, 2, true), pattern(10));
      enc.addFrame(header(5, Opcode::Result, 3, true), pattern(10));
      enc.flush();
    }
    FrameDecoder d = segmentDecoder(Direction::Response, framing);
    StopSink s(d);
    // First read: ends inside the large frame.
    CHECK(d.decode(Bytes(wire).first(140000), s).ok());
    CHECK_EQ(d.lastBoundary(), uint64_t{0});
    // The caller now wants to cut in. Second read: the rest of the stream in one buffer.
    s.armed = true;
    const uint64_t base = d.bytesReceived();
    CHECK(d.decode(Bytes(wire).subspan(140000), s).ok());
    CHECK(d.paused());
    CHECK_EQ(s.frames, 1);
    CHECK_EQ(d.lastBoundary(), first_end);
    CHECK_EQ(d.bytesConsumed(), first_end);
    CHECK_EQ(d.lastBoundary() - base, first_end - 140000); // bytes of this buffer before the cut
    CHECK_EQ(uint64_t{d.bufferedBytes()}, wire.size() - first_end);
    // After the cut the held bytes are decoded as usual.
    s.armed = false;
    d.resume();
    CHECK(d.decode({}, s).ok());
    CHECK_EQ(s.frames, 3);
    CHECK(d.atBoundary());
    CHECK_EQ(d.lastBoundary(), uint64_t{wire.size()});
  }
}
