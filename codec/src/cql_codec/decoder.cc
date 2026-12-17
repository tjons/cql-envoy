#include "cql_codec/decoder.h"

#include <algorithm>

namespace cql {

namespace {
// Capacity above which an emptied buffer is released rather than kept for reuse.
constexpr size_t kKeepCapacity = 1 << 20;

void release(Buffer& b) {
  if (b.capacity() > kKeepCapacity) {
    Buffer().swap(b);
  } else {
    b.clear();
  }
}
} // namespace

FrameDecoder::FrameDecoder(Direction direction, DecoderConfig config)
    : direction_(direction), config_(config) {}

void FrameDecoder::fail(ErrorCode code, std::string message) {
  if (status_.ok()) {
    status_.code = code;
    status_.message = std::move(message);
  }
}

void FrameDecoder::setFraming(Framing framing) {
  const bool at_boundary =
      (state_ == State::LegacyHeader || state_ == State::SegHeader) && !env_active_;
  if (!at_boundary) {
    fail(ErrorCode::InvalidState, "framing switch in the middle of a frame");
    return;
  }
  framing_ = framing;
  state_ = framing == Framing::Legacy ? State::LegacyHeader : State::SegHeader;
}

bool FrameDecoder::atBoundary() const {
  return bufferedBytes() == 0 && !env_active_ &&
         (state_ == State::LegacyHeader || state_ == State::SegHeader);
}

size_t FrameDecoder::needed() const {
  switch (state_) {
  case State::LegacyHeader:
    return kFrameHeaderSize;
  case State::LegacyBody:
    return hdr_.length;
  case State::LegacyStream:
    return 1;
  case State::SegHeader:
    return framing_ == Framing::SegmentsLz4 ? kSegmentHeaderSizeLz4 : kSegmentHeaderSize;
  case State::SegPayload:
    return size_t{seg_len_} + kSegmentTrailerSize;
  }
  return 1;
}

bool FrameDecoder::checkHeader(const FrameHeader& h, FrameSink& sink) {
  if (h.direction() != direction_) {
    fail(ErrorCode::WrongDirection, "frame direction bit does not match the stream");
    return false;
  }
  if (h.version < config_.min_version || h.version > config_.max_version) {
    if (h.version < kMinVersion || !sink.onUnsupportedVersion(h)) {
      fail(ErrorCode::UnsupportedVersion,
           "unsupported protocol version " + std::to_string(h.version));
      return false;
    }
  }
  if (config_.validate_opcode && !opcodeValidFor(h.opcode, direction_)) {
    fail(ErrorCode::UnknownOpcode, "invalid opcode " + std::to_string(h.opcode));
    return false;
  }
  if (h.length > config_.max_frame_size || h.length > 0x7FFFFFFFu) {
    fail(ErrorCode::FrameTooLarge, "frame body of " + std::to_string(h.length) +
                                       " bytes exceeds the limit of " +
                                       std::to_string(config_.max_frame_size));
    return false;
  }
  return true;
}

Status FrameDecoder::decode(Bytes data, FrameSink& sink) {
  if (!status_.ok()) {
    return status_;
  }
  received_ += data.size();
  // First finish whatever is stashed, topping it up with just enough input to complete
  // the unit in progress, so that the rest of `data` can be parsed in place.
  while (bufferedBytes() > 0 && !paused_) {
    const size_t need = needed();
    if (bufferedBytes() < need) {
      if (stash_pos_ > 0) {
        stash_.erase(stash_.begin(), stash_.begin() + static_cast<ptrdiff_t>(stash_pos_));
        stash_pos_ = 0;
      }
      const size_t take = std::min(need - stash_.size(), data.size());
      stash_.insert(stash_.end(), data.begin(), data.begin() + static_cast<ptrdiff_t>(take));
      data = data.subspan(take);
      if (stash_.size() < need) {
        return status_;
      }
    }
    stash_pos_ += parse(Bytes(stash_).subspan(stash_pos_), sink);
    if (!status_.ok()) {
      return status_;
    }
    if (stash_pos_ == stash_.size()) {
      release(stash_);
      stash_pos_ = 0;
    }
  }
  if (paused_) {
    if (bufferedBytes() + data.size() > size_t{config_.max_frame_size} + 2 * kMaxSegmentPayload) {
      fail(ErrorCode::BufferOverflow, "too much data received while paused");
      return status_;
    }
    stash_.insert(stash_.end(), data.begin(), data.end());
    return status_;
  }
  const size_t used = parse(data, sink);
  if (status_.ok() && used < data.size()) {
    // Here the stash is empty: keep the partial unit (or everything after a pause).
    stash_.assign(data.begin() + static_cast<ptrdiff_t>(used), data.end());
    stash_pos_ = 0;
  }
  return status_;
}

size_t FrameDecoder::parse(Bytes in, FrameSink& sink) {
  size_t pos = 0;
  while (!paused_ && status_.ok() && in.size() - pos >= needed()) {
    pos += step(in.subspan(pos), sink);
  }
  return pos;
}

// Processes exactly one unit from the front of `in`, which holds at least needed() bytes.
size_t FrameDecoder::step(Bytes in, FrameSink& sink) {
  switch (state_) {
  case State::LegacyHeader: {
    hdr_ = decodeFrameHeader(in.data());
    frame_pos_ = FramePosition{pos_, 0, false, 0};
    if (!checkHeader(hdr_, sink)) {
      return 0;
    }
    frame_pos_.end = pos_ + kFrameHeaderSize + hdr_.length;
    frame_pos_.end_known = true;
    pos_ += kFrameHeaderSize;
    const BodyMode mode = sink.onHeader(hdr_);
    if (hdr_.length == 0) {
      boundary_ = pos_;
      if (mode == BodyMode::Buffered) {
        sink.onFrame(Frame{hdr_, {}, Framing::Legacy});
      } else {
        sink.onBodyChunk(hdr_, {}, true);
      }
    } else if (mode == BodyMode::Buffered) {
      state_ = State::LegacyBody;
    } else {
      state_ = State::LegacyStream;
      remaining_ = hdr_.length;
    }
    return kFrameHeaderSize;
  }
  case State::LegacyBody: {
    state_ = State::LegacyHeader; // before the callback, so it may switch framing
    pos_ += hdr_.length;
    boundary_ = pos_;
    sink.onFrame(Frame{hdr_, in.first(hdr_.length), Framing::Legacy});
    return hdr_.length;
  }
  case State::LegacyStream: {
    const size_t n = std::min<size_t>(remaining_, in.size());
    remaining_ -= static_cast<uint32_t>(n);
    const bool last = remaining_ == 0;
    pos_ += n;
    if (last) {
      state_ = State::LegacyHeader;
      boundary_ = pos_;
    }
    sink.onBodyChunk(hdr_, in.first(n), last);
    return n;
  }
  case State::SegHeader: {
    const size_t hsize = needed();
    const size_t dsize = hsize - 3;
    uint64_t h = 0;
    for (size_t i = 0; i < dsize; i++) {
      h |= uint64_t{in[i]} << (8 * i);
    }
    const uint32_t want = uint32_t{in[dsize]} | uint32_t{in[dsize + 1]} << 8 |
                          uint32_t{in[dsize + 2]} << 16;
    if (crc24(in.first(dsize)) != want) {
      fail(ErrorCode::BadHeaderCrc, "segment header CRC24 mismatch");
      return 0;
    }
    seg_len_ = static_cast<uint32_t>(h & kMaxSegmentPayload);
    if (framing_ == Framing::SegmentsLz4) {
      seg_uncompressed_ = static_cast<uint32_t>((h >> 17) & kMaxSegmentPayload);
      seg_self_contained_ = (h >> 34) & 1;
    } else {
      seg_uncompressed_ = 0;
      seg_self_contained_ = (h >> 17) & 1;
    }
    state_ = State::SegPayload;
    seg_begin_ = pos_;
    pos_ += hsize;
    return hsize;
  }
  case State::SegPayload: {
    Bytes payload = in.first(seg_len_);
    const uint8_t* t = in.data() + seg_len_;
    const uint32_t want =
        uint32_t{t[0]} | uint32_t{t[1]} << 8 | uint32_t{t[2]} << 16 | uint32_t{t[3]} << 24;
    if (crc32Payload(payload) != want) {
      fail(ErrorCode::BadPayloadCrc, "segment payload CRC32 mismatch");
      return 0;
    }
    const bool compressed = seg_uncompressed_ != 0;
    if (compressed) {
      scratch_.resize(seg_uncompressed_);
      if (!lz4DecompressBlock(payload, scratch_.data(), seg_uncompressed_)) {
        fail(ErrorCode::BadCompression, "segment payload is not valid LZ4");
        return 0;
      }
      payload = scratch_;
    }
    // The header size is taken from the offsets, not from framing_: a callback of this
    // segment may switch the framing of what follows.
    const size_t hsize = static_cast<size_t>(pos_ - seg_begin_);
    const size_t rest = size_t{seg_len_} + kSegmentTrailerSize;
    state_ = State::SegHeader;
    pos_ += rest;
    processSegment(payload, sink);
    if (status_.ok()) {
      const bool boundary = !env_active_;
      if (boundary) {
        boundary_ = pos_;
      }
      sink.onSegmentEnd(SegmentInfo{seg_self_contained_, compressed, payload.size(), hsize + rest,
                                    seg_begin_, pos_, boundary});
    }
    return rest;
  }
  }
  return 0;
}

void FrameDecoder::processSegment(Bytes payload, FrameSink& sink) {
  if (seg_self_contained_) {
    if (env_active_) {
      fail(ErrorCode::BadSegment, "self-contained segment inside a multi-segment frame");
      return;
    }
    // One or more whole frames.
    size_t pos = 0;
    while (pos < payload.size()) {
      if (payload.size() - pos < kFrameHeaderSize) {
        fail(ErrorCode::BadSegment, "partial frame header in a self-contained segment");
        return;
      }
      hdr_ = decodeFrameHeader(payload.data() + pos);
      frame_pos_ = FramePosition{seg_begin_, pos_, true, static_cast<uint32_t>(pos)};
      if (!checkHeader(hdr_, sink)) {
        return;
      }
      pos += kFrameHeaderSize;
      if (payload.size() - pos < hdr_.length) {
        fail(ErrorCode::BadSegment, "partial frame body in a self-contained segment");
        return;
      }
      const Bytes body = payload.subspan(pos, hdr_.length);
      pos += hdr_.length;
      if (sink.onHeader(hdr_) == BodyMode::Buffered) {
        sink.onFrame(Frame{hdr_, body, framing_});
      } else {
        sink.onBodyChunk(hdr_, body, true);
      }
      if (!status_.ok()) {
        return;
      }
    }
    return;
  }

  // A slice of one large frame.
  if (!env_active_) {
    env_begin_ = seg_begin_;
  }
  env_active_ = true;
  if (!env_has_header_) {
    const size_t take = std::min<size_t>(kFrameHeaderSize - env_hdr_n_, payload.size());
    if (take > 0) {
      std::memcpy(env_hdr_ + env_hdr_n_, payload.data(), take);
    }
    env_hdr_n_ = static_cast<uint8_t>(env_hdr_n_ + take);
    payload = payload.subspan(take);
    if (env_hdr_n_ < kFrameHeaderSize) {
      return;
    }
    hdr_ = decodeFrameHeader(env_hdr_);
    frame_pos_ = FramePosition{env_begin_, 0, false, 0};
    if (!checkHeader(hdr_, sink)) {
      return;
    }
    env_has_header_ = true;
    env_remaining_ = hdr_.length;
    env_mode_ = sink.onHeader(hdr_);
    env_buf_.clear();
  }
  if (payload.size() > env_remaining_) {
    fail(ErrorCode::BadSegment, "bytes past the end of a multi-segment frame");
    return;
  }
  env_remaining_ -= static_cast<uint32_t>(payload.size());
  const bool last = env_remaining_ == 0;
  if (last) {
    env_active_ = false;
    env_has_header_ = false;
    env_hdr_n_ = 0;
    frame_pos_.end = pos_;
    frame_pos_.end_known = true;
  }
  if (env_mode_ == BodyMode::Streamed) {
    if (last || !payload.empty()) {
      sink.onBodyChunk(hdr_, payload, last);
    }
  } else {
    env_buf_.insert(env_buf_.end(), payload.begin(), payload.end());
    if (last) {
      sink.onFrame(Frame{hdr_, env_buf_, framing_});
      release(env_buf_);
    }
  }
}

} // namespace cql
