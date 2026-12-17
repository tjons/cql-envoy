// Streaming frame decoder for one direction of a CQL connection.
#pragma once

#include "cql_codec/frame.h"
#include "cql_codec/types.h"

namespace cql {

struct DecoderConfig {
  // Largest accepted frame body. Checked on the header, before any body byte is buffered.
  uint32_t max_frame_size = kDefaultMaxFrameSize;
  uint8_t min_version = kMinVersion;
  uint8_t max_version = kMaxVersion;
  // Reject unknown opcodes and opcodes travelling in the wrong direction.
  bool validate_opcode = true;
};

// What the decoder should do with a frame's body, chosen per frame from its header.
enum class BodyMode : uint8_t {
  // Deliver the complete body in one onFrame() call. The decoder buffers the body only if
  // it arrives split across decode() calls (or across v5 segments).
  Buffered,
  // Header-only fast path: body bytes are handed to onBodyChunk() as they arrive, never
  // buffered or copied by the decoder (v5: one chunk per verified segment).
  Streamed,
};

struct Frame {
  const FrameHeader& header;
  Bytes body;      // valid only during the callback
  Framing framing; // framing the frame arrived in
};

struct SegmentInfo {
  bool self_contained;
  bool compressed;     // payload was LZ4-compressed on the wire
  size_t payload_size; // uncompressed payload size
  size_t wire_size;    // header + payload as sent + CRC32 trailer
};

// Callbacks run synchronously inside FrameDecoder::decode(). All spans are views into the
// caller's input or the decoder's buffers and die when the callback returns. Callbacks must
// not call decode() on the same decoder.
class FrameSink {
public:
  virtual ~FrameSink() = default;
  // Called once per frame, as soon as its 9-byte header is complete and valid.
  virtual BodyMode onHeader(const FrameHeader&) { return BodyMode::Buffered; }
  // A frame header carries a protocol version outside [min_version, max_version] but with
  // the same 9-byte layout (anything >= 3: v6-beta, DSE 0x41/0x42, ...). Drivers probe
  // with such versions and rely on the server's Protocol_error reply to step down, so a
  // proxy may want to hand the frame to the server instead of failing. Return true to have
  // the frame framed and delivered like any other (its body cannot be trusted to parse);
  // return false (the default) to fail the decoder with UnsupportedVersion. Versions
  // below 3 use a different header layout and always fail.
  virtual bool onUnsupportedVersion(const FrameHeader&) { return false; }
  // BodyMode::Buffered: the complete frame.
  virtual void onFrame(const Frame& frame) = 0;
  // BodyMode::Streamed: zero or more chunks; `last` marks the end of the frame. A frame with
  // an empty body gets exactly one call with an empty chunk and last = true.
  virtual void onBodyChunk(const FrameHeader&, Bytes /*chunk*/, bool /*last*/) {}
  // v5 only: a segment has been fully processed (all its frames or its chunk delivered).
  // Lets a forwarder reproduce the sender's segmentation.
  virtual void onSegmentEnd(const SegmentInfo&) {}
};

class FrameDecoder {
public:
  explicit FrameDecoder(Direction direction, DecoderConfig config = {});

  // Consumes all of `data`: complete units are dispatched to `sink`, a trailing partial
  // unit is kept until the next call. Input that lies wholly inside `data` is not copied.
  // After an error the decoder stays failed and returns the same status.
  Status decode(Bytes data, FrameSink& sink);

  // Stop dispatching after the current frame (legacy framing) or current segment (v5).
  // May be called from a callback. Further input is buffered, up to max_frame_size plus one
  // segment; decode() fails with BufferOverflow beyond that.
  void pause() { paused_ = true; }
  // Clears the pause. Buffered input is dispatched by the next decode() call (which may be
  // given empty data).
  void resume() { paused_ = false; }
  bool paused() const { return paused_; }

  // Switches framing for the bytes that follow. Legal only at a frame/segment boundary,
  // including from the callback that delivers the end of a frame. Otherwise the decoder
  // fails with InvalidState.
  void setFraming(Framing framing);
  Framing framing() const { return framing_; }

  // Fails the decoder from a callback (or outside one).
  void fail(ErrorCode code, std::string message);

  const Status& status() const { return status_; }
  // Header of the frame most recently started. After a header-level failure
  // (UnsupportedVersion, UnknownOpcode, FrameTooLarge) this is the offending header, which
  // gives a proxy the stream id it needs to answer with an ERROR frame.
  const FrameHeader& lastHeader() const { return hdr_; }
  Direction direction() const { return direction_; }
  // Bytes received but not yet dispatched (a partial unit, or anything held by pause()).
  size_t bufferedBytes() const { return stash_.size() - stash_pos_; }
  // True if the stream could end here cleanly: no partial frame, segment or multi-segment
  // frame is pending.
  bool atBoundary() const;

private:
  enum class State : uint8_t { LegacyHeader, LegacyBody, LegacyStream, SegHeader, SegPayload };

  size_t needed() const;
  size_t parse(Bytes in, FrameSink& sink);
  size_t step(Bytes in, FrameSink& sink);
  bool checkHeader(const FrameHeader& h, FrameSink& sink);
  void processSegment(Bytes payload, FrameSink& sink);

  const Direction direction_;
  const DecoderConfig config_;
  Status status_;
  Framing framing_ = Framing::Legacy;
  State state_ = State::LegacyHeader;
  bool paused_ = false;

  Buffer stash_; // undispatched input
  size_t stash_pos_ = 0;

  FrameHeader hdr_;       // frame in progress (legacy body, or multi-segment frame)
  uint32_t remaining_ = 0; // LegacyStream: body bytes still to come

  // Current segment.
  uint32_t seg_len_ = 0;          // payload bytes on the wire
  uint32_t seg_uncompressed_ = 0; // LZ4 format: uncompressed size, 0 = stored
  bool seg_self_contained_ = false;
  Buffer scratch_; // decompressed segment payload

  // Frame spanning several non-self-contained segments.
  bool env_active_ = false;     // inside a multi-segment frame
  bool env_has_header_ = false; // its 9-byte header is complete
  uint8_t env_hdr_[kFrameHeaderSize];
  uint8_t env_hdr_n_ = 0;
  BodyMode env_mode_ = BodyMode::Buffered;
  uint32_t env_remaining_ = 0;
  Buffer env_buf_;
};

} // namespace cql
