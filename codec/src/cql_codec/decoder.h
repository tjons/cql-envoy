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

// ---- stream offsets ----
//
// Every FrameDecoder numbers the bytes of its direction: offset 0 is the first byte ever
// passed to decode(), offset N is the position after N bytes. Offsets are a property of the
// byte stream alone. They do not depend on how the input was cut into decode() calls, on the
// body mode, or on pause(): only the moment at which a callback fires depends on those.
// Bytes passed to a decoder that has already failed are not counted.

struct SegmentInfo {
  bool self_contained;
  bool compressed;     // payload was LZ4-compressed on the wire
  size_t payload_size; // uncompressed payload size
  size_t wire_size;    // header + payload as sent + CRC32 trailer
  // The segment occupies the stream offsets [wire_begin, wire_end): wire_begin is its first
  // header byte, wire_end is one past its CRC32 trailer (wire_begin + wire_size).
  uint64_t wire_begin = 0;
  uint64_t wire_end = 0;
  // True if no frame is partially delivered at wire_end, so that the stream may be cut, or
  // other segments inserted, at that offset. Always true for a self-contained segment; for
  // one that is not self-contained, true only if it holds the end of its frame.
  bool boundary = false;
};

// Where the frame most recently started lies in the stream (FrameDecoder::framePosition()).
struct FramePosition {
  // Legacy framing: the frame's own bytes are [begin, end), the 9-byte header first, and
  // end = begin + 9 + header.length. `end` is known from the header alone, so it is already
  // set in onHeader(), also for a Streamed body of which nothing has arrived yet.
  //
  // v5 segments: a frame travels inside segment payloads (which may be compressed) and has
  // no byte range of its own. `begin` is the wire_begin of the segment that holds the
  // frame's first header byte, `end` the wire_end of the segment that holds its last byte.
  // For a frame inside a self-contained segment both are that segment's and are set in
  // onHeader(). For a frame that spans segments `end` is unknown (end_known == false,
  // end == 0) until the callback that delivers the end of the frame.
  uint64_t begin = 0;
  uint64_t end = 0;
  bool end_known = false;
  // v5 only: offset of the frame's first header byte inside the uncompressed payload of
  // the segment at `begin`. Zero in legacy framing and for a frame that spans segments.
  uint32_t payload_offset = 0;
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

  // ---- stream offsets (see "stream offsets" above) ----

  // Total number of bytes passed to decode(), i.e. the offset of the next byte to arrive.
  uint64_t bytesReceived() const { return received_; }
  // Offset up to which the stream has been dispatched. Between decode() calls this equals
  // bytesReceived() - bufferedBytes(). Inside a callback it is the end of the bytes that
  // callback accounts for: legacy framing: the end of the header in onHeader(), of the chunk
  // in onBodyChunk(), of the frame in onFrame(); v5: the end of the segment being processed,
  // in every callback that segment causes. Not meaningful once the decoder has failed.
  uint64_t bytesConsumed() const { return pos_; }
  // The greatest offset <= bytesConsumed() at which no frame and no segment is partially
  // delivered: a legal place to end the stream, or to insert complete frames (legacy) or
  // complete segments (v5) of one's own. Starts at 0. Legacy framing: the end of the last
  // complete frame. v5: the end of the last segment after which no multi-segment frame is
  // in progress; the end of a frame inside a segment that holds further frames is not such
  // a point. It advances immediately before the callback that delivers the end of a legacy
  // frame, and immediately before onSegmentEnd() in v5. It stays valid after a failure:
  // everything before it was well-formed.
  //
  // Whatever is inserted at this offset must use the framing of the bytes that follow it.
  // Between decode() calls that is framing(). Inside a callback it may not be known yet:
  // ConnectionCodec switches to segments right after the callback that ends the reply to
  // STARTUP, at exactly this kind of offset.
  uint64_t lastBoundary() const { return boundary_; }
  // Position of the frame most recently started (the one lastHeader() describes). Valid
  // from that frame's onHeader() on; `begin` is also set when the header was refused.
  const FramePosition& framePosition() const { return frame_pos_; }

  // True if the stream could end here cleanly: no partial frame, segment or multi-segment
  // frame is pending. Equivalent to lastBoundary() == bytesReceived().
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

  uint64_t received_ = 0;  // bytes passed to decode()
  uint64_t pos_ = 0;       // stream offset of the next byte to dispatch
  uint64_t boundary_ = 0;  // see lastBoundary()
  uint64_t seg_begin_ = 0; // offset of the current segment's header
  uint64_t env_begin_ = 0; // offset of the segment that started the multi-segment frame
  FramePosition frame_pos_;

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
