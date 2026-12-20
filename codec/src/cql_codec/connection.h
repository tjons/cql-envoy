// Both directions of one CQL connection, with the handshake tracking needed to follow the
// v5 switch from legacy frames to segments.
#pragma once

#include "cql_codec/decoder.h"

namespace cql {

// Protocol v5 (native_protocol_v5.spec section 2.3.1): both peers switch to segment framing
// right after the server answers STARTUP with READY or AUTHENTICATE. Whether segments use
// the LZ4 format comes from the COMPRESSION option of STARTUP.
//
// The request decoder pauses itself after a v5 STARTUP, because the framing of the bytes
// that follow is not known until the server's reply has been decoded. A well-behaved client
// sends nothing in between, so normally nothing is held back. Once the reply is seen the
// decoder is resumed; anything it was holding is dispatched by the next onRequestData()
// call (pass empty data to flush it right away; see requestBacklog()).
//
// STARTUP is always buffered by the codec, because it has to be parsed. The caller's sink
// still receives it in the body mode its onHeader() returned: one onFrame() for Buffered, one
// onBodyChunk(last = true) holding the whole body for Streamed, however the frame was split
// across onRequestData() calls.
class ConnectionCodec {
public:
  explicit ConnectionCodec(DecoderConfig config = {});

  Status onRequestData(Bytes data, FrameSink& sink);
  Status onResponseData(Bytes data, FrameSink& sink);

  // True once STARTUP has been answered with READY or AUTHENTICATE.
  bool startupAccepted() const { return startup_accepted_; }
  // True while a STARTUP is waiting for its reply.
  bool startupPending() const { return startup_pending_; }
  // Protocol version of the last STARTUP seen (0 before that).
  uint8_t version() const { return version_; }
  // Compression requested by the last STARTUP. For v3/v4 this is the algorithm of frame
  // bodies carrying FrameFlags::Compression; for v5 it selects the LZ4 segment format.
  Compression compression() const { return compression_; }

  // Request bytes held back, waiting for onRequestData() to be called again.
  size_t requestBacklog() const { return request_.paused() ? 0 : request_.bufferedBytes(); }

  FrameDecoder& request() { return request_; }
  FrameDecoder& response() { return response_; }
  const FrameDecoder& request() const { return request_; }
  const FrameDecoder& response() const { return response_; }

private:
  class RequestTap;
  class ResponseTap;

  void onStartup(const Frame& frame);
  void onResponseEnd(const FrameHeader& h);

  FrameDecoder request_;
  FrameDecoder response_;
  bool startup_pending_ = false;
  bool startup_accepted_ = false;
  int16_t startup_stream_ = 0;
  uint8_t version_ = 0;
  Compression compression_ = Compression::None;
  bool compression_unknown_ = false;
  // Body mode the caller's sink chose for the STARTUP frame in progress. Lives here because
  // the taps are created per onRequestData() call and a frame can span calls.
  BodyMode startup_mode_ = BodyMode::Buffered;
};

} // namespace cql
