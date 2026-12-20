#include "cql_codec/connection.h"

#include "cql_codec/messages.h"

namespace cql {

// Sits between the request decoder and the caller's sink to observe STARTUP.
class ConnectionCodec::RequestTap : public FrameSink {
public:
  RequestTap(ConnectionCodec& codec, FrameSink& user) : codec_(codec), user_(user) {}

  BodyMode onHeader(const FrameHeader& h) override {
    const BodyMode mode = user_.onHeader(h);
    if (h.is(Opcode::Startup)) {
      // STARTUP is always inspected; the caller still gets it in the mode it asked for.
      // The choice is kept in the codec, not in this per-call object: the rest of the frame
      // may arrive in a later onRequestData() call.
      codec_.startup_mode_ = mode;
      return BodyMode::Buffered;
    }
    return mode;
  }
  void onFrame(const Frame& f) override {
    if (!f.header.is(Opcode::Startup)) {
      user_.onFrame(f);
      return;
    }
    codec_.onStartup(f);
    if (!codec_.request_.status().ok()) {
      return;
    }
    if (codec_.startup_mode_ == BodyMode::Buffered) {
      user_.onFrame(f);
    } else {
      user_.onBodyChunk(f.header, f.body, true);
    }
  }
  void onBodyChunk(const FrameHeader& h, Bytes chunk, bool last) override {
    user_.onBodyChunk(h, chunk, last);
  }
  void onSegmentEnd(const SegmentInfo& s) override { user_.onSegmentEnd(s); }
  bool onUnsupportedVersion(const FrameHeader& h) override {
    return user_.onUnsupportedVersion(h);
  }

private:
  ConnectionCodec& codec_;
  FrameSink& user_;
};

// Observes the end of each response frame to catch the reply to STARTUP.
class ConnectionCodec::ResponseTap : public FrameSink {
public:
  ResponseTap(ConnectionCodec& codec, FrameSink& user) : codec_(codec), user_(user) {}

  BodyMode onHeader(const FrameHeader& h) override { return user_.onHeader(h); }
  void onFrame(const Frame& f) override {
    user_.onFrame(f);
    codec_.onResponseEnd(f.header);
  }
  void onBodyChunk(const FrameHeader& h, Bytes chunk, bool last) override {
    user_.onBodyChunk(h, chunk, last);
    if (last) {
      codec_.onResponseEnd(h);
    }
  }
  void onSegmentEnd(const SegmentInfo& s) override { user_.onSegmentEnd(s); }
  bool onUnsupportedVersion(const FrameHeader& h) override {
    return user_.onUnsupportedVersion(h);
  }

private:
  ConnectionCodec& codec_;
  FrameSink& user_;
};

ConnectionCodec::ConnectionCodec(DecoderConfig config)
    : request_(Direction::Request, config), response_(Direction::Response, config) {}

Status ConnectionCodec::onRequestData(Bytes data, FrameSink& sink) {
  RequestTap tap(*this, sink);
  return request_.decode(data, tap);
}

Status ConnectionCodec::onResponseData(Bytes data, FrameSink& sink) {
  ResponseTap tap(*this, sink);
  return response_.decode(data, tap);
}

void ConnectionCodec::onStartup(const Frame& f) {
  if (startup_accepted_ || startup_pending_) {
    // Cassandra rejects a second STARTUP; pass it through and let the server answer.
    return;
  }
  // STARTUP is never compressed (the compression algorithm is what it negotiates).
  if (f.header.flags & FrameFlags::Compression) {
    request_.fail(ErrorCode::BadHandshake, "compressed STARTUP");
    return;
  }
  BodyPrefix prefix;
  Bytes message;
  Startup startup;
  if (!parseBodyPrefix(f.header, f.body, prefix, message) || !parseStartup(message, startup)) {
    request_.fail(ErrorCode::BadHandshake, "malformed STARTUP");
    return;
  }
  version_ = f.header.version;
  startup_stream_ = f.header.stream;
  compression_ = Compression::None;
  compression_unknown_ = false;
  if (auto c = startup.option("COMPRESSION")) {
    if (*c == "lz4") {
      compression_ = Compression::Lz4;
    } else if (*c == "snappy") {
      compression_ = Compression::Snappy;
    } else {
      compression_unknown_ = true;
    }
  }
  startup_pending_ = true;
  if (version_ >= 5) {
    // The framing of what follows depends on the server's reply.
    request_.pause();
  }
}

void ConnectionCodec::onResponseEnd(const FrameHeader& h) {
  // The reply to STARTUP is READY, AUTHENTICATE or ERROR on STARTUP's stream id. SUPPORTED
  // is excluded explicitly: it answers an OPTIONS, and drivers reuse the stream id (the
  // Java driver sends OPTIONS, STARTUP and AUTH_RESPONSE all on stream 0).
  if (!startup_pending_ || h.stream != startup_stream_ || h.is(Opcode::Supported)) {
    return;
  }
  startup_pending_ = false;
  if (h.is(Opcode::Ready) || h.is(Opcode::Authenticate)) {
    startup_accepted_ = true;
    if (version_ >= 5) {
      // v5 knows only LZ4; a server accepting anything else is not one we can follow.
      if (compression_unknown_ || compression_ == Compression::Snappy) {
        response_.fail(ErrorCode::BadHandshake,
                       "server accepted a v5 STARTUP with an unsupported compression");
        return;
      }
      const Framing framing =
          compression_ == Compression::Lz4 ? Framing::SegmentsLz4 : Framing::Segments;
      response_.setFraming(framing);
      request_.setFraming(framing);
    }
  }
  // Anything else (normally ERROR) leaves the connection in legacy framing.
  request_.resume();
}

} // namespace cql
