#include "contrib/cql_proxy/filters/network/source/cql_session.h"

#include <utility>

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

namespace {

// Limit for decompressing a protocol v3/v4 body that the session wants to look at.
constexpr size_t MaxDecompressedInspectedSize = 1024 * 1024;

cql::DecoderConfig decoderConfig(const SessionOptions& options) {
  cql::DecoderConfig config;
  config.max_frame_size = options.max_frame_size_;
  return config;
}

bool isSegmented(cql::Framing framing) { return framing != cql::Framing::Legacy; }

} // namespace

// ---- StreamRebuilder ----

void StreamRebuilder::beginStreamedFrame(const cql::FrameHeader& header, cql::Framing framing) {
  uint8_t encoded[cql::kFrameHeaderSize];
  cql::encodeFrameHeader(header, encoded);
  cql::Buffer& target = isSegmented(framing) ? segment_ : output_;
  target.insert(target.end(), encoded, encoded + cql::kFrameHeaderSize);
}

void StreamRebuilder::addChunk(cql::Bytes chunk, cql::Framing framing) {
  cql::putBytes(isSegmented(framing) ? segment_ : output_, chunk);
}

void StreamRebuilder::addFrame(const cql::FrameHeader& header, cql::Bytes body,
                               cql::Framing framing) {
  if (!isSegmented(framing)) {
    cql::appendFrame(output_, header, body);
    return;
  }
  const size_t frame_size = cql::kFrameHeaderSize + body.size();
  if (frame_size > cql::kMaxSegmentPayload) {
    // Too large for one segment: it goes out as a run of segments that are not self-contained,
    // which is also how it arrived if the body was not replaced.
    flushSegment(true, framing);
    cql::SegmentEncoder encoder(output_, framing);
    encoder.addFrame(header, body);
    encoder.flush();
    return;
  }
  if (segment_.size() + frame_size > cql::kMaxSegmentPayload) {
    // Only possible when an earlier frame of this segment was replaced by a larger one.
    flushSegment(true, framing);
  }
  cql::appendFrame(segment_, header, body);
}

bool StreamRebuilder::endSegment(bool self_contained, cql::Framing framing) {
  if (self_contained && segment_.size() > cql::kMaxSegmentPayload) {
    return false;
  }
  flushSegment(self_contained, framing);
  return true;
}

void StreamRebuilder::flushSegment(bool self_contained, cql::Framing framing) {
  if (segment_.empty()) {
    return;
  }
  cql::Bytes rest(segment_);
  // More than one segment's worth can only be pending for a frame that spans segments.
  while (rest.size() > cql::kMaxSegmentPayload) {
    cql::appendSegment(output_, rest.first(cql::kMaxSegmentPayload), false, framing);
    rest = rest.subspan(cql::kMaxSegmentPayload);
  }
  cql::appendSegment(output_, rest, self_contained, framing);
  segment_.clear();
}

// ---- Session::Sink ----

cql::BodyMode Session::Sink::onHeader(const cql::FrameHeader& header) {
  bool buffered;
  if (session_.isRequest(direction_)) {
    session_.callbacks_.onRequestFrame(header);
    buffered = session_.wantsRequestBody(header);
  } else {
    session_.callbacks_.onResponseFrame(header);
    if (header.version <= cql::kMaxVersion) {
      if (header.is(cql::Opcode::AuthSuccess)) {
        // Only now is the name the client claimed one the server vouches for.
        session_.state_.role_ = std::move(session_.claimed_role_);
        session_.claimed_role_.clear();
        session_.state_.ready_ = true;
        session_.callbacks_.onAuthResult(true);
      } else if (header.is(cql::Opcode::Ready)) {
        session_.state_.ready_ = true;
      }
    }
    buffered = session_.wantsResponseBody(header);
  }
  if (!buffered && session_.owns(direction_)) {
    session_.rebuilder(direction_)
        .beginStreamedFrame(header, session_.decoder(direction_).framing());
  }
  return buffered ? cql::BodyMode::Buffered : cql::BodyMode::Streamed;
}

bool Session::Sink::onUnsupportedVersion(const cql::FrameHeader& header) {
  // PLAN.md section 3: version probes (DSE 0x41/0x42, v6-beta) are forwarded and the server's
  // own Protocol_error makes the driver step down, exactly as on a direct connection. The codec
  // still refuses versions below 3, whose header has a different layout.
  session_.callbacks_.onUnsupportedVersion(direction_, header);
  return true;
}

void Session::Sink::onFrame(const cql::Frame& frame) {
  if (isSegmented(frame.framing)) {
    session_.frames_in_segment_[session_.isRequest(direction_) ? 0 : 1]++;
  }
  if (session_.isRequest(direction_)) {
    session_.onRequestFrame(frame);
  } else {
    session_.onResponseFrame(frame);
  }
}

void Session::Sink::onBodyChunk(const cql::FrameHeader&, cql::Bytes chunk, bool last) {
  const cql::Framing framing = session_.decoder(direction_).framing();
  if (session_.owns(direction_)) {
    session_.rebuilder(direction_).addChunk(chunk, framing);
  }
  if (last && isSegmented(framing)) {
    session_.frames_in_segment_[session_.isRequest(direction_) ? 0 : 1]++;
  }
}

void Session::Sink::onSegmentEnd(const cql::SegmentInfo& info) {
  uint32_t& frames = session_.frames_in_segment_[session_.isRequest(direction_) ? 0 : 1];
  session_.callbacks_.onSegment(direction_, frames);
  frames = 0;
  if (session_.owns(direction_)) {
    cql::FrameDecoder& decoder = session_.decoder(direction_);
    if (!session_.rebuilder(direction_).endSegment(info.self_contained, decoder.framing())) {
      decoder.fail(cql::ErrorCode::BadSegment,
                   "a rebuilt segment exceeds the segment payload limit");
    }
  }
}

// ---- Session ----

Session::Session(const SessionOptions& options, SessionCallbacks& callbacks)
    : options_(options), callbacks_(callbacks),
      owns_requests_(options.rebuild_requests_ || !options.reject_query_substring_.empty() ||
                     options.topology_state_ != nullptr),
      owns_responses_(options.rebuild_responses_ || options.topology_state_ != nullptr),
      codec_(decoderConfig(options)), request_sink_(*this, cql::Direction::Request),
      response_sink_(*this, cql::Direction::Response) {
  if (options_.topology_state_ != nullptr) {
    // EXTENSION POINT (topology rewriting). Still missing before this may be switched on:
    // TrackerOptions from the configuration (event address mode per driver), and
    // setLocalHostId() from the metadata of the upstream host tcp_proxy picked.
    tracker_ = std::make_unique<cql::topology::ConnectionTracker>(options_.topology_state_);
  }
}

bool Session::fail(cql::Direction direction, const cql::Status& status) {
  if (error_.ok()) {
    error_ = status;
    error_direction_ = direction;
  }
  return false;
}

bool Session::onRequestData(cql::Bytes data) {
  if (!error_.ok()) {
    return false;
  }
  const cql::Status status = codec_.onRequestData(data, request_sink_);
  if (!status.ok()) {
    return fail(cql::Direction::Request, status);
  }
  return true;
}

bool Session::onResponseData(cql::Bytes data) {
  if (!error_.ok()) {
    return false;
  }
  const bool request_was_paused = codec_.request().paused();
  const cql::Status status = codec_.onResponseData(data, response_sink_);
  if (!status.ok()) {
    return fail(cql::Direction::Response, status);
  }
  syncHandshakeState();
  if (request_was_paused && !codec_.request().paused() && codec_.requestBacklog() > 0) {
    // The codec held back what the client sent after a v5 STARTUP until the server's answer
    // settled the framing. Decode it now instead of waiting for the client's next bytes.
    const cql::Status flushed = codec_.onRequestData({}, request_sink_);
    if (!flushed.ok()) {
      return fail(cql::Direction::Request, flushed);
    }
  }
  return true;
}

void Session::syncHandshakeState() {
  if (startup_reported_ || !codec_.startupAccepted()) {
    return;
  }
  startup_reported_ = true;
  state_.protocol_version_ = codec_.version();
  state_.compression_ = codec_.compression();
  state_.v5_segments_ = isSegmented(codec_.response().framing());
  if (tracker_ != nullptr) {
    tracker_->setCompression(codec_.compression());
  }
  callbacks_.onStartupAccepted(state_.protocol_version_);
}

bool Session::wantsRequestBody(const cql::FrameHeader& header) const {
  // The codec inspects STARTUP itself and always buffers it. It remembers the mode chosen here
  // only for the duration of one decode call, so a STARTUP that arrives split across reads comes
  // back through onFrame() whatever was asked for. Asking for a buffered frame keeps the two
  // cases alike.
  if (header.is(cql::Opcode::Startup)) {
    return true;
  }
  // The body of a frame with a version the codec does not know cannot be trusted to parse.
  if (header.version > cql::kMaxVersion) {
    return false;
  }
  // TODO(cql_proxy): once authorization exists, a request too large to inspect has to be
  // refused, not waved through.
  if (header.length > MaxInspectedBodySize) {
    return false;
  }
  switch (static_cast<cql::Opcode>(header.opcode)) {
  case cql::Opcode::AuthResponse:
    return !state_.ready_;
  case cql::Opcode::Query:
    return !options_.reject_query_substring_.empty() || tracker_ != nullptr ||
           options_.statement_cache_ != nullptr;
  case cql::Opcode::Prepare:
    return tracker_ != nullptr || options_.statement_cache_ != nullptr;
  case cql::Opcode::Execute:
    return tracker_ != nullptr;
  default:
    return false;
  }
}

bool Session::wantsResponseBody(const cql::FrameHeader& header) const {
  if (header.version > cql::kMaxVersion) {
    return false;
  }
  // EXTENSION POINT (topology rewriting): every EVENT and every response to a tracked request
  // must be complete before it can be rewritten.
  if (tracker_ != nullptr && tracker_->wantsResponse(header)) {
    return true;
  }
  if (header.is(cql::Opcode::Error)) {
    return header.length <= MaxInspectedBodySize;
  }
  if (header.is(cql::Opcode::Result)) {
    // Set_keyspace results are tiny. Rows results of this size are buffered too, which costs a
    // copy only when the frame arrives split across reads.
    return header.length <= MaxInspectedResultSize;
  }
  return false;
}

void Session::onRequestFrame(const cql::Frame& frame) {
  const cql::FrameHeader& header = frame.header;
  if (header.is(cql::Opcode::AuthResponse)) {
    noteAuthResponse(frame);
  }

  // Development switch for the PLAN.md section 3 experiment: withhold one request and answer it
  // locally.
  if (header.is(cql::Opcode::Query) && !options_.reject_query_substring_.empty() &&
      queryContains(frame, options_.reject_query_substring_)) {
    rejectRequest(header, cql::ErrorCodes::Unauthorized,
                  "cql_proxy: the statement is not allowed (experimental.reject_query_substring)");
    return;
  }

  // EXTENSION POINT (topology rewriting, PLAN.md section 4.5). Disabled: tracker_ is null.
  if (tracker_ != nullptr && (header.is(cql::Opcode::Query) || header.is(cql::Opcode::Prepare) ||
                              header.is(cql::Opcode::Execute))) {
    if (tracker_->onRequest(header, frame.body) == cql::topology::RequestAction::Reject) {
      rejectRequest(header, cql::ErrorCodes::Overloaded,
                    "cql_proxy: too many topology requests in flight");
      return;
    }
  }

  // EXTENSION POINT (authorization, PLAN.md sections 4.2 and 5). Disabled: statement_cache_ is
  // null. The decision itself, EXECUTE and BATCH handling and the prepared-statement cache are
  // not written yet; a denial ends in rejectRequest(header, Unauthorized, ...), an unknown
  // prepared id on a constrained table in rejectRequest(header, Unprepared, ...).
  if (options_.statement_cache_ != nullptr &&
      (header.is(cql::Opcode::Query) || header.is(cql::Opcode::Prepare))) {
    analyzeStatement(frame);
  }

  if (owns_requests_) {
    request_out_.addFrame(header, frame.body, codec_.request().framing());
  }
}

void Session::onResponseFrame(const cql::Frame& frame) {
  const cql::FrameHeader& header = frame.header;
  if (header.is(cql::Opcode::Error)) {
    noteError(frame);
  } else if (header.is(cql::Opcode::Result)) {
    noteResult(frame);
  }

  const cql::Framing framing = codec_.response().framing();
  // EXTENSION POINT (topology rewriting, PLAN.md section 4.5). Disabled: tracker_ is null. This
  // is where a rewritten RESULT or EVENT replaces the original, which is why the session has to
  // own the response byte stream whenever a tracker exists.
  if (tracker_ != nullptr && tracker_->wantsResponse(header)) {
    cql::Buffer new_body;
    const cql::topology::Outcome outcome = tracker_->onResponse(header, frame.body, new_body);
    switch (outcome.action) {
    case cql::topology::Action::Pass:
      break;
    case cql::topology::Action::Replace:
      response_out_.addFrame(cql::topology::ConnectionTracker::outputHeader(header, new_body),
                             new_body, framing);
      return;
    case cql::topology::Action::Drop:
      return;
    case cql::topology::Action::Fail:
      // Must not reach the client as it is. An EVENT is dropped; a response is replaced by an
      // error on its stream.
      if (!header.is(cql::Opcode::Event)) {
        const LocalReply reply =
            makeError(header.version, header.stream, cql::ErrorCodes::ServerError,
                      "cql_proxy: a topology result could not be processed");
        response_out_.addFrame(reply.header_, reply.body_, framing);
      }
      return;
    }
  }

  if (owns_responses_) {
    response_out_.addFrame(header, frame.body, framing);
  }
}

bool Session::plainMessage(const cql::Frame& frame, cql::Buffer& scratch,
                           cql::Bytes& message) const {
  cql::Bytes body = frame.body;
  // Protocol v5 compresses whole segments, never single bodies, and the codec has already undone
  // that. The Java driver still sets the compression flag on its v5 frames; it means nothing
  // there.
  if ((frame.header.flags & cql::FrameFlags::Compression) != 0 && frame.header.version < 5) {
    if (!cql::decompressBody(codec_.compression(), body, MaxDecompressedInspectedSize, scratch)) {
      return false;
    }
    body = cql::Bytes(scratch);
  }
  cql::BodyPrefix prefix;
  return cql::parseBodyPrefix(frame.header, body, prefix, message);
}

void Session::noteAuthResponse(const cql::Frame& frame) {
  cql::Buffer scratch;
  cql::Bytes message;
  cql::AuthToken token;
  cql::PlainCredentials credentials;
  // Any other SASL mechanism does not parse as PLAIN and leaves the role unknown.
  if (plainMessage(frame, scratch, message) && cql::parseAuthToken(message, token) &&
      token.token.hasData() && cql::parsePlainCredentials(token.token.data, credentials)) {
    // The password is not copied anywhere.
    claimed_role_ = std::string(credentials.username);
  }
}

void Session::noteError(const cql::Frame& frame) {
  cql::Buffer scratch;
  cql::Bytes message;
  int32_t code = -1;
  if (plainMessage(frame, scratch, message)) {
    cql::Reader reader(message);
    const int32_t value = reader.i32();
    if (reader.ok()) {
      code = value;
    }
  }
  callbacks_.onErrorResponse(frame.header, code);
  if (code == cql::ErrorCodes::BadCredentials && !state_.ready_) {
    claimed_role_.clear();
    callbacks_.onAuthResult(false);
  }
}

void Session::noteResult(const cql::Frame& frame) {
  cql::Buffer scratch;
  cql::Bytes message;
  if (!plainMessage(frame, scratch, message)) {
    return;
  }
  cql::Reader reader(message);
  if (reader.i32() != cql::ResultKind::SetKeyspace) {
    return;
  }
  // PLAN.md section 5.3: the keyspace in use comes from the server's answer, not from the USE
  // statement the client sent.
  std::string keyspace(reader.string());
  if (reader.ok()) {
    state_.keyspace_ = std::move(keyspace);
  }
}

bool Session::queryContains(const cql::Frame& frame, const std::string& needle) const {
  cql::Buffer scratch;
  cql::Bytes message;
  cql::Query query;
  return plainMessage(frame, scratch, message) &&
         cql::parseQuery(message, frame.header.version, query) &&
         query.query.find(needle) != std::string::npos;
}

void Session::analyzeStatement(const cql::Frame& frame) {
  cql::Buffer scratch;
  cql::Bytes message;
  if (!plainMessage(frame, scratch, message)) {
    return;
  }
  // The statement text is a view into the frame body.
  std::shared_ptr<const cql::analyzer::Analysis> analysis;
  if (frame.header.is(cql::Opcode::Query)) {
    cql::Query query;
    if (!cql::parseQuery(message, frame.header.version, query)) {
      return;
    }
    analysis = options_.statement_cache_->analyze(query.query);
  } else {
    cql::Prepare prepare;
    if (!cql::parsePrepare(message, frame.header.version, prepare)) {
      return;
    }
    analysis = options_.statement_cache_->analyze(prepare.query);
  }
  callbacks_.onStatementAnalyzed(frame.header, *analysis);
}

Session::LocalReply Session::makeError(uint8_t version, int16_t stream, int32_t code,
                                       const std::string& message) {
  LocalReply reply;
  reply.header_.version = version;
  reply.header_.response = true;
  reply.header_.flags = 0;
  reply.header_.stream = stream;
  reply.header_.opcode = static_cast<uint8_t>(cql::Opcode::Error);
  cql::Error error;
  error.code = code;
  error.message = message;
  cql::serializeError(error, version, reply.body_);
  reply.header_.length = static_cast<uint32_t>(reply.body_.size());
  return reply;
}

void Session::rejectRequest(const cql::FrameHeader& request, int32_t code,
                            const std::string& message) {
  local_replies_.push_back(makeError(request.version, request.stream, code, message));
  if (tracker_ != nullptr) {
    tracker_->forget(request.stream);
  }
  callbacks_.onLocalReply(request, code);
}

bool Session::takeLocalReplies(cql::Buffer& out) {
  // A reply may only go out between two frames of the server's stream (v5: between two segments,
  // and not inside a frame that spans segments).
  if (local_replies_.empty() || !codec_.response().atBoundary()) {
    return false;
  }
  // Framed when it is written, not when it was queued: the response framing may have switched to
  // segments in between.
  const cql::Framing framing = codec_.response().framing();
  for (const LocalReply& reply : local_replies_) {
    if (!isSegmented(framing)) {
      cql::appendFrame(out, reply.header_, reply.body_);
      continue;
    }
    cql::Buffer frame;
    cql::appendFrame(frame, reply.header_, reply.body_);
    cql::appendSegment(out, frame, true, framing);
  }
  local_replies_.clear();
  return true;
}

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
