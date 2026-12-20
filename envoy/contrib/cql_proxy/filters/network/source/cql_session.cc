#include "contrib/cql_proxy/filters/network/source/cql_session.h"

#include <algorithm>
#include <utility>

#include "contrib/cql_proxy/filters/network/source/cql_topology_config.h"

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

cql::topology::EventAddressMode eventAddressModeForDriver(const std::string& driver_name) {
  // gocql 2.x reports "github.com/apache/cassandra-gocql-driver", 1.x "github.com/gocql/gocql".
  if (driver_name.find("gocql") != std::string::npos) {
    return cql::topology::EventAddressMode::KeepOriginal;
  }
  return cql::topology::EventAddressMode::Rewrite;
}

cql::topology::InternodeAddressMode internodeAddressModeForDriver(const std::string& driver_name) {
  if (driver_name.find("gocql") != std::string::npos) {
    return cql::topology::InternodeAddressMode::Advertise;
  }
  return cql::topology::InternodeAddressMode::Keep;
}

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

void StreamRebuilder::addPlainFrame(const cql::FrameHeader& header, cql::Bytes plain_body,
                                    cql::Framing framing, cql::Compression compression) {
  if (isSegmented(framing)) {
    addFrame(header, plain_body, framing);
    return;
  }
  cql::appendCompressedFrame(output_, header, plain_body, compression);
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
    session_.openRequest(header);
    if (buffered) {
      // A buffered body is scanned in one piece when it is complete, decompressed if need be.
      session_.request_scanner_.stop();
    }
    if (session_.tracker_ != nullptr && header.is(cql::Opcode::Register)) {
      // Whatever it registers for: the tracker wants to see every EVENT, and one may now arrive
      // at any time. Drivers register on their control connection only.
      session_.registered_for_events_ = true;
    }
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
    session_.beginResponse(header);
    if (buffered) {
      session_.response_scanner_.stop();
    }
    if (session_.tracker_ != nullptr && !session_.responses_owned_ &&
        header.version <= cql::kMaxVersion &&
        (session_.tracker_->wantsResponse(header) ||
         session_.refused_peer_lookups_.count(header.stream) > 0)) {
      // The frame may have to be replaced, which cannot be done to a stream that is passing
      // through. beginResponseData() is meant to make this impossible; if it happens anyway
      // the frame must not go out.
      session_.failFromCallback(direction_, SessionFailure::TopologyUnowned,
                                cql::ErrorCode::InvalidState,
                                "a topology frame arrived on a response stream that is not owned");
      return cql::BodyMode::Buffered;
    }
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
    session_.endRequestFrame();
  } else {
    session_.onResponseFrame(frame);
    session_.endResponseFrame();
    if (session_.pause_at_response_boundary_ && !isSegmented(frame.framing)) {
      // The end of a v3/v4 frame is a boundary.
      session_.codec_.response().pause();
    }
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
  if (session_.isRequest(direction_)) {
    session_.request_scanner_.feed(chunk);
    if (last) {
      session_.endRequestFrame();
    }
    return;
  }
  session_.response_scanner_.feed(chunk);
  if (last) {
    session_.endResponseFrame();
    if (!isSegmented(framing) && session_.pause_at_response_boundary_) {
      session_.codec_.response().pause();
    }
  }
}

void Session::Sink::onSegmentEnd(const cql::SegmentInfo& info) {
  uint32_t& frames = session_.frames_in_segment_[session_.isRequest(direction_) ? 0 : 1];
  session_.callbacks_.onSegment(direction_, frames);
  frames = 0;
  // The next segment starts arriving in this call at the earliest.
  session_.unit_start_[session_.isRequest(direction_) ? 0 : 1] = session_.now_;
  if (session_.owns(direction_)) {
    cql::FrameDecoder& decoder = session_.decoder(direction_);
    if (!session_.rebuilder(direction_).endSegment(info.self_contained, decoder.framing())) {
      decoder.fail(cql::ErrorCode::BadSegment,
                   "a rebuilt segment exceeds the segment payload limit");
    }
  }
  if (info.boundary && !session_.isRequest(direction_) && session_.pause_at_response_boundary_) {
    // In v5 only the end of a segment that leaves no frame open is a boundary.
    session_.codec_.response().pause();
  }
}

// ---- Session ----

Session::Session(const SessionOptions& options, SessionCallbacks& callbacks)
    : options_(options), callbacks_(callbacks),
      owns_requests_(options.rebuild_requests_ || !options.reject_query_substring_.empty()),
      responses_owned_(options.rebuild_responses_), codec_(decoderConfig(options)),
      request_sink_(*this, cql::Direction::Request),
      response_sink_(*this, cql::Direction::Response), requests_(options.max_tracked_requests_) {
  if (options_.topology_state_ != nullptr) {
    // Until STARTUP names the driver, events are rewritten. No event can arrive before then.
    makeTracker(options_.event_addresses_.value_or(cql::topology::EventAddressMode::Rewrite),
                options_.internode_addresses_.value_or(cql::topology::InternodeAddressMode::Keep));
  }
}

void Session::makeTracker(cql::topology::EventAddressMode event_addresses,
                          cql::topology::InternodeAddressMode internode_addresses) {
  cql::topology::TrackerOptions tracker_options;
  tracker_options.event_addresses = event_addresses;
  tracker_options.internode_addresses = internode_addresses;
  tracker_ =
      std::make_unique<cql::topology::ConnectionTracker>(options_.topology_state_, tracker_options);
  tracker_event_addresses_ = event_addresses;
  tracker_internode_addresses_ = internode_addresses;
  tracker_->setCompression(codec_.compression());
  applyLocalHostId();
}

bool Session::legacyClientMissesNodes() const {
  if (!legacyPeersOnly()) {
    return false;
  }
  const std::shared_ptr<const cql::topology::TopologySnapshot> snapshot =
      options_.topology_state_->snapshot();
  return snapshot != nullptr && !snapshot->allOnContactPort();
}

void Session::applyLocalHostId() {
  if (upstream_host_id_.has_value()) {
    tracker_->setLocalHostId(*upstream_host_id_);
  } else if (listener_host_id_.has_value()) {
    tracker_->setLocalHostId(*listener_host_id_);
  }
}

void Session::setUpstreamAddress(const std::string& address, uint32_t port) {
  if (tracker_ == nullptr) {
    return;
  }
  const std::optional<cql::topology::IpAddress> ip = cql::topology::IpAddress::parse(address);
  const std::shared_ptr<const cql::topology::TopologySnapshot> snapshot =
      options_.topology_state_->snapshot();
  if (!ip.has_value() || snapshot == nullptr) {
    return;
  }
  // Only the snapshot is asked, not the learned directory: what the control plane says about
  // the node tcp_proxy connected to is authoritative, a learned address is a hint.
  upstream_host_id_ = snapshot->findByNative(*ip, static_cast<int32_t>(port));
  applyLocalHostId();
}

void Session::setDownstreamLocalAddress(const std::string& address, uint32_t port) {
  if (tracker_ == nullptr) {
    return;
  }
  const std::shared_ptr<const cql::topology::TopologySnapshot> snapshot =
      options_.topology_state_->snapshot();
  if (snapshot == nullptr) {
    return;
  }
  listener_host_id_ = findNodeByAdvertisedEndpoint(*snapshot, address, port);
  applyLocalHostId();
}

bool Session::fail(cql::Direction direction, const cql::Status& status) {
  if (error_.ok()) {
    error_ = status;
    error_direction_ = direction;
    if (failure_ == SessionFailure::None) {
      failure_ = SessionFailure::Decode;
    }
  }
  return false;
}

void Session::failFromCallback(cql::Direction direction, SessionFailure failure,
                               cql::ErrorCode code, const std::string& message) {
  if (failure_ == SessionFailure::None) {
    failure_ = failure;
  }
  decoder(direction).fail(code, message);
}

bool Session::wantsResponseOwnership() const {
  return options_.rebuild_responses_ || registered_for_events_ || !refused_peer_lookups_.empty() ||
         (tracker_ != nullptr && tracker_->pendingCount() > 0);
}

Session::ResponseMode Session::beginResponseData() {
  response_base_ = codec_.response().bytesReceived();
  const bool wanted = wantsResponseOwnership();
  if (responses_owned_ == wanted) {
    return wanted ? ResponseMode::Owned : ResponseMode::Observe;
  }
  if (!codec_.response().atBoundary()) {
    // In the middle of a frame or segment. Giving ownership up can wait for a later buffer;
    // taking it cannot.
    return wanted ? ResponseMode::Align : ResponseMode::Owned;
  }
  responses_owned_ = wanted;
  return wanted ? ResponseMode::Owned : ResponseMode::Observe;
}

size_t Session::alignResponseData(cql::Bytes data, bool& aligned) {
  cql::FrameDecoder& decoder = codec_.response();
  const uint64_t base = decoder.bytesReceived();
  // The sink pauses the decoder in the callback that ends the frame or segment in flight. The
  // decoder then holds the rest of `data` without dispatching it.
  pause_at_response_boundary_ = true;
  const bool ok = onResponseData(data);
  pause_at_response_boundary_ = false;
  aligned = false;
  if (!ok) {
    return 0;
  }
  if (!decoder.paused()) {
    // The buffer ended first.
    return data.size();
  }
  aligned = true;
  const uint64_t cut = decoder.lastBoundary() - base;
  // From here the stream is owned. What the decoder held back is dispatched to the rebuilder.
  responses_owned_ = true;
  decoder.resume();
  onResponseData({});
  return static_cast<size_t>(cut);
}

bool Session::onRequestData(cql::Bytes data) {
  if (!error_.ok()) {
    return false;
  }
  if (codec_.request().bufferedBytes() == 0) {
    // Nothing of an earlier call is pending: what arrives now starts now.
    unit_start_[0] = now_;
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
  if (codec_.response().bufferedBytes() == 0) {
    unit_start_[1] = now_;
  }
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
  // The session reads the driver's name from STARTUP. The codec buffers the frame anyway.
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
  case cql::Opcode::Register:
    // Which events the client wants decides which the proxy may send it.
    return tracker_ != nullptr;
  case cql::Opcode::Query:
    return !options_.reject_query_substring_.empty() || tracker_ != nullptr ||
           options_.statement_cache_ != nullptr;
  case cql::Opcode::Prepare:
    return tracker_ != nullptr || options_.statement_cache_ != nullptr;
  case cql::Opcode::Execute:
    // The hot path. Only when some connection has prepared a topology statement does an
    // EXECUTE have to be looked at.
    return tracker_ != nullptr && options_.topology_state_->preparedCount() > 0;
  default:
    return false;
  }
}

bool Session::wantsResponseBody(const cql::FrameHeader& header) const {
  if (header.version > cql::kMaxVersion) {
    return false;
  }
  // Topology rewriting: every EVENT and every response to a tracked request must be complete
  // before it can be rewritten.
  if (tracker_ != nullptr && tracker_->wantsResponse(header)) {
    return true;
  }
  // A response that is replaced as a whole must not start to go out.
  if (!refused_peer_lookups_.empty() && refused_peer_lookups_.count(header.stream) > 0) {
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
  } else if (header.is(cql::Opcode::Startup)) {
    noteStartup(frame);
  } else if (header.is(cql::Opcode::Register)) {
    noteRegister(frame);
  } else if (options_.capture_request_fields_ && current_request_ != nullptr &&
             (header.is(cql::Opcode::Query) || header.is(cql::Opcode::Execute))) {
    // The body was buffered for another reason; the fields are read from the whole of it.
    cql::Buffer scratch;
    cql::Bytes body;
    if (plainBody(frame, scratch, body)) {
      request_scanner_.start(header);
      request_scanner_.feed(body);
    }
  }

  // Development switch for the PLAN.md section 3 experiment: withhold one request and answer it
  // locally.
  if (header.is(cql::Opcode::Query) && !options_.reject_query_substring_.empty() &&
      queryContains(frame, options_.reject_query_substring_)) {
    rejectRequest(header, cql::ErrorCodes::Unauthorized,
                  "cql_proxy: the statement is not allowed (experimental.reject_query_substring)");
    return;
  }

  // Topology rewriting (PLAN.md section 4.5): a QUERY, PREPARE or EXECUTE that reads
  // system.local, system.peers or system.peers_v2 is remembered, and from the next buffer of the
  // server on the response stream is owned until its result has been rewritten.
  if (tracker_ != nullptr && (header.is(cql::Opcode::Query) || header.is(cql::Opcode::Prepare) ||
                              header.is(cql::Opcode::Execute))) {
    if (tracker_->onRequest(header, frame.body) == cql::topology::RequestAction::Reject) {
      if (tracker_->lastReject() == cql::topology::RejectReason::PeerLookup &&
          refused_peer_lookups_.size() < MaxRefusedPeerLookups) {
        // A read of a peers table by key, on a connection whose `peer` column carries
        // advertised addresses: the key the client has is not one Cassandra knows. The request
        // stream is not owned, so the request goes to the server like any other; what comes
        // back on its stream is replaced by an error (see onResponseFrame()). The response
        // stream is owned from the server's next buffer on, as for a tracked request.
        refused_peer_lookups_.insert(header.stream);
        return;
      }
      // The tracker follows a bounded number of topology requests per connection (256; a
      // driver has a handful in flight). The result of this one could not be rewritten, and
      // an unrewritten one would hand the client node addresses it may not be able to reach.
      // The request stream is not owned, so the request cannot be withheld either: the
      // connection is closed.
      failFromCallback(cql::Direction::Request, SessionFailure::TopologyOverflow,
                       cql::ErrorCode::BufferOverflow, "too many topology requests in flight");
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
  if (!refused_peer_lookups_.empty() && responses_owned_ && !header.is(cql::Opcode::Event) &&
      refused_peer_lookups_.erase(header.stream) > 0) {
    // Invalid rather than Server_error: it says the statement is the problem, drivers hand it
    // to the caller instead of trying another node (where it would be refused again), and
    // none takes it as a reason to give up on the connection.
    if (current_response_ != nullptr) {
      current_response_->result_kind_.reset();
      current_response_->error_code_ = cql::ErrorCodes::Invalid;
    }
    const LocalReply reply = makeError(
        header.version, header.stream, cql::ErrorCodes::Invalid,
        "cql_proxy: system.peers and system.peers_v2 cannot be read by key on this connection: "
        "its peer column carries the addresses of the proxy");
    response_out_.addFrame(reply.header_, reply.body_, framing);
    callbacks_.onPeerLookupRefused(header);
    return;
  }
  // Topology rewriting (PLAN.md section 4.5): this is where a rewritten RESULT or EVENT takes
  // the place of the original. The stream is owned here; Sink::onHeader() saw to that.
  if (tracker_ != nullptr && responses_owned_ && tracker_->wantsResponse(header)) {
    // The server's word about a node. If the proxy has told this client the same already (it
    // sees a node fail long before gossip does), the client does not hear it twice.
    cql::topology::HostId event_node;
    NodeChange::Kind event_kind = NodeChange::Kind::Up;
    const bool node_event =
        header.is(cql::Opcode::Event) && nodeEventOf(frame, event_node, event_kind);
    if (node_event) {
      const auto told = nodes_told_.find(event_node);
      if (told != nodes_told_.end()) {
        const NodeTold& state = told->second;
        const bool repeats =
            (event_kind == NodeChange::Kind::Up && state.status_by_proxy_ &&
             state.status_ == NodeTold::Status::Up) ||
            (event_kind == NodeChange::Kind::Down && state.status_by_proxy_ &&
             state.status_ == NodeTold::Status::Down) ||
            (event_kind == NodeChange::Kind::Added && state.membership_by_proxy_ &&
             state.membership_ == NodeTold::Membership::Added) ||
            (event_kind == NodeChange::Kind::Removed && state.membership_by_proxy_ &&
             state.membership_ == NodeTold::Membership::Removed);
        if (repeats) {
          callbacks_.onServerEventSuppressed(header);
          current_response_ = nullptr;
          return;
        }
      }
    }
    cql::Buffer new_body;
    const cql::topology::Outcome outcome = tracker_->onResponse(header, frame.body, new_body);
    callbacks_.onTopologyOutcome(header, outcome);
    if (node_event && (outcome.action == cql::topology::Action::Pass ||
                       outcome.action == cql::topology::Action::Replace)) {
      tellNode(event_node, event_kind, false);
    }
    switch (outcome.action) {
    case cql::topology::Action::Pass:
      break;
    case cql::topology::Action::Replace:
      if (current_response_ != nullptr) {
        current_response_->topology_rewritten_ = true;
      }
      // The tracker hands back an uncompressed body. If the original was compressed (v3/v4:
      // per frame), so is the replacement, where the codec can.
      if ((header.flags & cql::FrameFlags::Compression) != 0) {
        response_out_.addPlainFrame(header, new_body, framing, codec_.compression());
      } else {
        response_out_.addFrame(cql::topology::ConnectionTracker::outputHeader(header, new_body),
                               new_body, framing);
      }
      return;
    case cql::topology::Action::Drop:
      // The client does not get this EVENT, so it is not reported as one.
      current_response_ = nullptr;
      return;
    case cql::topology::Action::Fail:
      // The frame could not be inspected and must not reach the client as it is: it may name
      // nodes by addresses the client cannot reach, or nodes it is not meant to see. An EVENT is
      // dropped. A response is replaced by an error on its stream, which fails that one request
      // and leaves the connection and everything else on it alone.
      if (header.is(cql::Opcode::Event)) {
        current_response_ = nullptr;
      } else {
        if (current_response_ != nullptr) {
          // What the client gets is the error.
          current_response_->result_kind_.reset();
          current_response_->error_code_ = cql::ErrorCodes::ServerError;
        }
        const LocalReply reply = makeError(
            header.version, header.stream, cql::ErrorCodes::ServerError,
            std::string("cql_proxy: a topology result could not be rewritten: ") + outcome.reason);
        response_out_.addFrame(reply.header_, reply.body_, framing);
      }
      return;
    }
  }

  if (responses_owned_) {
    response_out_.addFrame(header, frame.body, framing);
  }
}

bool Session::plainBody(const cql::Frame& frame, cql::Buffer& scratch, cql::Bytes& body) const {
  body = frame.body;
  // Protocol v5 compresses whole segments, never single bodies, and the codec has already undone
  // that. The Java driver still sets the compression flag on its v5 frames; it means nothing
  // there.
  if ((frame.header.flags & cql::FrameFlags::Compression) != 0 && frame.header.version < 5) {
    if (!cql::decompressBody(codec_.compression(), body, MaxDecompressedInspectedSize, scratch)) {
      return false;
    }
    body = cql::Bytes(scratch);
  }
  return true;
}

bool Session::plainMessage(const cql::Frame& frame, cql::Buffer& scratch,
                           cql::Bytes& message) const {
  cql::Bytes body;
  cql::BodyPrefix prefix;
  return plainBody(frame, scratch, body) &&
         cql::parseBodyPrefix(frame.header, body, prefix, message);
}

// ---- request records ----

namespace {

// A v3/v4 body that is compressed as a whole cannot be scanned as it streams by.
bool bodyIsCompressed(const cql::FrameHeader& header) {
  return (header.flags & cql::FrameFlags::Compression) != 0 && header.version < 5;
}

} // namespace

void Session::openRequest(const cql::FrameHeader& header) {
  current_request_ = nullptr;
  request_scanner_.stop();
  // Stream ids are reused, by some drivers for nearly every request. A request on a stream that
  // still has one on record means the client gave up on the old one, or the response was lost.
  RequestRecord* superseded = requests_.find(header.stream);
  if (superseded != nullptr) {
    if (current_response_ == superseded) {
      current_response_ = nullptr;
    }
    completeRequest(*superseded, RequestOutcome::Superseded);
    requests_.close(header.stream);
  }
  RequestRecord* record = requests_.open(header.stream);
  if (record == nullptr) {
    callbacks_.onRequestUntracked(header);
    return;
  }
  record->version_ = header.version;
  record->opcode_ = header.opcode;
  record->request_bytes_ = cql::kFrameHeaderSize + uint64_t{header.length};
  record->request_start_ = unit_start_[0];
  current_request_ = record;
  if (options_.capture_request_fields_ && !bodyIsCompressed(header)) {
    request_scanner_.start(header);
  }
}

void Session::endRequestFrame() {
  if (!state_.v5_segments_) {
    // Whatever follows in this call starts now. (Frames in a v5 segment share the segment's
    // start.)
    unit_start_[0] = now_;
  }
  if (current_request_ == nullptr) {
    return;
  }
  RequestRecord& record = *current_request_;
  current_request_ = nullptr;
  record.request_end_ = now_;
  record.request_complete_ = true;
  record.consistency_ = request_scanner_.consistency();
  if (record.opcode_ == static_cast<uint8_t>(cql::Opcode::Execute)) {
    record.prepared_id_ = request_scanner_.preparedId();
  }
}

void Session::beginResponse(const cql::FrameHeader& header) {
  current_response_ = nullptr;
  response_scanner_.stop();
  if (header.is(cql::Opcode::Event) && header.version <= cql::kMaxVersion) {
    // Pushed by the server: there is no request to match.
    event_record_ = RequestRecord();
    event_record_.stream_ = header.stream;
    event_record_.version_ = header.version;
    event_record_.opcode_ = header.opcode;
    event_record_.response_opcode_ = header.opcode;
    event_record_.response_bytes_ = cql::kFrameHeaderSize + uint64_t{header.length};
    event_record_.request_start_ = unit_start_[1];
    event_record_.response_start_ = unit_start_[1];
    event_record_.response_started_ = true;
    event_record_.outcome_ = RequestOutcome::Event;
    current_response_ = &event_record_;
    return;
  }
  RequestRecord* record = requests_.find(header.stream);
  if (record == nullptr) {
    callbacks_.onResponseUnmatched(header);
    return;
  }
  record->response_opcode_ = header.opcode;
  record->response_bytes_ = cql::kFrameHeaderSize + uint64_t{header.length};
  record->response_start_ = unit_start_[1];
  record->response_started_ = true;
  current_response_ = record;
  if (header.is(cql::Opcode::Result) && !bodyIsCompressed(header)) {
    response_scanner_.start(header);
  }
}

void Session::endResponseFrame() {
  if (!state_.v5_segments_) {
    unit_start_[1] = now_;
  }
  if (current_response_ == nullptr) {
    return;
  }
  RequestRecord& record = *current_response_;
  current_response_ = nullptr;
  record.response_end_ = now_;
  record.response_complete_ = true;
  if (!record.result_kind_.has_value() && response_scanner_.resultKind().has_value()) {
    record.result_kind_ = response_scanner_.resultKind();
    if (*record.result_kind_ == cql::ResultKind::Prepared) {
      record.prepared_id_ = response_scanner_.preparedId();
    }
  }
  if (&record == &event_record_) {
    callbacks_.onRequestComplete(record);
    return;
  }
  completeRequest(record, RequestOutcome::Response);
  requests_.close(record.stream_);
}

void Session::completeRequest(RequestRecord& record, RequestOutcome outcome) {
  record.outcome_ = outcome;
  callbacks_.onRequestComplete(record);
}

void Session::finish() {
  current_request_ = nullptr;
  current_response_ = nullptr;
  RequestRecord record;
  while (requests_.pop(record)) {
    completeRequest(record, RequestOutcome::ConnectionClosed);
  }
}

std::string Session::boundNode() const {
  if (tracker_ == nullptr || !tracker_->localHostId().has_value()) {
    return "";
  }
  return tracker_->localHostId()->toString();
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

void Session::noteStartup(const cql::Frame& frame) {
  cql::Buffer scratch;
  cql::Bytes message;
  cql::Startup startup;
  if (frame.header.version > cql::kMaxVersion || !plainMessage(frame, scratch, message) ||
      !cql::parseStartup(message, startup)) {
    return;
  }
  const auto driver_name = startup.option("DRIVER_NAME");
  const auto driver_version = startup.option("DRIVER_VERSION");
  state_.driver_name_ = driver_name.has_value() ? std::string(*driver_name) : "";
  state_.driver_version_ = driver_version.has_value() ? std::string(*driver_version) : "";

  if (tracker_ == nullptr) {
    return;
  }
  const cql::topology::EventAddressMode events =
      options_.event_addresses_.value_or(eventAddressModeForDriver(state_.driver_name_));
  const cql::topology::InternodeAddressMode internode =
      options_.internode_addresses_.value_or(internodeAddressModeForDriver(state_.driver_name_));
  if ((events != tracker_event_addresses_ || internode != tracker_internode_addresses_) &&
      tracker_->pendingCount() == 0) {
    // The tracker takes its options when it is made, and has seen nothing yet.
    makeTracker(events, internode);
  }
  callbacks_.onInternodeAddressMode(tracker_internode_addresses_ ==
                                    cql::topology::InternodeAddressMode::Advertise);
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
  if (current_response_ != nullptr && code != -1) {
    current_response_->error_code_ = code;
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
  const int32_t kind = reader.i32();
  if (!reader.ok()) {
    return;
  }
  if (current_response_ != nullptr) {
    current_response_->result_kind_ = kind;
  }
  if (kind == cql::ResultKind::Prepared) {
    const cql::Bytes id = reader.shortBytes();
    if (reader.ok() && current_response_ != nullptr) {
      current_response_->prepared_id_.assign(reinterpret_cast<const char*>(id.data()),
                                             std::min(id.size(), FieldScanner::MaxPreparedIdSize));
    }
    return;
  }
  if (kind != cql::ResultKind::SetKeyspace) {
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

void Session::noteRegister(const cql::Frame& frame) {
  cql::Buffer scratch;
  cql::Bytes message;
  cql::Register request;
  if (!plainMessage(frame, scratch, message) || !cql::parseRegister(message, request)) {
    return;
  }
  for (const auto& type : request.event_types) {
    if (type == "STATUS_CHANGE") {
      registered_status_change_ = true;
    } else if (type == "TOPOLOGY_CHANGE") {
      registered_topology_change_ = true;
    }
  }
}

bool Session::nodeEventOf(const cql::Frame& frame, cql::topology::HostId& host_id,
                          NodeChange::Kind& kind) const {
  cql::Buffer scratch;
  cql::Bytes message;
  cql::Event event;
  if (!plainMessage(frame, scratch, message) || !cql::parseEvent(message, event)) {
    return false;
  }
  if (event.type == "STATUS_CHANGE") {
    if (event.change == "UP") {
      kind = NodeChange::Kind::Up;
    } else if (event.change == "DOWN") {
      kind = NodeChange::Kind::Down;
    } else {
      return false;
    }
  } else if (event.type == "TOPOLOGY_CHANGE") {
    if (event.change == "NEW_NODE") {
      kind = NodeChange::Kind::Added;
    } else if (event.change == "REMOVED_NODE") {
      kind = NodeChange::Kind::Removed;
    } else {
      return false;
    }
  } else {
    return false;
  }
  // The server names the node by its native address. The snapshot knows it for every node the
  // control plane listed with one; the directory, for those some client has read a row of.
  const std::optional<cql::topology::IpAddress> address =
      cql::topology::IpAddress::fromBytes(event.node.address);
  if (!address.has_value()) {
    return false;
  }
  const std::shared_ptr<const cql::topology::TopologySnapshot> snapshot =
      options_.topology_state_->snapshot();
  std::optional<cql::topology::HostId> found;
  if (snapshot != nullptr) {
    found = snapshot->findByNative(*address, event.node.port);
  }
  if (!found.has_value()) {
    found = options_.topology_state_->lookupNative(*address, event.node.port);
  }
  if (!found.has_value()) {
    return false;
  }
  host_id = *found;
  return true;
}

bool Session::tellNode(const cql::topology::HostId& host_id, NodeChange::Kind kind, bool by_proxy) {
  auto it = nodes_told_.find(host_id);
  if (it == nodes_told_.end()) {
    if (nodes_told_.size() >= MaxNodesTold) {
      // Not remembered: nothing about this node is ever held back.
      return true;
    }
    it = nodes_told_.emplace(host_id, NodeTold()).first;
  }
  NodeTold& told = it->second;
  switch (kind) {
  case NodeChange::Kind::Up:
  case NodeChange::Kind::Down: {
    const NodeTold::Status status =
        kind == NodeChange::Kind::Up ? NodeTold::Status::Up : NodeTold::Status::Down;
    if (told.status_ == status && (by_proxy || told.status_by_proxy_)) {
      return false;
    }
    told.status_ = status;
    told.status_by_proxy_ = by_proxy;
    return true;
  }
  case NodeChange::Kind::Added:
  case NodeChange::Kind::Removed: {
    const NodeTold::Membership membership = kind == NodeChange::Kind::Added
                                                ? NodeTold::Membership::Added
                                                : NodeTold::Membership::Removed;
    if (told.membership_ == membership && (by_proxy || told.membership_by_proxy_)) {
      return false;
    }
    told.membership_ = membership;
    told.membership_by_proxy_ = by_proxy;
    // A node that comes or goes starts over: whatever is said about its status next is news.
    told.status_ = NodeTold::Status::Unknown;
    told.status_by_proxy_ = false;
    return true;
  }
  }
  return true;
}

NodeEventResult Session::queueNodeEvent(const NodeChange& change) {
  const bool topology =
      change.kind_ == NodeChange::Kind::Added || change.kind_ == NodeChange::Kind::Removed;
  if (tracker_ == nullptr || !state_.ready_ || state_.protocol_version_ == 0 ||
      !(topology ? registered_topology_change_ : registered_status_change_)) {
    return NodeEventResult::NotRegistered;
  }
  const std::optional<cql::topology::Endpoint> endpoint =
      syntheticEventEndpoint(change, tracker_event_addresses_, tracker_internode_addresses_,
                             options_.topology_state_->snapshot()->addressPerNode());
  if (!endpoint.has_value() || endpoint->address.empty()) {
    return NodeEventResult::NoAddress;
  }
  if (!tellNode(change.host_id_, change.kind_, true)) {
    return NodeEventResult::Redundant;
  }

  LocalReply event;
  event.header_.version = state_.protocol_version_;
  event.header_.response = true;
  event.header_.flags = 0;
  event.header_.stream = -1;
  event.header_.opcode = static_cast<uint8_t>(cql::Opcode::Event);
  serializeNodeEvent(change, *endpoint, event.body_);
  event.header_.length = static_cast<uint32_t>(event.body_.size());

  // Reported like an EVENT of the server's, marked as the proxy's.
  RequestRecord record;
  record.stream_ = -1;
  record.version_ = event.header_.version;
  record.opcode_ = event.header_.opcode;
  record.response_opcode_ = event.header_.opcode;
  record.response_bytes_ = cql::kFrameHeaderSize + event.body_.size();
  record.request_start_ = now_;
  record.response_start_ = now_;
  record.response_end_ = now_;
  record.response_started_ = true;
  record.response_complete_ = true;
  record.proxy_event_ = true;
  record.outcome_ = RequestOutcome::Event;
  local_replies_.push_back(std::move(event));
  callbacks_.onRequestComplete(record);
  return NodeEventResult::Queued;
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
  if (current_request_ != nullptr && current_request_->stream_ == request.stream) {
    // The request ends here: the reply is the filter's, written now or at the next boundary of
    // the server's stream.
    RequestRecord& record = *current_request_;
    current_request_ = nullptr;
    record.request_end_ = now_;
    record.request_complete_ = true;
    record.consistency_ = request_scanner_.consistency();
    record.response_start_ = now_;
    record.response_end_ = now_;
    record.response_started_ = true;
    record.response_complete_ = true;
    record.response_opcode_ = static_cast<uint8_t>(cql::Opcode::Error);
    record.response_bytes_ = cql::kFrameHeaderSize + local_replies_.back().body_.size();
    record.error_code_ = code;
    completeRequest(record, RequestOutcome::LocalReply);
    requests_.close(request.stream);
  }
  callbacks_.onLocalReply(request, code);
}

bool Session::takeLocalReplies(cql::Buffer& out) {
  // A reply may only go out between two frames of the server's stream (v5: between two segments,
  // and not inside a frame that spans segments).
  if (local_replies_.empty() || !codec_.response().atBoundary()) {
    return false;
  }
  writeLocalReplies(out);
  return true;
}

bool Session::takeLocalRepliesInBuffer(cql::Buffer& out, uint64_t& offset) {
  const uint64_t boundary = codec_.response().lastBoundary();
  if (local_replies_.empty() || boundary < response_base_) {
    return false;
  }
  // The last boundary in the buffer: what follows it has the framing the decoder is in now,
  // also when the buffer held the answer to STARTUP.
  offset = boundary - response_base_;
  writeLocalReplies(out);
  return true;
}

void Session::writeLocalReplies(cql::Buffer& out) {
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
}

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
