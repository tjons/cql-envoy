#include "contrib/cql_proxy/filters/network/source/cql_filter.h"

#include <utility>

#include "source/common/buffer/buffer_impl.h"

#include "absl/strings/string_view.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

namespace {

constexpr absl::string_view DecodeErrorDetails = "cql_proxy_decode_error";
constexpr absl::string_view TopologyOverflowDetails = "cql_proxy_topology_overflow";
constexpr absl::string_view TopologyUnownedDetails = "cql_proxy_topology_unowned";

} // namespace

CqlFilterConfig::CqlFilterConfig(const Options& options, Stats::Scope& scope)
    : session_options_(options.session_), stats_(generateStats(options.stat_prefix_, scope)) {}

CqlFilter::CqlFilter(CqlFilterConfigSharedPtr config)
    : config_(std::move(config)), session_(config_->sessionOptions(), *this) {}

CqlFilter::~CqlFilter() {
  if (connected_) {
    config_->stats().cx_active_.dec();
    if (session_.legacyPeersOnly()) {
      // PLAN.md section 4.5: a client that learns addresses but no ports.
      config_->stats().topology_legacy_peers_only_.inc();
      if (session_.legacyClientMissesNodes()) {
        config_->stats().topology_legacy_peers_unreachable_.inc();
      }
    }
  }
}

void CqlFilter::resolveUpstream() {
  if (upstream_resolved_ || config_->topologyState() == nullptr) {
    return;
  }
  // Which node is this connection bound to? tcp_proxy records the host it connected to before
  // it lets the first byte through. That is the node that was reached, whichever listener the
  // client used: on a node's own listener the cluster has one host, on the contact address it
  // is the one the load balancer picked.
  const Upstream::HostDescriptionConstSharedPtr host = read_callbacks_->upstreamHost();
  if (host == nullptr) {
    return;
  }
  upstream_resolved_ = true;
  const Network::Address::InstanceConstSharedPtr address = host->address();
  if (address != nullptr && address->ip() != nullptr) {
    session_.setUpstreamAddress(address->ip()->addressAsString(), address->ip()->port());
  }
}

Network::FilterStatus CqlFilter::onNewConnection() {
  connected_ = true;
  if (config_->topologyState() != nullptr) {
    // The address the client connected to. If it is the advertised endpoint of a node, the
    // client asked for that node. The upstream host, once known, has the last word.
    const Network::Address::InstanceConstSharedPtr& local =
        read_callbacks_->connection().connectionInfoProvider().localAddress();
    if (local != nullptr && local->ip() != nullptr) {
      session_.setDownstreamLocalAddress(local->ip()->addressAsString(), local->ip()->port());
    }
  }
  config_->stats().cx_total_.inc();
  config_->stats().cx_active_.inc();
  return Network::FilterStatus::Continue;
}

bool CqlFilter::decode(cql::Direction direction, const Buffer::Instance& data) {
  // The codec reads each slice in place. It copies only a frame or segment that is split across
  // slices or across calls, and only the bodies the session asked to see whole.
  for (const Buffer::RawSlice& slice : data.getRawSlices()) {
    const cql::Bytes bytes(static_cast<const uint8_t*>(slice.mem_), slice.len_);
    const bool ok = direction == cql::Direction::Request ? session_.onRequestData(bytes)
                                                         : session_.onResponseData(bytes);
    if (!ok) {
      return false;
    }
  }
  return true;
}

// Network::ReadFilter
Network::FilterStatus CqlFilter::onData(Buffer::Instance& data, bool end_stream) {
  ENVOY_CONN_LOG(trace, "cql_proxy: {} bytes from the client, end_stream={}",
                 read_callbacks_->connection(), data.length(), end_stream);
  if (failed_) {
    data.drain(data.length());
    return Network::FilterStatus::StopIteration;
  }
  resolveUpstream();
  if (!decode(cql::Direction::Request, data)) {
    // Nothing of this buffer is forwarded, not even the frames in front of the bad one.
    data.drain(data.length());
    onSessionFailure();
    return Network::FilterStatus::StopIteration;
  }
  if (!session_.ownsRequests()) {
    // The fast path: tcp_proxy moves the received slices to the upstream connection.
    return Network::FilterStatus::Continue;
  }

  // The session wrote the stream again, without the requests it answers itself. tcp_proxy never
  // sees the original buffer.
  data.drain(data.length());
  forwardRequests(end_stream);
  sendLocalReplies();
  return Network::FilterStatus::StopIteration;
}

// Network::WriteFilter
Network::FilterStatus CqlFilter::onWrite(Buffer::Instance& data, bool end_stream) {
  ENVOY_CONN_LOG(trace, "cql_proxy: {} bytes from the server, end_stream={}",
                 read_callbacks_->connection(), data.length(), end_stream);
  if (failed_) {
    data.drain(data.length());
    return Network::FilterStatus::StopIteration;
  }
  resolveUpstream();

  // Bytes at the front of `data` that go out as they are although the rest of it is owned.
  Buffer::OwnedImpl untouched;
  bool ok = true;
  if (session_.beginResponseData() == Session::ResponseMode::Align) {
    // The response stream has to become owned, but the frame or segment in flight has partly
    // been forwarded already. Its remainder still passes through; ownership starts behind it.
    uint64_t passed = 0;
    bool aligned = false;
    for (const Buffer::RawSlice& slice : data.getRawSlices()) {
      const cql::Bytes bytes(static_cast<const uint8_t*>(slice.mem_), slice.len_);
      if (aligned) {
        ok = session_.onResponseData(bytes);
      } else {
        passed += session_.alignResponseData(bytes, aligned);
        ok = session_.failure() == SessionFailure::None;
      }
      if (!ok) {
        break;
      }
    }
    if (ok && aligned) {
      // Whole slices move without a copy. What is left in `data` has been decoded as owned.
      untouched.move(data, passed);
    }
  } else {
    ok = decode(cql::Direction::Response, data);
  }
  if (!ok) {
    // tcp_proxy asserts that a write leaves the buffer empty, so it is drained here too.
    data.drain(data.length());
    onSessionFailure();
    return Network::FilterStatus::StopIteration;
  }

  if (session_.ownsRequests()) {
    // The answer to a v5 STARTUP can release requests the codec was holding back.
    forwardRequests(false);
  }

  cql::Buffer replies;
  if (!session_.ownsResponses()) {
    // Local replies that could not go out earlier, because the server's stream was in the
    // middle of a frame or segment, go in at the last boundary this buffer contains. The
    // server's bytes on both sides of it are not copied.
    uint64_t offset = 0;
    if (session_.takeLocalRepliesInBuffer(replies, offset)) {
      Buffer::OwnedImpl spliced;
      spliced.move(data, offset);
      spliced.add(replies.data(), replies.size());
      spliced.move(data);
      data.move(spliced);
    }
    return Network::FilterStatus::Continue;
  }
  // In an owned stream they follow what the session wrote, if that ends on a boundary.
  const bool have_replies = session_.takeLocalReplies(replies);

  // The session owns the response stream: `data` is replaced by what the session wrote, which
  // is where a rewritten RESULT or EVENT takes the place of the original.
  config_->stats().response_buffers_owned_.inc();
  data.drain(data.length());
  cql::Buffer& output = session_.responseOutput();
  Buffer::OwnedImpl& rebuilt = untouched;
  if (!output.empty()) {
    rebuilt.add(output.data(), output.size());
    output.clear();
  }
  if (have_replies) {
    rebuilt.add(replies.data(), replies.size());
  }
  if (rebuilt.length() > 0 || end_stream) {
    write_callbacks_->injectWriteDataToFilterChain(rebuilt, end_stream);
  }
  return Network::FilterStatus::StopIteration;
}

void CqlFilter::forwardRequests(bool end_stream) {
  cql::Buffer& output = session_.requestOutput();
  if (output.empty() && !end_stream) {
    return;
  }
  Buffer::OwnedImpl rebuilt;
  if (!output.empty()) {
    rebuilt.add(output.data(), output.size());
    output.clear();
  }
  read_callbacks_->injectReadDataToFilterChain(rebuilt, end_stream);
}

void CqlFilter::sendLocalReplies() {
  if (read_callbacks_->connection().state() != Network::Connection::State::Open) {
    return;
  }
  cql::Buffer replies;
  if (!session_.takeLocalReplies(replies)) {
    return;
  }
  Buffer::OwnedImpl buffer(replies.data(), replies.size());
  write_callbacks_->injectWriteDataToFilterChain(buffer, false);
}

void CqlFilter::onSessionFailure() {
  failed_ = true;
  CqlProxyStats& stats = config_->stats();
  absl::string_view details = DecodeErrorDetails;
  switch (session_.failure()) {
  case SessionFailure::TopologyOverflow:
    stats.topology_request_overflow_.inc();
    details = TopologyOverflowDetails;
    break;
  case SessionFailure::TopologyUnowned:
    stats.topology_rewrite_failed_.inc();
    details = TopologyUnownedDetails;
    break;
  case SessionFailure::None:
  case SessionFailure::Decode:
    stats.decoder_error_.inc();
    if (session_.errorDirection() == cql::Direction::Request) {
      stats.decoder_error_request_.inc();
    } else {
      stats.decoder_error_response_.inc();
    }
    break;
  }
  Network::Connection& connection = read_callbacks_->connection();
  ENVOY_CONN_LOG(debug, "cql_proxy: closing the connection ({}), {} stream: {}", connection,
                 details,
                 session_.errorDirection() == cql::Direction::Request ? "request" : "response",
                 session_.error().message);
  connection.streamInfo().setConnectionTerminationDetails(details);
  connection.close(Network::ConnectionCloseType::NoFlush);
}

// SessionCallbacks
void CqlFilter::onRequestFrame(const cql::FrameHeader& header) {
  CqlProxyStats& stats = config_->stats();
  stats.request_total_.inc();
  switch (static_cast<cql::Opcode>(header.opcode)) {
  case cql::Opcode::Startup:
    stats.request_startup_.inc();
    break;
  case cql::Opcode::Options:
    stats.request_options_.inc();
    break;
  case cql::Opcode::Query:
    stats.request_query_.inc();
    break;
  case cql::Opcode::Prepare:
    stats.request_prepare_.inc();
    break;
  case cql::Opcode::Execute:
    stats.request_execute_.inc();
    break;
  case cql::Opcode::Batch:
    stats.request_batch_.inc();
    break;
  case cql::Opcode::Register:
    stats.request_register_.inc();
    break;
  case cql::Opcode::AuthResponse:
    stats.request_auth_response_.inc();
    break;
  default:
    stats.request_other_.inc();
    break;
  }
}

void CqlFilter::onResponseFrame(const cql::FrameHeader& header) {
  CqlProxyStats& stats = config_->stats();
  stats.response_total_.inc();
  switch (static_cast<cql::Opcode>(header.opcode)) {
  case cql::Opcode::Error:
    stats.response_error_.inc();
    break;
  case cql::Opcode::Ready:
    stats.response_ready_.inc();
    break;
  case cql::Opcode::Authenticate:
    stats.response_authenticate_.inc();
    break;
  case cql::Opcode::Supported:
    stats.response_supported_.inc();
    break;
  case cql::Opcode::Result:
    stats.response_result_.inc();
    break;
  case cql::Opcode::Event:
    stats.response_event_.inc();
    break;
  case cql::Opcode::AuthChallenge:
    stats.response_auth_challenge_.inc();
    break;
  case cql::Opcode::AuthSuccess:
    stats.response_auth_success_.inc();
    break;
  default:
    stats.response_other_.inc();
    break;
  }
}

void CqlFilter::onUnsupportedVersion(cql::Direction direction, const cql::FrameHeader& header) {
  config_->stats().protocol_unsupported_.inc();
  ENVOY_CONN_LOG(debug, "cql_proxy: forwarding a {} frame of protocol version {} untouched",
                 read_callbacks_->connection(),
                 direction == cql::Direction::Request ? "request" : "response",
                 static_cast<uint32_t>(header.version));
}

void CqlFilter::onStartupAccepted(uint8_t version) {
  switch (version) {
  case 3:
    config_->stats().protocol_v3_.inc();
    break;
  case 4:
    config_->stats().protocol_v4_.inc();
    break;
  case 5:
    config_->stats().protocol_v5_.inc();
    break;
  default:
    config_->stats().protocol_unsupported_.inc();
    break;
  }
  ENVOY_CONN_LOG(debug, "cql_proxy: the server accepted protocol version {}",
                 read_callbacks_->connection(), static_cast<uint32_t>(version));
}

void CqlFilter::onAuthResult(bool success) {
  if (success) {
    config_->stats().auth_success_.inc();
  } else {
    config_->stats().auth_failure_.inc();
  }
}

void CqlFilter::onErrorResponse(const cql::FrameHeader&, int32_t code) {
  CqlProxyStats& stats = config_->stats();
  switch (code) {
  case cql::ErrorCodes::ServerError:
    stats.error_server_.inc();
    break;
  case cql::ErrorCodes::ProtocolError:
    stats.error_protocol_.inc();
    break;
  case cql::ErrorCodes::BadCredentials:
    stats.error_bad_credentials_.inc();
    break;
  case cql::ErrorCodes::Unavailable:
  case cql::ErrorCodes::Overloaded:
  case cql::ErrorCodes::IsBootstrapping:
  case cql::ErrorCodes::TruncateError:
    stats.error_unavailable_.inc();
    break;
  case cql::ErrorCodes::WriteTimeout:
  case cql::ErrorCodes::ReadTimeout:
    stats.error_timeout_.inc();
    break;
  case cql::ErrorCodes::ReadFailure:
  case cql::ErrorCodes::FunctionFailure:
  case cql::ErrorCodes::WriteFailure:
  case cql::ErrorCodes::CdcWriteFailure:
  case cql::ErrorCodes::CasWriteUnknown:
    stats.error_failure_.inc();
    break;
  case cql::ErrorCodes::SyntaxError:
    stats.error_syntax_.inc();
    break;
  case cql::ErrorCodes::Unauthorized:
    stats.error_unauthorized_.inc();
    break;
  case cql::ErrorCodes::Invalid:
  case cql::ErrorCodes::ConfigError:
  case cql::ErrorCodes::AlreadyExists:
    stats.error_invalid_.inc();
    break;
  case cql::ErrorCodes::Unprepared:
    stats.error_unprepared_.inc();
    break;
  default:
    stats.error_other_.inc();
    break;
  }
}

void CqlFilter::onSegment(cql::Direction direction, uint32_t frames) {
  if (direction == cql::Direction::Request) {
    config_->stats().request_segments_.inc();
    config_->stats().request_frames_per_segment_.recordValue(frames);
  } else {
    config_->stats().response_segments_.inc();
    config_->stats().response_frames_per_segment_.recordValue(frames);
  }
}

void CqlFilter::onLocalReply(const cql::FrameHeader& request, int32_t error_code) {
  config_->stats().local_reply_total_.inc();
  ENVOY_CONN_LOG(debug, "cql_proxy: answering stream {} locally with error {:#06x}",
                 read_callbacks_->connection(), request.stream, error_code);
}

void CqlFilter::onTopologyOutcome(const cql::FrameHeader& header,
                                  const cql::topology::Outcome& outcome) {
  CqlProxyStats& stats = config_->stats();
  const bool event = header.is(cql::Opcode::Event);
  switch (outcome.action) {
  case cql::topology::Action::Pass:
    break;
  case cql::topology::Action::Replace:
    if (event) {
      stats.topology_events_rewritten_.inc();
    } else {
      stats.topology_results_rewritten_.inc();
    }
    break;
  case cql::topology::Action::Drop:
    stats.topology_events_dropped_.inc();
    ENVOY_CONN_LOG(debug, "cql_proxy: dropped an event: {}", read_callbacks_->connection(),
                   outcome.reason);
    break;
  case cql::topology::Action::Fail:
    stats.topology_rewrite_failed_.inc();
    ENVOY_CONN_LOG(debug, "cql_proxy: stream {}: a topology {} could not be rewritten: {}",
                   read_callbacks_->connection(), header.stream, event ? "event" : "result",
                   outcome.reason);
    break;
  }
  if (outcome.rows_dropped_hidden > 0) {
    stats.topology_rows_dropped_hidden_.add(outcome.rows_dropped_hidden);
  }
  if (outcome.rows_dropped_unknown > 0) {
    stats.topology_rows_dropped_unknown_.add(outcome.rows_dropped_unknown);
  }
  if (outcome.port_not_conveyed) {
    stats.topology_port_not_conveyed_.inc();
  }
  if (outcome.local_unmapped) {
    stats.topology_local_unmapped_.inc();
  }
  if (outcome.unfiltered) {
    stats.topology_unfiltered_.inc();
  }
}

void CqlFilter::onStatementAnalyzed(const cql::FrameHeader& request,
                                    const cql::analyzer::Analysis& analysis) {
  // EXTENSION POINT (authorization): this is where the policy decision will be taken. Neither
  // the statement text nor its values are logged.
  ENVOY_CONN_LOG(trace, "cql_proxy: stream {} carries a {} statement, parseable={}",
                 read_callbacks_->connection(), request.stream,
                 cql::analyzer::statementKindName(analysis.statement.kind), analysis.parseable);
}

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
