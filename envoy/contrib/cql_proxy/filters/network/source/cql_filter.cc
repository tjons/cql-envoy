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

} // namespace

CqlFilterConfig::CqlFilterConfig(const Options& options, Stats::Scope& scope)
    : session_options_(options.session_), stats_(generateStats(options.stat_prefix_, scope)) {}

CqlFilter::CqlFilter(CqlFilterConfigSharedPtr config)
    : config_(std::move(config)), session_(config_->sessionOptions(), *this) {}

CqlFilter::~CqlFilter() {
  if (connected_) {
    config_->stats().cx_active_.dec();
  }
}

Network::FilterStatus CqlFilter::onNewConnection() {
  connected_ = true;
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
  if (!decode(cql::Direction::Request, data)) {
    // Nothing of this buffer is forwarded, not even the frames in front of the bad one.
    data.drain(data.length());
    onDecodeError();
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
  if (!decode(cql::Direction::Response, data)) {
    // tcp_proxy asserts that a write leaves the buffer empty, so it is drained here too.
    data.drain(data.length());
    onDecodeError();
    return Network::FilterStatus::StopIteration;
  }

  if (session_.ownsRequests()) {
    // The answer to a v5 STARTUP can release requests the codec was holding back.
    forwardRequests(false);
  }

  // Local replies that could not go out earlier, because the server's stream was in the middle
  // of a frame or segment, go out behind the first buffer that ends on a boundary.
  cql::Buffer replies;
  const bool have_replies = session_.takeLocalReplies(replies);

  if (!session_.ownsResponses()) {
    if (have_replies) {
      data.add(replies.data(), replies.size());
    }
    return Network::FilterStatus::Continue;
  }

  // The session owns the response stream: `data` is replaced by what the session wrote, which
  // is where a rewritten RESULT or EVENT takes the place of the original.
  data.drain(data.length());
  cql::Buffer& output = session_.responseOutput();
  Buffer::OwnedImpl rebuilt;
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

void CqlFilter::onDecodeError() {
  failed_ = true;
  const bool request = session_.errorDirection() == cql::Direction::Request;
  config_->stats().decoder_error_.inc();
  if (request) {
    config_->stats().decoder_error_request_.inc();
  } else {
    config_->stats().decoder_error_response_.inc();
  }
  Network::Connection& connection = read_callbacks_->connection();
  ENVOY_CONN_LOG(debug, "cql_proxy: closing the connection, the {} stream cannot be decoded: {}",
                 connection, request ? "request" : "response", session_.error().message);
  connection.streamInfo().setConnectionTerminationDetails(DecodeErrorDetails);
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
