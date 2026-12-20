#include "contrib/cql_proxy/filters/network/source/cql_filter.h"

#include <utility>

#include "envoy/common/platform.h"
#include "envoy/network/socket.h"

#include "source/common/buffer/buffer_impl.h"
#include "source/common/protobuf/utility.h"

#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "contrib/cql_proxy/filters/network/source/cql_access_log.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

namespace {

constexpr absl::string_view DecodeErrorDetails = "cql_proxy_decode_error";
constexpr absl::string_view TopologyOverflowDetails = "cql_proxy_topology_overflow";
constexpr absl::string_view TopologyUnownedDetails = "cql_proxy_topology_unowned";
constexpr absl::string_view UnknownLocalAddressDetails = "cql_proxy_unknown_local_address";
// Namespace of the metadata that tcp_proxy hands to the load balancer.
constexpr char LbMetadataNamespace[] = "envoy.lb";
// Namespace of the connection's dynamic metadata.
constexpr char MetadataNamespace[] = "envoy.filters.network.cql_proxy";

} // namespace

CqlFilterConfig::CqlFilterConfig(const Options& options, Stats::Scope& scope,
                                 TimeSource& time_source)
    : session_options_(options.session_), stats_(generateStats(options.stat_prefix_, scope)),
      time_source_(time_source), access_logs_(options.access_logs_),
      log_errors_only_(options.log_errors_only_), log_min_duration_(options.log_min_duration_),
      log_sample_one_in_(options.log_sample_one_in_), node_events_(options.node_events_),
      lb_metadata_key_(options.lb_metadata_key_),
      reset_until_upstream_responds_(options.reset_until_upstream_responds_) {}

CqlFilter::CqlFilter(CqlFilterConfigSharedPtr config)
    : config_(std::move(config)), session_(config_->sessionOptions(), *this) {}

CqlFilter::~CqlFilter() {
  if (subscribed_hub_ != nullptr) {
    subscribed_hub_->unsubscribe(*this);
  }
  if (!connected_) {
    return;
  }
  endHandshake();
  CqlProxyStats& stats = config_->stats();
  stats.cx_active_.dec();
  switch (active_version_) {
  case 3:
    stats.cx_active_v3_.dec();
    break;
  case 4:
    stats.cx_active_v4_.dec();
    break;
  case 5:
    stats.cx_active_v5_.dec();
    break;
  default:
    break;
  }
  // Whatever the close event did not account for (it comes before this in a real connection).
  if (requests_active_ > 0) {
    stats.request_active_.sub(requests_active_);
  }
  if (session_.legacyPeersOnly()) {
    // PLAN.md section 4.5: a client that learns addresses but no ports.
    stats.topology_legacy_peers_only_.inc();
    if (session_.legacyClientMissesNodes()) {
      stats.topology_legacy_peers_unreachable_.inc();
    }
  }
}

void CqlFilter::initializeReadFilterCallbacks(Network::ReadFilterCallbacks& callbacks) {
  read_callbacks_ = &callbacks;
  // To end the requests in flight, and to publish the connection's totals, when it closes.
  read_callbacks_->connection().addConnectionCallbacks(*this);
}

void CqlFilter::takeTime() { session_.setTime(config_->timeSource().monotonicTime()); }

void CqlFilter::syncRequestsActive() {
  const uint64_t now = session_.requestsInFlight();
  if (now > requests_active_) {
    config_->stats().request_active_.add(now - requests_active_);
  } else if (now < requests_active_) {
    config_->stats().request_active_.sub(requests_active_ - now);
  }
  requests_active_ = now;
}

void CqlFilter::onEvent(Network::ConnectionEvent event) {
  if (closed_ || (event != Network::ConnectionEvent::RemoteClose &&
                  event != Network::ConnectionEvent::LocalClose)) {
    return;
  }
  closed_ = true;
  endHandshake();
  if (subscribed_hub_ != nullptr) {
    subscribed_hub_->unsubscribe(*this);
    subscribed_hub_ = nullptr;
  }
  // Requests still in flight end here, each with its own log entry.
  takeTime();
  session_.finish();
  syncRequestsActive();
  // This filter was added before tcp_proxy, so its callback runs first and the totals are there
  // when tcp_proxy writes the connection's access log entry.
  publishMetadata();
}

void CqlFilter::publishMetadata() {
  const ConnectionState& state = session_.state();
  Protobuf::Struct metadata;
  auto& fields = *metadata.mutable_fields();
  const auto set_string = [&fields](const char* key, const std::string& value) {
    if (!value.empty()) {
      fields[key].set_string_value(value);
    }
  };
  set_string("role", state.role_);
  set_string("keyspace", state.keyspace_);
  set_string("driver_name", state.driver_name_);
  set_string("driver_version", state.driver_version_);
  set_string("node", session_.boundNode());
  if (state.protocol_version_ != 0) {
    fields["protocol_version"].set_number_value(state.protocol_version_);
    fields["compression"].set_string_value(compressionName(state.compression_));
  }
  fields["requests"].set_number_value(static_cast<double>(requests_completed_));
  fields["requests_failed"].set_number_value(static_cast<double>(requests_failed_));
  read_callbacks_->connection().streamInfo().setDynamicMetadata(MetadataNamespace, metadata);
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
  system_start_ = config_->timeSource().systemTime();
  monotonic_start_ = config_->timeSource().monotonicTime();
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
  config_->stats().cx_handshaking_.inc();
  handshaking_ = true;
  if (config_->resetUntilUpstreamResponds()) {
    // tcp_proxy, which runs next, closes the connection if there is no node to connect to, and
    // later if the connect fails. Either way the client is to see a reset.
    setResetOnClose(true);
  }
  if (!config_->lbMetadataKey().empty() && config_->topologyState() != nullptr) {
    return routeByLocalAddress();
  }
  return Network::FilterStatus::Continue;
}

Network::FilterStatus CqlFilter::routeByLocalAddress() {
  Network::Connection& connection = read_callbacks_->connection();
  const std::string node = session_.listenerNode();
  if (!node.empty()) {
    // The client dialled this node's address. tcp_proxy, which runs after this filter, merges
    // envoy.lb metadata of the connection into what it asks the load balancer for; a cluster
    // with a subset selector on this key then offers that node's endpoint and no other.
    Protobuf::Struct metadata;
    (*metadata.mutable_fields())[config_->lbMetadataKey()].set_string_value(node);
    connection.streamInfo().setDynamicMetadata(LbMetadataNamespace, metadata);
    return Network::FilterStatus::Continue;
  }
  const Network::Address::InstanceConstSharedPtr& local =
      connection.connectionInfoProvider().localAddress();
  const std::shared_ptr<const cql::topology::TopologySnapshot> snapshot =
      config_->topologyState()->snapshot();
  if (local != nullptr && local->ip() != nullptr && snapshot != nullptr &&
      isContactEndpoint(*snapshot, local->ip()->addressAsString(), local->ip()->port())) {
    // The contact endpoint: any node will do.
    return Network::FilterStatus::Continue;
  }
  // An address that is nobody's: a node that has left the map, most likely. Sending the client
  // to some other node would have it take that one for the node it asked for.
  config_->stats().cx_unknown_local_address_.inc();
  ENVOY_CONN_LOG(debug,
                 "cql_proxy: closing the connection: its local address is not an endpoint "
                 "of the topology",
                 connection);
  connection.streamInfo().setConnectionTerminationDetails(UnknownLocalAddressDetails);
  // With a reset: that is what a client gets from a node that is not there.
  connection.close(Network::ConnectionCloseType::AbortReset);
  return Network::FilterStatus::StopIteration;
}

void CqlFilter::setResetOnClose(bool reset) {
  if (reset_on_close_ == reset) {
    return;
  }
  // SO_LINGER with a timeout of 0 makes close() send a reset and drop what was not sent yet,
  // whoever calls it; it is how Envoy itself implements ConnectionCloseType::AbortReset.
  struct linger linger;
  linger.l_onoff = reset ? 1 : 0;
  linger.l_linger = 0;
  if (read_callbacks_->connection().setSocketOption(
          ENVOY_MAKE_SOCKET_OPTION_NAME(SOL_SOCKET, SO_LINGER),
          absl::Span<uint8_t>(reinterpret_cast<uint8_t*>(&linger), sizeof(linger)))) {
    reset_on_close_ = reset;
  }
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
  takeTime();
  config_->stats().request_bytes_.add(data.length());
  const bool decoded = decode(cql::Direction::Request, data);
  syncRequestsActive();
  if (!decoded) {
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
  if (reset_on_close_ && data.length() > 0) {
    // The node is there and has answered: from here on a close is an orderly one, so that
    // whatever was written last still reaches the client.
    setResetOnClose(false);
  }
  resolveUpstream();
  takeTime();
  config_->stats().response_bytes_.add(data.length());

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
  syncRequestsActive();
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
void CqlFilter::onNodeChanges(const std::vector<NodeChange>& changes) {
  if (closed_ || failed_ || read_callbacks_ == nullptr || write_callbacks_ == nullptr) {
    return;
  }
  takeTime();
  CqlProxyStats& stats = config_->stats();
  bool queued = false;
  for (const NodeChange& change : changes) {
    switch (session_.queueNodeEvent(change)) {
    case NodeEventResult::Queued:
      stats.topology_events_synthesized_.inc();
      queued = true;
      break;
    case NodeEventResult::Redundant:
      stats.topology_events_synthesized_redundant_.inc();
      break;
    case NodeEventResult::NoAddress:
      stats.topology_events_unaddressable_.inc();
      break;
    case NodeEventResult::NotRegistered:
      break;
    }
  }
  if (queued) {
    // At once if the server's stream is between two frames, else with the server's next bytes
    // that reach such a point: onWrite() takes them then.
    sendLocalReplies();
  }
}

void CqlFilter::onServerEventSuppressed(const cql::FrameHeader&) {
  config_->stats().topology_events_suppressed_.inc();
}

void CqlFilter::onInternodeAddressMode(bool advertised) {
  if (advertised && !internode_advertised_counted_) {
    internode_advertised_counted_ = true;
    config_->stats().topology_internode_advertised_.inc();
  }
}

void CqlFilter::onPeerLookupRefused(const cql::FrameHeader&) {
  config_->stats().topology_peer_lookups_refused_.inc();
}

void CqlFilter::onRequestFrame(const cql::FrameHeader& header) {
  CqlProxyStats& stats = config_->stats();
  stats.request_total_.inc();
  if (header.is(cql::Opcode::Register) && subscribed_hub_ == nullptr && !closed_) {
    // From now on the client listens for events; the proxy has some of its own to tell.
    subscribed_hub_ = config_->nodeEventHub();
    if (subscribed_hub_ != nullptr) {
      subscribed_hub_->subscribe(*this);
    }
  }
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
  CqlProxyStats& stats = config_->stats();
  switch (version) {
  case 3:
    stats.protocol_v3_.inc();
    stats.cx_active_v3_.inc();
    active_version_ = version;
    break;
  case 4:
    stats.protocol_v4_.inc();
    stats.cx_active_v4_.inc();
    active_version_ = version;
    break;
  case 5:
    stats.protocol_v5_.inc();
    stats.cx_active_v5_.inc();
    active_version_ = version;
    break;
  default:
    stats.protocol_unsupported_.inc();
    break;
  }
  switch (session_.state().compression_) {
  case cql::Compression::None:
    stats.compression_none_.inc();
    break;
  case cql::Compression::Lz4:
    stats.compression_lz4_.inc();
    break;
  case cql::Compression::Snappy:
    stats.compression_snappy_.inc();
    break;
  }
  endHandshake();
  if (!driver_counted_) {
    driver_counted_ = true;
    // By what the client calls itself in STARTUP, which is a hint and no more. A handful of
    // names, so that the mix of drivers can be read without the access log.
    const std::string& driver = session_.state().driver_name_;
    const auto names = [&driver](const char* part) {
      return driver.find(part) != std::string::npos;
    };
    if (names("gocql")) {
      stats.driver_gocql_.inc();
    } else if (names("Java")) {
      stats.driver_java_.inc();
    } else if (names("Python")) {
      stats.driver_python_.inc();
    } else if (names("Node")) {
      stats.driver_nodejs_.inc();
    } else {
      stats.driver_other_.inc();
    }
  }
  ENVOY_CONN_LOG(debug, "cql_proxy: the server accepted protocol version {}",
                 read_callbacks_->connection(), static_cast<uint32_t>(version));
  publishMetadata();
}

void CqlFilter::onAuthResult(bool success) {
  if (success) {
    config_->stats().auth_success_.inc();
    // The role is known from here on.
    publishMetadata();
  } else {
    config_->stats().auth_failure_.inc();
  }
}

void CqlFilter::onErrorResponse(const cql::FrameHeader&, int32_t code) {
  CqlProxyStats& stats = config_->stats();
  // By code, one counter each; they add up to response_error. The families follow below.
  switch (code) {
  case cql::ErrorCodes::Unavailable:
    stats.error_code_unavailable_.inc();
    break;
  case cql::ErrorCodes::Overloaded:
    stats.error_code_overloaded_.inc();
    break;
  case cql::ErrorCodes::IsBootstrapping:
    stats.error_code_is_bootstrapping_.inc();
    break;
  case cql::ErrorCodes::TruncateError:
    stats.error_code_truncate_error_.inc();
    break;
  case cql::ErrorCodes::WriteTimeout:
    stats.error_code_write_timeout_.inc();
    break;
  case cql::ErrorCodes::ReadTimeout:
    stats.error_code_read_timeout_.inc();
    break;
  case cql::ErrorCodes::ReadFailure:
    stats.error_code_read_failure_.inc();
    break;
  case cql::ErrorCodes::FunctionFailure:
    stats.error_code_function_failure_.inc();
    break;
  case cql::ErrorCodes::WriteFailure:
    stats.error_code_write_failure_.inc();
    break;
  case cql::ErrorCodes::CdcWriteFailure:
    stats.error_code_cdc_write_failure_.inc();
    break;
  case cql::ErrorCodes::CasWriteUnknown:
    stats.error_code_cas_write_unknown_.inc();
    break;
  case cql::ErrorCodes::Invalid:
    stats.error_code_invalid_.inc();
    break;
  case cql::ErrorCodes::ConfigError:
    stats.error_code_config_error_.inc();
    break;
  case cql::ErrorCodes::AlreadyExists:
    stats.error_code_already_exists_.inc();
    break;
  case cql::ErrorCodes::ServerError:
    stats.error_code_server_error_.inc();
    break;
  case cql::ErrorCodes::ProtocolError:
    stats.error_code_protocol_error_.inc();
    break;
  case cql::ErrorCodes::BadCredentials:
    stats.error_code_bad_credentials_.inc();
    break;
  case cql::ErrorCodes::SyntaxError:
    stats.error_code_syntax_error_.inc();
    break;
  case cql::ErrorCodes::Unauthorized:
    stats.error_code_unauthorized_.inc();
    break;
  case cql::ErrorCodes::Unprepared:
    stats.error_code_unprepared_.inc();
    break;
  default:
    stats.error_code_other_.inc();
    break;
  }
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

Stats::Histogram* CqlFilter::requestTimeHistogram(uint8_t opcode, bool upstream) {
  CqlProxyStats& stats = config_->stats();
  switch (static_cast<cql::Opcode>(opcode)) {
  case cql::Opcode::Startup:
    return upstream ? &stats.request_startup_upstream_time_ : &stats.request_startup_time_;
  case cql::Opcode::Options:
    return upstream ? &stats.request_options_upstream_time_ : &stats.request_options_time_;
  case cql::Opcode::Query:
    return upstream ? &stats.request_query_upstream_time_ : &stats.request_query_time_;
  case cql::Opcode::Prepare:
    return upstream ? &stats.request_prepare_upstream_time_ : &stats.request_prepare_time_;
  case cql::Opcode::Execute:
    return upstream ? &stats.request_execute_upstream_time_ : &stats.request_execute_time_;
  case cql::Opcode::Batch:
    return upstream ? &stats.request_batch_upstream_time_ : &stats.request_batch_time_;
  case cql::Opcode::Register:
    return upstream ? &stats.request_register_upstream_time_ : &stats.request_register_time_;
  case cql::Opcode::AuthResponse:
    return upstream ? &stats.request_auth_response_upstream_time_
                    : &stats.request_auth_response_time_;
  default:
    return nullptr;
  }
}

void CqlFilter::endHandshake() {
  if (handshaking_) {
    handshaking_ = false;
    config_->stats().cx_handshaking_.dec();
  }
}

bool CqlFilter::shouldLog(const RequestRecord& record) {
  if (config_->logErrorsOnly() && !record.failed()) {
    return false;
  }
  if (config_->logMinDuration().count() > 0) {
    // A request without a response has no duration; it took at least until now.
    const std::optional<std::chrono::microseconds> duration = record.duration();
    if (duration.has_value() && *duration < config_->logMinDuration()) {
      return false;
    }
    if (record.outcome_ == RequestOutcome::Event) {
      return false;
    }
  }
  const uint32_t one_in = config_->logSampleOneIn();
  return one_in <= 1 || log_sample_counter_++ % one_in == 0;
}

void CqlFilter::onRequestComplete(const RequestRecord& record) {
  CqlProxyStats& stats = config_->stats();
  switch (record.outcome_) {
  case RequestOutcome::Response: {
    // Latency as this filter sees it. See RequestRecord for what the two numbers span.
    const std::optional<std::chrono::microseconds> total = record.duration();
    if (total.has_value()) {
      stats.request_time_.recordValue(total->count());
      Stats::Histogram* by_opcode = requestTimeHistogram(record.opcode_, false);
      if (by_opcode != nullptr) {
        by_opcode->recordValue(total->count());
      }
    }
    const std::optional<std::chrono::microseconds> upstream = record.upstreamDuration();
    if (upstream.has_value()) {
      stats.request_upstream_time_.recordValue(upstream->count());
      Stats::Histogram* by_opcode = requestTimeHistogram(record.opcode_, true);
      if (by_opcode != nullptr) {
        by_opcode->recordValue(upstream->count());
      }
    }
    break;
  }
  case RequestOutcome::Superseded:
    stats.request_superseded_.inc();
    break;
  case RequestOutcome::ConnectionClosed:
    stats.request_unanswered_.inc();
    break;
  case RequestOutcome::LocalReply:
  case RequestOutcome::Event:
    break;
  }
  if (record.result_kind_.has_value()) {
    switch (*record.result_kind_) {
    case cql::ResultKind::Void:
      stats.result_void_.inc();
      break;
    case cql::ResultKind::Rows:
      stats.result_rows_.inc();
      break;
    case cql::ResultKind::SetKeyspace:
      stats.result_set_keyspace_.inc();
      break;
    case cql::ResultKind::Prepared:
      stats.result_prepared_.inc();
      break;
    case cql::ResultKind::SchemaChange:
      stats.result_schema_change_.inc();
      break;
    default:
      break;
    }
  }
  if (record.outcome_ != RequestOutcome::Event) {
    requests_completed_++;
    if (record.failed()) {
      requests_failed_++;
    }
  }

  if (config_->accessLogs().empty() || !shouldLog(record)) {
    return;
  }
  const std::string node = session_.boundNode();
  const CqlLogEntry entry(record, session_.state(), node,
                          system_start_ + std::chrono::duration_cast<SystemTime::duration>(
                                              record.request_start_ - monotonic_start_));
  Formatter::Context context;
  context.setExtension(entry);
  // The connection's stream info: Envoy's own commands (addresses, upstream host, TLS peer,
  // %START_TIME%, %DURATION%) describe the connection, the CQL commands the request.
  const StreamInfo::StreamInfo& stream_info = read_callbacks_->connection().streamInfo();
  for (const AccessLog::InstanceSharedPtr& access_log : config_->accessLogs()) {
    access_log->log(context, stream_info);
  }
}

void CqlFilter::onRequestUntracked(const cql::FrameHeader&) {
  config_->stats().request_untracked_.inc();
}

void CqlFilter::onResponseUnmatched(const cql::FrameHeader&) {
  config_->stats().response_unmatched_.inc();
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
