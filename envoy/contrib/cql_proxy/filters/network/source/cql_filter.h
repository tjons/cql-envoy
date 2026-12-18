#pragma once

#include <chrono>
#include <memory>
#include <string>

#include "envoy/access_log/access_log.h"
#include "envoy/buffer/buffer.h"
#include "envoy/common/time.h"
#include "envoy/network/connection.h"
#include "envoy/network/filter.h"
#include "envoy/stats/scope.h"
#include "envoy/stats/stats.h"
#include "envoy/stats/stats_macros.h"
#include "envoy/upstream/host_description.h"

#include "source/common/common/logger.h"

#include "contrib/cql_proxy/filters/network/source/cql_node_events.h"
#include "contrib/cql_proxy/filters/network/source/cql_session.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

/**
 * All CQL proxy stats. @see stats_macros.h
 */
#define ALL_CQL_PROXY_STATS(COUNTER, GAUGE, HISTOGRAM)                                             \
  COUNTER(auth_failure)                                                                            \
  COUNTER(auth_success)                                                                            \
  COUNTER(compression_lz4)                                                                         \
  COUNTER(compression_none)                                                                        \
  COUNTER(compression_snappy)                                                                      \
  COUNTER(cx_total)                                                                                \
  COUNTER(cx_unknown_local_address)                                                                \
  COUNTER(decoder_error)                                                                           \
  COUNTER(decoder_error_request)                                                                   \
  COUNTER(decoder_error_response)                                                                  \
  COUNTER(driver_gocql)                                                                            \
  COUNTER(driver_java)                                                                             \
  COUNTER(driver_nodejs)                                                                           \
  COUNTER(driver_other)                                                                            \
  COUNTER(driver_python)                                                                           \
  COUNTER(error_bad_credentials)                                                                   \
  COUNTER(error_code_already_exists)                                                               \
  COUNTER(error_code_bad_credentials)                                                              \
  COUNTER(error_code_cas_write_unknown)                                                            \
  COUNTER(error_code_cdc_write_failure)                                                            \
  COUNTER(error_code_config_error)                                                                 \
  COUNTER(error_code_function_failure)                                                             \
  COUNTER(error_code_invalid)                                                                      \
  COUNTER(error_code_is_bootstrapping)                                                             \
  COUNTER(error_code_other)                                                                        \
  COUNTER(error_code_overloaded)                                                                   \
  COUNTER(error_code_protocol_error)                                                               \
  COUNTER(error_code_read_failure)                                                                 \
  COUNTER(error_code_read_timeout)                                                                 \
  COUNTER(error_code_server_error)                                                                 \
  COUNTER(error_code_syntax_error)                                                                 \
  COUNTER(error_code_truncate_error)                                                               \
  COUNTER(error_code_unauthorized)                                                                 \
  COUNTER(error_code_unavailable)                                                                  \
  COUNTER(error_code_unprepared)                                                                   \
  COUNTER(error_code_write_failure)                                                                \
  COUNTER(error_code_write_timeout)                                                                \
  COUNTER(error_failure)                                                                           \
  COUNTER(error_invalid)                                                                           \
  COUNTER(error_other)                                                                             \
  COUNTER(error_protocol)                                                                          \
  COUNTER(error_server)                                                                            \
  COUNTER(error_syntax)                                                                            \
  COUNTER(error_timeout)                                                                           \
  COUNTER(error_unauthorized)                                                                      \
  COUNTER(error_unavailable)                                                                       \
  COUNTER(error_unprepared)                                                                        \
  COUNTER(local_reply_total)                                                                       \
  COUNTER(protocol_unsupported)                                                                    \
  COUNTER(protocol_v3)                                                                             \
  COUNTER(protocol_v4)                                                                             \
  COUNTER(protocol_v5)                                                                             \
  COUNTER(request_auth_response)                                                                   \
  COUNTER(request_batch)                                                                           \
  COUNTER(request_bytes)                                                                           \
  COUNTER(request_execute)                                                                         \
  COUNTER(request_options)                                                                         \
  COUNTER(request_other)                                                                           \
  COUNTER(request_prepare)                                                                         \
  COUNTER(request_query)                                                                           \
  COUNTER(request_register)                                                                        \
  COUNTER(request_segments)                                                                        \
  COUNTER(request_startup)                                                                         \
  COUNTER(request_superseded)                                                                      \
  COUNTER(request_total)                                                                           \
  COUNTER(request_unanswered)                                                                      \
  COUNTER(request_untracked)                                                                       \
  COUNTER(response_auth_challenge)                                                                 \
  COUNTER(response_auth_success)                                                                   \
  COUNTER(response_authenticate)                                                                   \
  COUNTER(response_buffers_owned)                                                                  \
  COUNTER(response_bytes)                                                                          \
  COUNTER(response_error)                                                                          \
  COUNTER(response_event)                                                                          \
  COUNTER(response_other)                                                                          \
  COUNTER(response_ready)                                                                          \
  COUNTER(response_result)                                                                         \
  COUNTER(response_segments)                                                                       \
  COUNTER(response_supported)                                                                      \
  COUNTER(response_total)                                                                          \
  COUNTER(response_unmatched)                                                                      \
  COUNTER(result_prepared)                                                                         \
  COUNTER(result_rows)                                                                             \
  COUNTER(result_schema_change)                                                                    \
  COUNTER(result_set_keyspace)                                                                     \
  COUNTER(result_void)                                                                             \
  COUNTER(topology_events_dropped)                                                                 \
  COUNTER(topology_events_rewritten)                                                               \
  COUNTER(topology_events_suppressed)                                                              \
  COUNTER(topology_events_synthesized)                                                             \
  COUNTER(topology_events_synthesized_redundant)                                                   \
  COUNTER(topology_events_unaddressable)                                                           \
  COUNTER(topology_internode_advertised)                                                           \
  COUNTER(topology_legacy_peers_only)                                                              \
  COUNTER(topology_legacy_peers_unreachable)                                                       \
  COUNTER(topology_local_unmapped)                                                                 \
  COUNTER(topology_peer_lookups_refused)                                                           \
  COUNTER(topology_port_not_conveyed)                                                              \
  COUNTER(topology_request_overflow)                                                               \
  COUNTER(topology_results_rewritten)                                                              \
  COUNTER(topology_rewrite_failed)                                                                 \
  COUNTER(topology_rows_dropped_hidden)                                                            \
  COUNTER(topology_rows_dropped_unknown)                                                           \
  COUNTER(topology_unfiltered)                                                                     \
  GAUGE(cx_active, Accumulate)                                                                     \
  GAUGE(cx_active_v3, Accumulate)                                                                  \
  GAUGE(cx_active_v4, Accumulate)                                                                  \
  GAUGE(cx_active_v5, Accumulate)                                                                  \
  GAUGE(cx_handshaking, Accumulate)                                                                \
  GAUGE(request_active, Accumulate)                                                                \
  HISTOGRAM(request_frames_per_segment, Unspecified)                                               \
  HISTOGRAM(request_auth_response_time, Microseconds)                                              \
  HISTOGRAM(request_auth_response_upstream_time, Microseconds)                                     \
  HISTOGRAM(request_batch_time, Microseconds)                                                      \
  HISTOGRAM(request_batch_upstream_time, Microseconds)                                             \
  HISTOGRAM(request_execute_time, Microseconds)                                                    \
  HISTOGRAM(request_execute_upstream_time, Microseconds)                                           \
  HISTOGRAM(request_options_time, Microseconds)                                                    \
  HISTOGRAM(request_options_upstream_time, Microseconds)                                           \
  HISTOGRAM(request_prepare_time, Microseconds)                                                    \
  HISTOGRAM(request_prepare_upstream_time, Microseconds)                                           \
  HISTOGRAM(request_query_time, Microseconds)                                                      \
  HISTOGRAM(request_query_upstream_time, Microseconds)                                             \
  HISTOGRAM(request_register_time, Microseconds)                                                   \
  HISTOGRAM(request_register_upstream_time, Microseconds)                                          \
  HISTOGRAM(request_startup_time, Microseconds)                                                    \
  HISTOGRAM(request_startup_upstream_time, Microseconds)                                           \
  HISTOGRAM(request_time, Microseconds)                                                            \
  HISTOGRAM(request_upstream_time, Microseconds)                                                   \
  HISTOGRAM(response_frames_per_segment, Unspecified)

/**
 * Struct definition for all CQL proxy stats. @see stats_macros.h
 */
struct CqlProxyStats {
  ALL_CQL_PROXY_STATS(GENERATE_COUNTER_STRUCT, GENERATE_GAUGE_STRUCT, GENERATE_HISTOGRAM_STRUCT)
};

/**
 * Configuration for the CQL proxy filter, shared by all connections of a filter chain.
 */
class CqlFilterConfig {
public:
  struct Options {
    // The complete prefix, "cql.<stat_prefix>".
    std::string stat_prefix_;
    SessionOptions session_;
    // Loggers that get one entry per request. With none, nothing is formatted and the fields
    // only a log needs are not read from the requests.
    AccessLog::InstanceSharedPtrVector access_logs_;
    // Which requests are logged; all three have to agree.
    // Only requests that failed: an ERROR response, a reply of the filter's own, no response.
    bool log_errors_only_{false};
    // Only requests that took at least this long from first request byte to last response byte.
    std::chrono::microseconds log_min_duration_{0};
    // Only every n-th of the requests left, per connection. 0 and 1: all of them.
    uint32_t log_sample_one_in_{0};
    // Where connections whose client has sent REGISTER hear about node changes. Null: nowhere.
    // It also keeps whatever owns the topology state alive.
    std::shared_ptr<NodeEventSource> node_events_;
    // Not empty: route by the address the client connected to. A connection to a node's
    // advertised endpoint gets dynamic metadata envoy.lb {<this key>: <host_id>} for tcp_proxy
    // and the load balancer; one to an address that is neither a node's nor the contact
    // endpoint is closed.
    std::string lb_metadata_key_;
    // Until the server's first byte has passed, the client's socket is set to close with a
    // TCP reset (SO_LINGER 0). When tcp_proxy then closes the connection because it has no
    // healthy node to connect to, or could not connect, the client sees what a dead node
    // looks like when connected directly, not an orderly close in the middle of a handshake.
    bool reset_until_upstream_responds_{false};
  };

  CqlFilterConfig(const Options& options, Stats::Scope& scope, TimeSource& time_source);

  const SessionOptions& sessionOptions() const { return session_options_; }
  // The topology shared by the connections of this configuration, and by those of every other
  // filter chain configured with the same topology. Null unless the mode is mirrored. A new
  // snapshot can be swapped in at any time with setSnapshot().
  const std::shared_ptr<cql::topology::TopologyState>& topologyState() const {
    return session_options_.topology_state_;
  }
  CqlProxyStats& stats() { return stats_; }
  TimeSource& timeSource() { return time_source_; }
  const AccessLog::InstanceSharedPtrVector& accessLogs() const { return access_logs_; }
  bool logErrorsOnly() const { return log_errors_only_; }
  std::chrono::microseconds logMinDuration() const { return log_min_duration_; }
  uint32_t logSampleOneIn() const { return log_sample_one_in_; }
  // The hub of the calling thread; null if no node events are sent.
  NodeEventHub* nodeEventHub() const {
    return node_events_ != nullptr ? node_events_->hub() : nullptr;
  }
  const std::string& lbMetadataKey() const { return lb_metadata_key_; }
  bool resetUntilUpstreamResponds() const { return reset_until_upstream_responds_; }

private:
  static CqlProxyStats generateStats(const std::string& prefix, Stats::Scope& scope) {
    return CqlProxyStats{ALL_CQL_PROXY_STATS(POOL_COUNTER_PREFIX(scope, prefix),
                                             POOL_GAUGE_PREFIX(scope, prefix),
                                             POOL_HISTOGRAM_PREFIX(scope, prefix))};
  }

  const SessionOptions session_options_;
  CqlProxyStats stats_;
  TimeSource& time_source_;
  const AccessLog::InstanceSharedPtrVector access_logs_;
  const bool log_errors_only_;
  const std::chrono::microseconds log_min_duration_;
  const uint32_t log_sample_one_in_;
  const std::shared_ptr<NodeEventSource> node_events_;
  const std::string lb_metadata_key_;
  const bool reset_until_upstream_responds_;
};

using CqlFilterConfigSharedPtr = std::shared_ptr<CqlFilterConfig>;

/**
 * Decodes the CQL native protocol in both directions of a connection. It is not a terminal
 * filter: tcp_proxy has to follow it and owns the upstream connection.
 *
 * By default the filter only observes. onData() and onWrite() decode the buffers they are given
 * and return Continue, so tcp_proxy forwards the very bytes that were received. When the session
 * owns a direction (it has to withhold or replace frames), the filter drains the buffer, writes
 * the stream again from the decoded frames, injects that into the rest of the filter chain and
 * returns StopIteration.
 *
 * A client that has sent REGISTER is told by the filter itself when a node fails, recovers, comes
 * or goes (see TopologyWatcher), with an EVENT frame put between two frames of the server.
 *
 * With topology rewriting (mirrored mode) the response direction is owned only while it has to
 * be: from a request that reads system.local, system.peers or system.peers_v2 until its result,
 * and for good once the client has sent REGISTER. Requests are never owned for it.
 *
 * Both paths rely on tcp_proxy draining what it is given, so every call sees only new bytes.
 *
 * Every request is followed from its first byte to the last byte of its response (see
 * RequestRecord): that gives the latency histograms and, if access loggers are configured, one
 * log entry per request. The filter takes one clock reading per onData() and onWrite() call.
 */
class CqlFilter : public Network::Filter,
                  public Network::ConnectionCallbacks,
                  public SessionCallbacks,
                  public NodeEventSubscriber,
                  Logger::Loggable<Logger::Id::filter> {
public:
  explicit CqlFilter(CqlFilterConfigSharedPtr config);
  ~CqlFilter() override;

  // Network::ReadFilter
  Network::FilterStatus onData(Buffer::Instance& data, bool end_stream) override;
  Network::FilterStatus onNewConnection() override;
  void initializeReadFilterCallbacks(Network::ReadFilterCallbacks& callbacks) override;

  // Network::WriteFilter
  Network::FilterStatus onWrite(Buffer::Instance& data, bool end_stream) override;
  void initializeWriteFilterCallbacks(Network::WriteFilterCallbacks& callbacks) override {
    write_callbacks_ = &callbacks;
  }

  // Network::ConnectionCallbacks
  void onEvent(Network::ConnectionEvent event) override;
  void onAboveWriteBufferHighWatermark() override {}
  void onBelowWriteBufferLowWatermark() override {}

  // SessionCallbacks
  void onRequestFrame(const cql::FrameHeader& header) override;
  void onResponseFrame(const cql::FrameHeader& header) override;
  void onUnsupportedVersion(cql::Direction direction, const cql::FrameHeader& header) override;
  void onStartupAccepted(uint8_t version) override;
  void onAuthResult(bool success) override;
  void onErrorResponse(const cql::FrameHeader& header, int32_t code) override;
  void onSegment(cql::Direction direction, uint32_t frames) override;
  void onLocalReply(const cql::FrameHeader& request, int32_t error_code) override;
  void onRequestComplete(const RequestRecord& record) override;
  void onRequestUntracked(const cql::FrameHeader& header) override;
  void onResponseUnmatched(const cql::FrameHeader& header) override;
  void onTopologyOutcome(const cql::FrameHeader& header,
                         const cql::topology::Outcome& outcome) override;
  void onServerEventSuppressed(const cql::FrameHeader& header) override;
  void onInternodeAddressMode(bool advertised) override;
  void onPeerLookupRefused(const cql::FrameHeader& header) override;
  void onStatementAnalyzed(const cql::FrameHeader& request,
                           const cql::analyzer::Analysis& analysis) override;

  // NodeEventSubscriber
  // Called on the connection's thread, outside any filter callback, when nodes came, went,
  // failed or recovered. Clients that registered for such events are sent one, at the next
  // frame boundary of the server's stream.
  void onNodeChanges(const std::vector<NodeChange>& changes) override;

  // Used by tests.
  const ConnectionState& connectionState() const { return session_.state(); }
  const Session& session() const { return session_; }
  const CqlProxyStats& stats() const { return config_->stats(); }
  const CqlFilterConfigSharedPtr& config() const { return config_; }

private:
  // Feeds every slice of `data` to the session without copying or changing the buffer. Returns
  // false if the stream cannot be decoded.
  bool decode(cql::Direction direction, const Buffer::Instance& data);
  // Closes the connection after the session has failed.
  void onSessionFailure();
  // Makes a close of the client's socket abortive (a TCP reset) or orderly again.
  void setResetOnClose(bool reset);
  // For a configuration that routes by the address the client connected to.
  Network::FilterStatus routeByLocalAddress();
  // Tells the session which node tcp_proxy connected to, once that is known.
  void resolveUpstream();
  // Sends what the session wrote for the server to the filters after this one.
  void forwardRequests(bool end_stream);
  // Writes the local replies to the client if the server's stream is at a frame boundary.
  void sendLocalReplies();
  // Stamps the session with the time of the filter call being handled.
  void takeTime();
  // Brings the gauge of requests in flight up to date.
  void syncRequestsActive();
  // The latency histograms of a request opcode. Every request opcode the codec accepts has its
  // own, so they add up to the one over all requests; null for anything else.
  Stats::Histogram* requestTimeHistogram(uint8_t opcode, bool upstream);
  // Takes the connection out of the cx_handshaking gauge, if it is in it.
  void endHandshake();
  bool shouldLog(const RequestRecord& record);
  // Publishes what is known about the connection as dynamic metadata, for tcp_proxy's access
  // log (and any other filter's) to pick up.
  void publishMetadata();

  CqlFilterConfigSharedPtr config_;
  Session session_;
  Network::ReadFilterCallbacks* read_callbacks_{};
  Network::WriteFilterCallbacks* write_callbacks_{};
  bool connected_{false};
  bool closed_{false};
  bool upstream_resolved_{false};
  // Protocol version counted in a cx_active_v* gauge; 0 if none.
  uint8_t active_version_{0};
  // What this connection has added to the request_active gauge.
  uint64_t requests_active_{0};
  // Wall clock and monotonic clock at the start of the connection: later wall-clock times are
  // derived from the monotonic readings, at no cost.
  SystemTime system_start_{};
  MonotonicTime monotonic_start_{};
  uint64_t log_sample_counter_{0};
  // Totals for the connection's metadata.
  uint64_t requests_completed_{0};
  uint64_t requests_failed_{0};
  // Set when the session failed. The connection is being closed and nothing more is forwarded.
  bool failed_{false};
  // The hub this connection has subscribed to, once its client has sent REGISTER.
  NodeEventHub* subscribed_hub_{};
  // The client's socket is set to close with a reset.
  bool reset_on_close_{false};
  bool internode_advertised_counted_{false};
  // Counted in the cx_handshaking gauge: the server has not accepted a STARTUP yet.
  bool handshaking_{false};
  bool driver_counted_{false};
};

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
