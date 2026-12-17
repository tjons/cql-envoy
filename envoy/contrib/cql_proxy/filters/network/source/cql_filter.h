#pragma once

#include <memory>
#include <string>

#include "envoy/buffer/buffer.h"
#include "envoy/network/connection.h"
#include "envoy/network/filter.h"
#include "envoy/stats/scope.h"
#include "envoy/stats/stats.h"
#include "envoy/stats/stats_macros.h"
#include "envoy/upstream/host_description.h"

#include "source/common/common/logger.h"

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
  COUNTER(cx_total)                                                                                \
  COUNTER(decoder_error)                                                                           \
  COUNTER(decoder_error_request)                                                                   \
  COUNTER(decoder_error_response)                                                                  \
  COUNTER(error_bad_credentials)                                                                   \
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
  COUNTER(request_execute)                                                                         \
  COUNTER(request_options)                                                                         \
  COUNTER(request_other)                                                                           \
  COUNTER(request_prepare)                                                                         \
  COUNTER(request_query)                                                                           \
  COUNTER(request_register)                                                                        \
  COUNTER(request_segments)                                                                        \
  COUNTER(request_startup)                                                                         \
  COUNTER(request_total)                                                                           \
  COUNTER(response_auth_challenge)                                                                 \
  COUNTER(response_auth_success)                                                                   \
  COUNTER(response_buffers_owned)                                                                  \
  COUNTER(response_authenticate)                                                                   \
  COUNTER(response_error)                                                                          \
  COUNTER(response_event)                                                                          \
  COUNTER(response_other)                                                                          \
  COUNTER(response_ready)                                                                          \
  COUNTER(response_result)                                                                         \
  COUNTER(response_segments)                                                                       \
  COUNTER(response_supported)                                                                      \
  COUNTER(response_total)                                                                          \
  COUNTER(topology_events_dropped)                                                                 \
  COUNTER(topology_events_rewritten)                                                               \
  COUNTER(topology_legacy_peers_only)                                                              \
  COUNTER(topology_legacy_peers_unreachable)                                                       \
  COUNTER(topology_local_unmapped)                                                                 \
  COUNTER(topology_port_not_conveyed)                                                              \
  COUNTER(topology_request_overflow)                                                               \
  COUNTER(topology_results_rewritten)                                                              \
  COUNTER(topology_rewrite_failed)                                                                 \
  COUNTER(topology_rows_dropped_hidden)                                                            \
  COUNTER(topology_rows_dropped_unknown)                                                           \
  COUNTER(topology_unfiltered)                                                                     \
  GAUGE(cx_active, Accumulate)                                                                     \
  HISTOGRAM(request_frames_per_segment, Unspecified)                                               \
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
  };

  CqlFilterConfig(const Options& options, Stats::Scope& scope);

  const SessionOptions& sessionOptions() const { return session_options_; }
  // The topology shared by the connections of this configuration, and by those of every other
  // filter chain configured with the same topology. Null unless the mode is mirrored. A new
  // snapshot can be swapped in at any time with setSnapshot().
  const std::shared_ptr<cql::topology::TopologyState>& topologyState() const {
    return session_options_.topology_state_;
  }
  CqlProxyStats& stats() { return stats_; }

private:
  static CqlProxyStats generateStats(const std::string& prefix, Stats::Scope& scope) {
    return CqlProxyStats{ALL_CQL_PROXY_STATS(POOL_COUNTER_PREFIX(scope, prefix),
                                             POOL_GAUGE_PREFIX(scope, prefix),
                                             POOL_HISTOGRAM_PREFIX(scope, prefix))};
  }

  const SessionOptions session_options_;
  CqlProxyStats stats_;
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
 * With topology rewriting (mirrored mode) the response direction is owned only while it has to
 * be: from a request that reads system.local, system.peers or system.peers_v2 until its result,
 * and for good once the client has sent REGISTER. Requests are never owned for it.
 *
 * Both paths rely on tcp_proxy draining what it is given, so every call sees only new bytes.
 */
class CqlFilter : public Network::Filter,
                  public SessionCallbacks,
                  Logger::Loggable<Logger::Id::filter> {
public:
  explicit CqlFilter(CqlFilterConfigSharedPtr config);
  ~CqlFilter() override;

  // Network::ReadFilter
  Network::FilterStatus onData(Buffer::Instance& data, bool end_stream) override;
  Network::FilterStatus onNewConnection() override;
  void initializeReadFilterCallbacks(Network::ReadFilterCallbacks& callbacks) override {
    read_callbacks_ = &callbacks;
  }

  // Network::WriteFilter
  Network::FilterStatus onWrite(Buffer::Instance& data, bool end_stream) override;
  void initializeWriteFilterCallbacks(Network::WriteFilterCallbacks& callbacks) override {
    write_callbacks_ = &callbacks;
  }

  // SessionCallbacks
  void onRequestFrame(const cql::FrameHeader& header) override;
  void onResponseFrame(const cql::FrameHeader& header) override;
  void onUnsupportedVersion(cql::Direction direction, const cql::FrameHeader& header) override;
  void onStartupAccepted(uint8_t version) override;
  void onAuthResult(bool success) override;
  void onErrorResponse(const cql::FrameHeader& header, int32_t code) override;
  void onSegment(cql::Direction direction, uint32_t frames) override;
  void onLocalReply(const cql::FrameHeader& request, int32_t error_code) override;
  void onTopologyOutcome(const cql::FrameHeader& header,
                         const cql::topology::Outcome& outcome) override;
  void onStatementAnalyzed(const cql::FrameHeader& request,
                           const cql::analyzer::Analysis& analysis) override;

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
  // Tells the session which node tcp_proxy connected to, once that is known.
  void resolveUpstream();
  // Sends what the session wrote for the server to the filters after this one.
  void forwardRequests(bool end_stream);
  // Writes the local replies to the client if the server's stream is at a frame boundary.
  void sendLocalReplies();

  CqlFilterConfigSharedPtr config_;
  Session session_;
  Network::ReadFilterCallbacks* read_callbacks_{};
  Network::WriteFilterCallbacks* write_callbacks_{};
  bool connected_{false};
  bool upstream_resolved_{false};
  // Set when the session failed. The connection is being closed and nothing more is forwarded.
  bool failed_{false};
};

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
