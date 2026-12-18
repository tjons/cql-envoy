#pragma once

#include <chrono>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "envoy/access_log/access_log.h"
#include "envoy/common/platform.h"
#include "envoy/common/time.h"

#include "source/common/buffer/buffer_impl.h"
#include "source/common/formatter/substitution_formatter.h"
#include "source/common/network/utility.h"

#include "test/common/stats/stat_test_utility.h"
#include "test/mocks/network/mocks.h"
#include "test/mocks/upstream/host.h"
#include "test/test_common/environment.h"

#include "contrib/cql_proxy/filters/network/source/cql_access_log.h"
#include "contrib/cql_proxy/filters/network/source/cql_filter.h"
#include "contrib/cql_proxy/filters/network/source/cql_node_events.h"
#include "contrib/cql_proxy/filters/network/test/cql_test_utils.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

/**
 * A clock that moves only when a test says so.
 */
class FakeTimeSource : public TimeSource {
public:
  // TimeSource
  SystemTime systemTime() override { return system_; }
  MonotonicTime monotonicTime() override { return monotonic_; }

  void advance(std::chrono::microseconds by) {
    system_ += by;
    monotonic_ += by;
  }

private:
  SystemTime system_{std::chrono::seconds(1700000000)};
  MonotonicTime monotonic_{std::chrono::seconds(1000)};
};

/**
 * An access logger that keeps what it is asked to log, formatted with the filter's commands.
 */
class CapturingAccessLog : public AccessLog::Instance {
public:
  explicit CapturingAccessLog(const std::string& format) {
    std::vector<Formatter::CommandParserPtr> parsers;
    parsers.push_back(createCqlCommandParser());
    auto formatter = Formatter::FormatterImpl::create(format, false, parsers);
    EXPECT_TRUE(formatter.ok()) << formatter.status();
    if (formatter.ok()) {
      formatter_ = std::move(*formatter);
    }
  }

  // AccessLog::Instance
  void log(const AccessLog::LogContext& context,
           const StreamInfo::StreamInfo& stream_info) override {
    if (formatter_ != nullptr) {
      lines_.push_back(formatter_->format(context, stream_info));
    }
  }

  std::vector<std::string> lines_;

private:
  Formatter::FormatterPtr formatter_;
};

/**
 * What a test can set besides the session options: a per-request access log with this format,
 * and which requests it gets.
 */
struct HarnessOptions {
  SessionOptions session_;
  // Empty: no access log.
  std::string log_format_;
  bool log_errors_only_{false};
  std::chrono::microseconds log_min_duration_{0};
  uint32_t log_sample_one_in_{0};
  // The connections can be told about node changes, see FilterHarness::nodeChanges().
  bool node_events_{false};
  // Not empty: route by the address the client connected to, with this envoy.lb key.
  std::string lb_metadata_key_;
  bool reset_until_upstream_responds_{false};
};

/**
 * One hub for the test's one thread.
 */
class TestNodeEventSource : public NodeEventSource {
public:
  // NodeEventSource
  NodeEventHub* hub() override { return &hub_; }

  NodeEventHub hub_;
};

/**
 * A filter configuration with a stats store and a clock of its own. Several connections can
 * share one, as the connections of a filter chain do.
 */
class ConfigHolder {
public:
  explicit ConfigHolder(const SessionOptions& session_options = {})
      : ConfigHolder(HarnessOptions{session_options, "", false, std::chrono::microseconds(0), 0,
                                    false, "", false}) {}
  explicit ConfigHolder(const HarnessOptions& harness_options) {
    CqlFilterConfig::Options options;
    options.stat_prefix_ = "cql.test";
    options.session_ = harness_options.session_;
    if (!harness_options.log_format_.empty()) {
      log_ = std::make_shared<CapturingAccessLog>(harness_options.log_format_);
      options.access_logs_.push_back(log_);
      // As the factory does when loggers are configured.
      options.session_.capture_request_fields_ = true;
    }
    options.log_errors_only_ = harness_options.log_errors_only_;
    options.log_min_duration_ = harness_options.log_min_duration_;
    options.log_sample_one_in_ = harness_options.log_sample_one_in_;
    if (harness_options.node_events_) {
      options.node_events_ = node_events_;
    }
    options.lb_metadata_key_ = harness_options.lb_metadata_key_;
    options.reset_until_upstream_responds_ = harness_options.reset_until_upstream_responds_;
    config_ = std::make_shared<CqlFilterConfig>(options, *store_.rootScope(), time_);
  }

  void advanceTime(std::chrono::microseconds by) { time_.advance(by); }
  // The entries the access log has written so far.
  std::vector<std::string>& logLines() { return log_ != nullptr ? log_->lines_ : no_lines_; }
  // The values recorded in the histogram cql.test.<name>.
  std::vector<uint64_t> histogramValues(const std::string& name) {
    const std::string full_name = "cql.test." + name;
    if (!store_.histogramRecordedValues(full_name)) {
      return {};
    }
    return store_.histogramValues(full_name, false);
  }

  Stats::TestUtil::TestStore store_;
  FakeTimeSource time_;
  std::shared_ptr<TestNodeEventSource> node_events_{std::make_shared<TestNodeEventSource>()};
  std::shared_ptr<CapturingAccessLog> log_;
  CqlFilterConfigSharedPtr config_;

private:
  std::vector<std::string> no_lines_;
};

/**
 * A filter with mocked callbacks. The harness plays the parts of the connection and of tcp_proxy:
 * what the filter lets pass or injects toward the server ends in upstream_, what it lets pass or
 * injects toward the client in downstream_.
 */
class FilterHarness {
public:
  // `local_address` and `local_port`, if given, are the address of the listener the client
  // connected to.
  explicit FilterHarness(const SessionOptions& session_options = {},
                         const std::string& local_address = "", uint32_t local_port = 0)
      : own_config_(std::make_unique<ConfigHolder>(session_options)), config_(*own_config_) {
    initialize(own_config_->config_, local_address, local_port);
  }
  explicit FilterHarness(const HarnessOptions& harness_options,
                         const std::string& local_address = "", uint32_t local_port = 0)
      : own_config_(std::make_unique<ConfigHolder>(harness_options)), config_(*own_config_) {
    initialize(own_config_->config_, local_address, local_port);
  }
  // A connection of an existing configuration.
  explicit FilterHarness(ConfigHolder& shared) : config_(shared) {
    initialize(shared.config_, "", 0);
  }

  void advanceTime(std::chrono::microseconds by) { config_.advanceTime(by); }
  std::vector<std::string>& logLines() { return config_.logLines(); }
  // Nodes came, went, failed or recovered: every connection of the configuration whose client
  // has sent REGISTER is told, as the watcher of the cluster does on each worker.
  void nodeChanges(const std::vector<NodeChange>& changes) {
    config_.node_events_->hub_.deliver(changes);
  }
  // The value the filter set for the load balancer under envoy.lb; empty if none.
  std::string lbMetadata(const std::string& key) {
    const auto& fields = metadata_["envoy.lb"].fields();
    const auto it = fields.find(key);
    return it == fields.end() ? "" : it->second.string_value();
  }
  // The peer closes the connection.
  void closeConnection() {
    read_callbacks_.connection_.raiseEvent(Network::ConnectionEvent::RemoteClose);
  }
  // A field of the dynamic metadata the filter published for the connection; empty or 0 if it
  // is not there.
  std::string metadataString(const std::string& key) {
    const auto& fields = metadata_["envoy.filters.network.cql_proxy"].fields();
    const auto it = fields.find(key);
    return it == fields.end() ? "" : it->second.string_value();
  }
  double metadataNumber(const std::string& key) {
    const auto& fields = metadata_["envoy.filters.network.cql_proxy"].fields();
    const auto it = fields.find(key);
    return it == fields.end() ? 0 : it->second.number_value();
  }

  // The upstream host tcp_proxy connected this connection to.
  void setUpstreamHost(const std::string& address, uint32_t port) {
    auto host = std::make_shared<testing::NiceMock<Upstream::MockHostDescription>>();
    ON_CALL(*host, address())
        .WillByDefault(testing::Return(
            Network::Utility::parseInternetAddressNoThrow(address, static_cast<uint16_t>(port))));
    read_callbacks_.host_ = host;
  }

  Network::FilterStatus fromClient(Buffer::Instance& data, bool end_stream = false) {
    const Network::FilterStatus status = filter_->onData(data, end_stream);
    if (status == Network::FilterStatus::Continue) {
      // tcp_proxy takes everything it is given.
      upstream_.append(data.toString());
      data.drain(data.length());
      continued_++;
    } else {
      // A filter that stops the iteration must not leave bytes behind: the connection would
      // show them to it again.
      EXPECT_EQ(0, data.length());
      stopped_++;
    }
    return status;
  }

  Network::FilterStatus fromClient(const std::string& bytes, bool end_stream = false) {
    Buffer::OwnedImpl data(bytes);
    return fromClient(data, end_stream);
  }

  Network::FilterStatus fromServer(Buffer::Instance& data, bool end_stream = false) {
    const Network::FilterStatus status = filter_->onWrite(data, end_stream);
    if (status == Network::FilterStatus::Continue) {
      downstream_.append(data.toString());
      data.drain(data.length());
      continued_++;
    } else {
      // tcp_proxy asserts this after writing to the downstream connection.
      EXPECT_EQ(0, data.length());
      stopped_++;
    }
    return status;
  }

  Network::FilterStatus fromServer(const std::string& bytes, bool end_stream = false) {
    Buffer::OwnedImpl data(bytes);
    return fromServer(data, end_stream);
  }

  void replay(const std::vector<ReplayUnit>& units) {
    for (const ReplayUnit& unit : units) {
      if (unit.request_) {
        fromClient(unit.bytes_);
      } else {
        fromServer(unit.bytes_);
      }
    }
  }

  // Sends the bytes split into pieces of `size`.
  void clientInPieces(const std::string& bytes, size_t size) {
    for (size_t pos = 0; pos < bytes.size(); pos += size) {
      fromClient(bytes.substr(pos, size));
    }
  }
  void serverInPieces(const std::string& bytes, size_t size) {
    for (size_t pos = 0; pos < bytes.size(); pos += size) {
      fromServer(bytes.substr(pos, size));
    }
  }

  const CqlProxyStats& stats() const { return filter_->stats(); }
  const ConnectionState& state() const { return filter_->connectionState(); }
  const Session& session() const { return filter_->session(); }
  // Ends the connection, as the connection's destruction does.
  void destroyFilter() { filter_.reset(); }

  std::unique_ptr<ConfigHolder> own_config_;
  ConfigHolder& config_;
  testing::NiceMock<Network::MockReadFilterCallbacks> read_callbacks_;
  testing::NiceMock<Network::MockWriteFilterCallbacks> write_callbacks_;
  std::unique_ptr<CqlFilter> filter_;
  std::string upstream_;
  std::string downstream_;
  bool upstream_end_stream_{false};
  uint64_t continued_{0};
  uint64_t stopped_{0};
  // How often the filter closed the connection, and the reason it gave.
  uint64_t closes_{0};
  std::string termination_details_;
  // What the filter set the client's socket to, in order: true for "close with a reset"
  // (SO_LINGER on with a timeout of 0), false for an orderly close.
  std::vector<bool>& resetOnClose() { return reset_on_close_; }
  // Whether the filter's last close of the connection asked for a reset.
  bool closedWithReset() const {
    return last_close_type_ == Network::ConnectionCloseType::AbortReset;
  }
  std::vector<bool> reset_on_close_;
  Network::ConnectionCloseType last_close_type_{Network::ConnectionCloseType::FlushWrite};
  // What the filter answered to the new connection.
  Network::FilterStatus new_connection_status_{Network::FilterStatus::Continue};
  std::map<std::string, Protobuf::Struct> metadata_;

private:
  void initialize(const CqlFilterConfigSharedPtr& config, const std::string& local_address,
                  uint32_t local_port) {
    if (!local_address.empty()) {
      read_callbacks_.connection_.stream_info_.downstream_connection_info_provider_
          ->setLocalAddress(Network::Utility::parseInternetAddressNoThrow(
              local_address, static_cast<uint16_t>(local_port)));
    }
    filter_ = std::make_unique<CqlFilter>(config);
    filter_->initializeReadFilterCallbacks(read_callbacks_);
    filter_->initializeWriteFilterCallbacks(write_callbacks_);
    ON_CALL(read_callbacks_, injectReadDataToFilterChain(testing::_, testing::_))
        .WillByDefault(testing::Invoke([this](Buffer::Instance& data, bool end_stream) {
          upstream_.append(data.toString());
          data.drain(data.length());
          upstream_end_stream_ = upstream_end_stream_ || end_stream;
        }));
    ON_CALL(write_callbacks_, injectWriteDataToFilterChain(testing::_, testing::_))
        .WillByDefault(testing::Invoke([this](Buffer::Instance& data, bool) {
          downstream_.append(data.toString());
          data.drain(data.length());
        }));
    // Closing raises the close event, as a real connection does.
    ON_CALL(read_callbacks_.connection_, close(testing::_))
        .WillByDefault(testing::Invoke([this](Network::ConnectionCloseType type) {
          closes_++;
          last_close_type_ = type;
          read_callbacks_.connection_.raiseEvent(Network::ConnectionEvent::LocalClose);
        }));
    ON_CALL(read_callbacks_.connection_, setSocketOption(testing::_, testing::_))
        .WillByDefault(
            testing::Invoke([this](Network::SocketOptionName, absl::Span<uint8_t> value) {
              struct linger linger;
              EXPECT_EQ(sizeof(linger), value.size());
              memcpy(&linger, value.data(), sizeof(linger)); // NOLINT(safe-memcpy)
              reset_on_close_.push_back(linger.l_onoff != 0 && linger.l_linger == 0);
              return true;
            }));
    ON_CALL(read_callbacks_.connection_.stream_info_, setDynamicMetadata(testing::_, testing::_))
        .WillByDefault(
            testing::Invoke([this](const std::string& name, const Protobuf::Struct& value) {
              metadata_[name] = value;
            }));
    ON_CALL(read_callbacks_.connection_.stream_info_, setConnectionTerminationDetails(testing::_))
        .WillByDefault(testing::Invoke(
            [this](absl::string_view details) { termination_details_ = std::string(details); }));
    new_connection_status_ = filter_->onNewConnection();
    if (config->lbMetadataKey().empty()) {
      EXPECT_EQ(Network::FilterStatus::Continue, new_connection_status_);
    }
  }
};

// The bytes of a file below test/fixtures, for example "gocql-v4/conn05.request.bin".
inline std::string readFixture(const std::string& name) {
  return TestEnvironment::readFileToStringForTest(
      TestEnvironment::runfilesPath("contrib/cql_proxy/filters/network/test/fixtures/" + name));
}

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
