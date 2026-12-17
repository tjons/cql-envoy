#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "source/common/buffer/buffer_impl.h"
#include "source/common/network/utility.h"
#include "source/common/stats/isolated_store_impl.h"

#include "test/mocks/network/mocks.h"
#include "test/mocks/upstream/host.h"
#include "test/test_common/environment.h"

#include "contrib/cql_proxy/filters/network/source/cql_filter.h"
#include "contrib/cql_proxy/filters/network/test/cql_test_utils.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

/**
 * A filter configuration with a stats store of its own. Several connections can share one, as
 * the connections of a filter chain do.
 */
class ConfigHolder {
public:
  explicit ConfigHolder(const SessionOptions& session_options = {}) {
    CqlFilterConfig::Options options;
    options.stat_prefix_ = "cql.test";
    options.session_ = session_options;
    config_ = std::make_shared<CqlFilterConfig>(options, *store_.rootScope());
  }

  Stats::IsolatedStoreImpl store_;
  CqlFilterConfigSharedPtr config_;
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
      : own_config_(std::make_unique<ConfigHolder>(session_options)) {
    initialize(own_config_->config_, local_address, local_port);
  }
  // A connection of an existing configuration.
  explicit FilterHarness(ConfigHolder& shared) { initialize(shared.config_, "", 0); }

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
    ON_CALL(read_callbacks_.connection_, close(testing::_))
        .WillByDefault(testing::Invoke([this](Network::ConnectionCloseType) { closes_++; }));
    ON_CALL(read_callbacks_.connection_.stream_info_, setConnectionTerminationDetails(testing::_))
        .WillByDefault(testing::Invoke(
            [this](absl::string_view details) { termination_details_ = std::string(details); }));
    EXPECT_EQ(Network::FilterStatus::Continue, filter_->onNewConnection());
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
