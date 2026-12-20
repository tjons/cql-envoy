#pragma once

#include <string>

#include "test/integration/fake_upstream.h"
#include "test/integration/integration.h"
#include "test/integration/utility.h"

#include "absl/strings/str_cat.h"
#include "gtest/gtest.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

/**
 * Envoy with one listener whose filter chain is cql_proxy followed by tcp_proxy, a raw TCP
 * client in the role of the driver and a fake upstream in the role of the Cassandra node.
 */
class CqlIntegrationTestBase : public BaseIntegrationTest {
public:
  explicit CqlIntegrationTestBase(Network::Address::IpVersion version)
      : BaseIntegrationTest(version, ConfigHelper::tcpProxyConfig()) {
    skip_tag_extraction_rule_check_ = true;
  }

  // `extra_config` is appended to the filter's configuration; indent it by two spaces.
  void initializeFilter(const std::string& extra_config) {
    // addNetworkFilter() puts the filter in front of tcp_proxy.
    config_helper_.addNetworkFilter(absl::StrCat(R"EOF(
name: envoy.filters.network.cql_proxy
typed_config:
  "@type": type.googleapis.com/envoy.extensions.filters.network.cql_proxy.v3alpha.CqlProxy
  stat_prefix: cql_stats
)EOF",
                                                 extra_config));
    BaseIntegrationTest::initialize();
  }

  void connect() {
    tcp_client_ = makeTcpConnection(lookupPort("listener_0"));
    ASSERT_TRUE(fake_upstreams_[0]->waitForRawConnection(fake_upstream_connection_));
  }

  void disconnect() {
    tcp_client_->close();
    ASSERT_TRUE(fake_upstream_connection_->waitForDisconnect());
  }

  void clientSends(const std::string& bytes) { ASSERT_TRUE(tcp_client_->write(bytes)); }
  void serverSends(const std::string& bytes) {
    ASSERT_TRUE(fake_upstream_connection_->write(bytes));
  }

  // Waits until the server has received `bytes` after everything expected before, and nothing
  // else.
  void serverReceives(const std::string& bytes) {
    upstream_expected_ += bytes;
    std::string received;
    ASSERT_TRUE(fake_upstream_connection_->waitForData(upstream_expected_.size(), &received));
    EXPECT_TRUE(upstream_expected_ == received) << "the server received other bytes";
  }

  // Waits until the client has received `bytes` after everything expected before.
  void clientReceives(const std::string& bytes) {
    downstream_expected_ += bytes;
    ASSERT_TRUE(tcp_client_->waitForData(downstream_expected_.size()));
    EXPECT_TRUE(downstream_expected_ == tcp_client_->data()) << "the client received other bytes";
  }

  // A round trip that the filter must not change in either direction.
  void roundTrip(const std::string& request, const std::string& response) {
    clientSends(request);
    serverReceives(request);
    serverSends(response);
    clientReceives(response);
  }

  uint64_t counterValue(const std::string& name) {
    Stats::CounterSharedPtr counter = test_server_->counter(name);
    return counter == nullptr ? 0 : counter->value();
  }

  IntegrationTcpClientPtr tcp_client_;
  FakeRawConnectionPtr fake_upstream_connection_;
  std::string upstream_expected_;
  std::string downstream_expected_;
};

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
