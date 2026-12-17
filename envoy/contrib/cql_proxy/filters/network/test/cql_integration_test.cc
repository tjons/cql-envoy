#include <string>
#include <tuple>
#include <vector>

#include "test/test_common/environment.h"
#include "test/test_common/utility.h"

#include "contrib/cql_proxy/filters/network/test/cql_integration.h"
#include "contrib/cql_proxy/filters/network/test/cql_test_utils.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"

using testing::Eq;

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {
namespace {

constexpr uint8_t OpError = 0x00;
constexpr uint8_t OpStartup = 0x01;
constexpr uint8_t OpAuthenticate = 0x03;
constexpr uint8_t OpQuery = 0x07;
constexpr uint8_t OpResult = 0x08;
constexpr uint8_t OpAuthResponse = 0x0F;
constexpr uint8_t OpAuthSuccess = 0x10;

std::string authenticateBody() {
  const std::string name = "org.apache.cassandra.auth.PasswordAuthenticator";
  std::string body;
  body.push_back(static_cast<char>(name.size() >> 8));
  body.push_back(static_cast<char>(name.size()));
  return body + name;
}

// Each test runs twice: with the filter only observing (the buffers pass through tcp_proxy
// untouched) and with the filter owning both directions (it drains the buffers, writes the
// streams again and injects them). The bytes on both sides must be the same either way.
using Params = std::tuple<Network::Address::IpVersion, bool>;

class CqlIntegrationTest : public testing::TestWithParam<Params>, public CqlIntegrationTestBase {
public:
  CqlIntegrationTest() : CqlIntegrationTestBase(std::get<0>(GetParam())) {}

  static std::string testName(const testing::TestParamInfo<Params>& info) {
    return absl::StrCat(TestUtility::ipVersionToString(std::get<0>(info.param)), "_",
                        std::get<1>(info.param) ? "Rebuild" : "Observe");
  }

  void SetUp() override {
    initializeFilter(std::get<1>(GetParam()) ? R"EOF(
  experimental:
    rebuild_requests: true
    rebuild_responses: true
)EOF"
                                             : "");
  }
};

INSTANTIATE_TEST_SUITE_P(
    IpVersionsAndModes, CqlIntegrationTest,
    testing::Combine(testing::ValuesIn(TestEnvironment::getIpVersionsForTest()), testing::Bool()),
    CqlIntegrationTest::testName);

// A protocol v4 exchange: handshake with authentication, USE, a query that fails.
TEST_P(CqlIntegrationTest, ProtocolV4) {
  connect();
  roundTrip(legacyFrame(4, false, 0, OpStartup, startupBody()),
            legacyFrame(4, true, 0, OpAuthenticate, authenticateBody()));
  roundTrip(legacyFrame(4, false, 1, OpAuthResponse, authResponseBody("alice", "secret")),
            legacyFrame(4, true, 1, OpAuthSuccess, std::string(4, '\xff')));
  roundTrip(legacyFrame(4, false, 2, OpQuery, queryBody(4, "USE ks1")),
            legacyFrame(4, true, 2, OpResult, setKeyspaceBody("ks1")));
  // Two requests in one write, answered in one write, out of order.
  roundTrip(legacyFrame(4, false, 3, OpQuery, queryBody(4, "SELECT * FROM t1")) +
                legacyFrame(4, false, 4, OpQuery, queryBody(4, "SELEKT")),
            legacyFrame(4, true, 4, OpError, errorBody(4, 0x2000, "syntax error")) +
                legacyFrame(4, true, 3, OpResult, voidResultBody()));

  test_server_->waitForCounter("cql.cql_stats.response_total", Eq(5));
  EXPECT_EQ(5, counterValue("cql.cql_stats.request_total"));
  EXPECT_EQ(1, counterValue("cql.cql_stats.cx_total"));
  EXPECT_EQ(1, counterValue("cql.cql_stats.protocol_v4"));
  EXPECT_EQ(1, counterValue("cql.cql_stats.auth_success"));
  EXPECT_EQ(3, counterValue("cql.cql_stats.request_query"));
  EXPECT_EQ(1, counterValue("cql.cql_stats.error_syntax"));
  EXPECT_EQ(0, counterValue("cql.cql_stats.decoder_error"));
  EXPECT_EQ(0, counterValue("cql.cql_stats.local_reply_total"));
  disconnect();
}

// A protocol v5 exchange: the handshake in plain frames, then segments in both directions.
TEST_P(CqlIntegrationTest, ProtocolV5) {
  connect();
  roundTrip(legacyFrame(5, false, 0, OpStartup, startupBody()),
            legacyFrame(5, true, 0, OpAuthenticate, authenticateBody()));
  roundTrip(
      segment({legacyFrame(5, false, 1, OpAuthResponse, authResponseBody("alice", "secret"))}),
      segment({legacyFrame(5, true, 1, OpAuthSuccess, std::string(4, '\xff'))}));
  // Two frames in one segment each way.
  roundTrip(segment({legacyFrame(5, false, 2, OpQuery, queryBody(5, "USE ks1")),
                     legacyFrame(5, false, 3, OpQuery, queryBody(5, "SELECT * FROM t1"))}),
            segment({legacyFrame(5, true, 2, OpResult, setKeyspaceBody("ks1")),
                     legacyFrame(5, true, 3, OpResult, voidResultBody())}));
  // A frame larger than a segment, in each direction.
  roundTrip(segmentedFrame(5, false, 4, OpQuery, queryBody(5, std::string(200000, 'q'))),
            segmentedFrame(5, true, 4, OpResult, voidResultBody() + std::string(300000, 'r')));

  test_server_->waitForCounter("cql.cql_stats.response_total", Eq(5));
  EXPECT_EQ(5, counterValue("cql.cql_stats.request_total"));
  EXPECT_EQ(1, counterValue("cql.cql_stats.protocol_v5"));
  EXPECT_EQ(1, counterValue("cql.cql_stats.auth_success"));
  // AUTH_RESPONSE, the two queries, and two segments for the large query.
  EXPECT_EQ(4, counterValue("cql.cql_stats.request_segments"));
  // AUTH_SUCCESS, the two results, and three segments for the large result.
  EXPECT_EQ(5, counterValue("cql.cql_stats.response_segments"));
  EXPECT_EQ(0, counterValue("cql.cql_stats.decoder_error"));
  disconnect();
}

// Captured driver connections, one frame or segment at a time.
TEST_P(CqlIntegrationTest, CapturedConnections) {
  for (const char* name : {"gocql-v4/conn05", "gocql-v5/conn06", "java-negotiate/conn02"}) {
    SCOPED_TRACE(name);
    const std::string base = TestEnvironment::runfilesPath(
        std::string("contrib/cql_proxy/filters/network/test/fixtures/") + name);
    CapturedConnection capture;
    ASSERT_TRUE(capture.load(TestEnvironment::readFileToStringForTest(base + ".request.bin"),
                             TestEnvironment::readFileToStringForTest(base + ".response.bin")))
        << capture.error();
    upstream_expected_.clear();
    downstream_expected_.clear();
    connect();
    for (const ReplayUnit& unit : capture.lockstep()) {
      if (unit.request_) {
        clientSends(unit.bytes_);
        serverReceives(unit.bytes_);
      } else {
        serverSends(unit.bytes_);
        clientReceives(unit.bytes_);
      }
    }
    EXPECT_TRUE(capture.request() == upstream_expected_);
    EXPECT_TRUE(capture.response() == downstream_expected_);
    disconnect();
  }
  EXPECT_EQ(3, counterValue("cql.cql_stats.cx_total"));
  EXPECT_EQ(0, counterValue("cql.cql_stats.decoder_error"));
  EXPECT_EQ(1, counterValue("cql.cql_stats.protocol_v4"));
  EXPECT_EQ(2, counterValue("cql.cql_stats.protocol_v5"));
}

// A stream that is not CQL closes the client's connection, and with it the upstream one.
TEST_P(CqlIntegrationTest, DecodeErrorClosesBothConnections) {
  connect();
  clientSends("GET / HTTP/1.1\r\n\r\n");
  tcp_client_->waitForDisconnect();
  ASSERT_TRUE(fake_upstream_connection_->waitForDisconnect());
  test_server_->waitForCounter("cql.cql_stats.decoder_error_request", Eq(1));
}

} // namespace
} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
