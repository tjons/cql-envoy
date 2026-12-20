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

// The experiment of PLAN.md section 3 (cql-envoy repository): with tcp_proxy owning the upstream
// connection, can the filter in front of it
//   - withhold one request, so that the server never sees it,
//   - answer it with an ERROR frame on the same stream that it builds itself,
//   - and leave the connection open, with the requests before and after it served as usual?
// postgres_proxy also injects a reply it builds itself, but then closes the connection.
//
// The filter support is the development switch experimental.reject_query_substring: a QUERY
// whose statement contains the string is answered with Unauthorized.

constexpr uint8_t OpError = 0x00;
constexpr uint8_t OpStartup = 0x01;
constexpr uint8_t OpReady = 0x02;
constexpr uint8_t OpQuery = 0x07;
constexpr uint8_t OpResult = 0x08;
constexpr int32_t Unauthorized = 0x2100;

const char RejectMessage[] =
    "cql_proxy: the statement is not allowed (experimental.reject_query_substring)";

// IP version and CQL protocol version.
using Params = std::tuple<Network::Address::IpVersion, uint32_t>;

class CqlRejectIntegrationTest : public testing::TestWithParam<Params>,
                                 public CqlIntegrationTestBase {
public:
  CqlRejectIntegrationTest() : CqlIntegrationTestBase(std::get<0>(GetParam())) {}

  static std::string testName(const testing::TestParamInfo<Params>& info) {
    return absl::StrCat(TestUtility::ipVersionToString(std::get<0>(info.param)), "_v",
                        std::get<1>(info.param));
  }

  void SetUp() override {
    initializeFilter(R"EOF(
  experimental:
    reject_query_substring: forbidden
)EOF");
  }

  uint8_t version() const { return static_cast<uint8_t>(std::get<1>(GetParam())); }

  // After the handshake a v5 connection carries segments.
  std::string wrap(const std::vector<std::string>& frames) const {
    if (version() >= 5) {
      return segment(frames);
    }
    std::string out;
    for (const std::string& frame : frames) {
      out += frame;
    }
    return out;
  }

  std::string query(int16_t stream, const std::string& statement) const {
    return legacyFrame(version(), false, stream, OpQuery, queryBody(version(), statement));
  }
  std::string result(int16_t stream) const {
    return legacyFrame(version(), true, stream, OpResult, voidResultBody());
  }
  // The ERROR the filter is expected to build for a rejected request.
  std::string rejection(int16_t stream) const {
    return wrap({legacyFrame(version(), true, stream, OpError,
                             errorBody(version(), Unauthorized, RejectMessage))});
  }

  void connectAndHandshake() {
    connect();
    roundTrip(legacyFrame(version(), false, 0, OpStartup, startupBody()),
              legacyFrame(version(), true, 0, OpReady, ""));
  }

  void expectHealthy() {
    EXPECT_TRUE(tcp_client_->connected());
    EXPECT_EQ(0, counterValue("cql.cql_stats.decoder_error"));
    EXPECT_EQ(1, counterValue("cql.cql_stats.cx_total"));
  }
};

INSTANTIATE_TEST_SUITE_P(
    IpVersionsAndProtocols, CqlRejectIntegrationTest,
    testing::Combine(testing::ValuesIn(TestEnvironment::getIpVersionsForTest()),
                     testing::Values(uint32_t{4}, uint32_t{5})),
    CqlRejectIntegrationTest::testName);

// The basic case. Nothing from the server is in flight when the request is rejected.
TEST_P(CqlRejectIntegrationTest, RejectedRequestIsAnsweredLocally) {
  connectAndHandshake();
  roundTrip(wrap({query(1, "SELECT * FROM ks.allowed")}), wrap({result(1)}));

  // The rejected request: the client gets the filter's error on stream 2.
  clientSends(wrap({query(2, "SELECT * FROM ks.forbidden")}));
  clientReceives(rejection(2));
  test_server_->waitForCounter("cql.cql_stats.local_reply_total", Eq(1));

  // The next request round-trips on the same connections. serverReceives() checks the exact
  // bytes the server has received since the start, so it also shows that the rejected request
  // never arrived there.
  roundTrip(wrap({query(3, "SELECT * FROM ks.allowed")}), wrap({result(3)}));
  // The stream id of the rejected request is free again.
  roundTrip(wrap({query(2, "SELECT * FROM ks.allowed")}), wrap({result(2)}));

  expectHealthy();
  EXPECT_EQ(1, counterValue("cql.cql_stats.local_reply_total"));
  EXPECT_EQ(4, counterValue("cql.cql_stats.request_query"));
  // READY and three results came from the server; the filter's own error is not counted.
  EXPECT_EQ(4, counterValue("cql.cql_stats.response_total"));
  EXPECT_EQ(0, counterValue("cql.cql_stats.response_error"));
  disconnect();
}

// The rejected request sits between two others in one write (v5: in one segment). The server
// gets the two others, as one well-formed write (v5: one segment with a valid CRC).
TEST_P(CqlRejectIntegrationTest, RejectedRequestBetweenPipelinedRequests) {
  connectAndHandshake();
  clientSends(wrap({query(1, "SELECT * FROM ks.allowed"), query(2, "SELECT * FROM ks.forbidden"),
                    query(3, "SELECT * FROM ks.allowed")}));
  serverReceives(
      wrap({query(1, "SELECT * FROM ks.allowed"), query(3, "SELECT * FROM ks.allowed")}));
  clientReceives(rejection(2));
  // The server answers out of order.
  serverSends(wrap({result(3), result(1)}));
  clientReceives(wrap({result(3), result(1)}));

  expectHealthy();
  EXPECT_EQ(1, counterValue("cql.cql_stats.local_reply_total"));
  disconnect();
}

// Ordering against a response in flight. Half of a response frame (v5: of a segment) has
// already been written to the client when the request is rejected. The filter's error must not
// land in the middle of it: it has to follow the rest of the response.
TEST_P(CqlRejectIntegrationTest, LocalReplyDoesNotInterleaveWithAResponseInFlight) {
  connectAndHandshake();
  clientSends(wrap({query(1, "SELECT * FROM ks.allowed")}));
  serverReceives(wrap({query(1, "SELECT * FROM ks.allowed")}));

  const std::string response = wrap({result(1)});
  ASSERT_GT(response.size(), 5);
  serverSends(response.substr(0, 5));
  clientReceives(response.substr(0, 5));

  clientSends(wrap({query(2, "SELECT * FROM ks.forbidden")}));
  test_server_->waitForCounter("cql.cql_stats.local_reply_total", Eq(1));
  // The error is held back.
  EXPECT_TRUE(downstream_expected_ == tcp_client_->data());

  serverSends(response.substr(5));
  clientReceives(response.substr(5) + rejection(2));

  roundTrip(wrap({query(3, "SELECT * FROM ks.allowed")}), wrap({result(3)}));
  expectHealthy();
  disconnect();
}

// The same with a response that spans several buffers and, in v5, several segments, while
// requests keep being rejected. Every error has to wait for the end of the large frame.
TEST_P(CqlRejectIntegrationTest, LocalRepliesWaitForALargeResponse) {
  connectAndHandshake();
  clientSends(wrap({query(1, "SELECT * FROM ks.allowed")}));
  serverReceives(wrap({query(1, "SELECT * FROM ks.allowed")}));

  const std::string body = voidResultBody() + std::string(400000, 'r');
  const std::string response = version() >= 5 ? segmentedFrame(5, true, 1, OpResult, body)
                                              : legacyFrame(version(), true, 1, OpResult, body);
  const size_t half = response.size() / 2;
  serverSends(response.substr(0, half));
  clientReceives(response.substr(0, half));

  clientSends(wrap({query(2, "SELECT * FROM ks.forbidden")}));
  clientSends(wrap({query(3, "SELECT * FROM ks.forbidden")}));
  test_server_->waitForCounter("cql.cql_stats.local_reply_total", Eq(2));

  serverSends(response.substr(half));
  clientReceives(response.substr(half) + rejection(2) + rejection(3));

  roundTrip(wrap({query(4, "SELECT * FROM ks.allowed")}), wrap({result(4)}));
  expectHealthy();
  disconnect();
}

// Many rejected requests in a row with nothing from the server in between: the errors are
// written to the client by the read path alone, in order.
TEST_P(CqlRejectIntegrationTest, ManyRejectedRequests) {
  connectAndHandshake();
  std::string requests;
  std::string errors;
  for (int16_t stream = 1; stream <= 200; stream++) {
    requests += wrap({query(stream, "SELECT * FROM ks.forbidden")});
    errors += rejection(stream);
  }
  clientSends(requests);
  clientReceives(errors);
  roundTrip(wrap({query(201, "SELECT * FROM ks.allowed")}), wrap({result(201)}));
  expectHealthy();
  EXPECT_EQ(200, counterValue("cql.cql_stats.local_reply_total"));
  disconnect();
}

} // namespace
} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
