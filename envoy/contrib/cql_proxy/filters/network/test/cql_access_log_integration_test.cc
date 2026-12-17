#include <string>
#include <vector>

#include "test/test_common/environment.h"
#include "test/test_common/network_utility.h"
#include "test/test_common/utility.h"

#include "contrib/cql_proxy/filters/network/test/cql_integration.h"
#include "contrib/cql_proxy/filters/network/test/cql_test_utils.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"

using testing::HasSubstr;
using testing::StartsWith;

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {
namespace {

// One access log entry per CQL request, written by Envoy's file access logger with a format
// that mixes the filter's commands with Envoy's own.

constexpr uint8_t OpError = 0x00;
constexpr uint8_t OpStartup = 0x01;
constexpr uint8_t OpAuthenticate = 0x03;
constexpr uint8_t OpQuery = 0x07;
constexpr uint8_t OpResult = 0x08;
constexpr uint8_t OpRegister = 0x0B;
constexpr uint8_t OpEvent = 0x0C;
constexpr uint8_t OpReady = 0x02;
constexpr uint8_t OpAuthResponse = 0x0F;
constexpr uint8_t OpAuthSuccess = 0x10;

class CqlAccessLogIntegrationTest : public testing::TestWithParam<Network::Address::IpVersion>,
                                    public CqlIntegrationTestBase {
public:
  CqlAccessLogIntegrationTest()
      : CqlIntegrationTestBase(GetParam()),
        log_path_(TestEnvironment::temporaryPath(TestUtility::uniqueFilename())) {}

  void SetUp() override {
    initializeFilter(absl::StrCat(R"EOF(
  access_log:
  - name: envoy.access_loggers.file
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
      path: ")EOF",
                                  log_path_, R"EOF("
      log_format:
        text_format_source:
          inline_string: "%CQL_OPCODE% stream=%CQL_STREAM% v%CQL_PROTOCOL_VERSION% role=%CQL_ROLE% ks=%CQL_KEYSPACE% cl=%CQL_CONSISTENCY% outcome=%CQL_OUTCOME% result=%CQL_RESULT_KIND% error=%CQL_ERROR_NAME% bytes=%CQL_REQUEST_BYTES%/%CQL_RESPONSE_BYTES% us=%CQL_DURATION% driver=%CQL_DRIVER_NAME% upstream=%UPSTREAM_HOST% client=%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%\n"
)EOF"));
  }

  // After the handshake a v5 connection carries segments.
  static std::string wrap(uint8_t version, const std::vector<std::string>& frames) {
    if (version >= 5) {
      return segment(frames);
    }
    std::string out;
    for (const std::string& frame : frames) {
      out += frame;
    }
    return out;
  }

  const std::string log_path_;
};

INSTANTIATE_TEST_SUITE_P(IpVersions, CqlAccessLogIntegrationTest,
                         testing::ValuesIn(TestEnvironment::getIpVersionsForTest()),
                         TestUtility::ipTestParamsToString);

TEST_P(CqlAccessLogIntegrationTest, OneEntryPerRequest) {
  const std::string loopback = Network::Test::getLoopbackAddressString(GetParam());
  uint32_t expected_entries = 0;
  for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
    SCOPED_TRACE(static_cast<int>(version));
    const std::string v = std::to_string(version);
    upstream_expected_.clear();
    downstream_expected_.clear();
    connect();
    // Handshake with authentication.
    roundTrip(legacyFrame(version, false, 0, OpStartup, startupBody("A driver")),
              legacyFrame(version, true, 0, OpAuthenticate, std::string("\0\x01x", 3)));
    roundTrip(
        wrap(version,
             {legacyFrame(version, false, 1, OpAuthResponse, authResponseBody("alice", "secret"))}),
        wrap(version, {legacyFrame(version, true, 1, OpAuthSuccess, std::string(4, '\xff'))}));
    // USE, a query that fails, REGISTER and an event.
    roundTrip(
        wrap(version, {legacyFrame(version, false, 2, OpQuery, queryBody(version, "USE ks1"))}),
        wrap(version, {legacyFrame(version, true, 2, OpResult, setKeyspaceBody("ks1"))}));
    roundTrip(
        wrap(version, {legacyFrame(version, false, 3, OpQuery, queryBody(version, "SELEKT"))}),
        wrap(version,
             {legacyFrame(version, true, 3, OpError, errorBody(version, 0x2000, "syntax error"))}));
    roundTrip(wrap(version, {legacyFrame(version, false, 4, OpRegister, registerBody())}),
              wrap(version, {legacyFrame(version, true, 4, OpReady, "")}));
    const std::string event =
        wrap(version, {legacyFrame(version, true, -1, OpEvent, schemaEventBody("ks2"))});
    serverSends(event);
    clientReceives(event);
    // A request that is still in flight when the client goes away.
    const std::string unanswered =
        wrap(version, {legacyFrame(version, false, 5, OpQuery, queryBody(version, "SELECT 1"))});
    clientSends(unanswered);
    serverReceives(unanswered);
    disconnect();

    expected_entries += 7;
    const std::vector<std::string> entries =
        waitForAccessLogEntries(log_path_, nullptr, expected_entries);
    ASSERT_EQ(expected_entries, entries.size());
    const size_t first = expected_entries - 7;
    const std::string tail =
        " driver=A driver upstream=" + Network::Test::getLoopbackAddressUrlString(GetParam());
    EXPECT_THAT(entries[first], StartsWith("STARTUP stream=0 v" + v +
                                           " role=- ks=- cl=- outcome=response result=- error=- "));
    EXPECT_THAT(entries[first + 1],
                StartsWith("AUTH_RESPONSE stream=1 v" + v + " role=alice ks=- cl=- "));
    EXPECT_THAT(entries[first + 1], testing::Not(HasSubstr("secret")));
    EXPECT_THAT(entries[first + 2],
                StartsWith("QUERY stream=2 v" + v +
                           " role=alice ks=ks1 cl=ONE outcome=response result=Set_keyspace "
                           "error=- "));
    EXPECT_THAT(entries[first + 3],
                StartsWith("QUERY stream=3 v" + v +
                           " role=alice ks=ks1 cl=ONE outcome=response result=- "
                           "error=Syntax_error "));
    EXPECT_THAT(entries[first + 4], StartsWith("REGISTER stream=4 v" + v));
    EXPECT_THAT(entries[first + 5],
                StartsWith("EVENT stream=-1 v" + v +
                           " role=alice ks=ks1 cl=- outcome=event result=- error=- bytes=-/"));
    EXPECT_THAT(entries[first + 6],
                StartsWith("QUERY stream=5 v" + v +
                           " role=alice ks=ks1 cl=ONE outcome=connection_closed result=- "
                           "error=- "));
    EXPECT_THAT(entries[first + 6], HasSubstr(" us=- "));
    for (size_t i = first; i < first + 7; i++) {
      // Envoy's own commands describe the connection: the upstream host tcp_proxy picked and
      // the client's address.
      EXPECT_THAT(entries[i], HasSubstr(tail));
      EXPECT_THAT(entries[i], HasSubstr(" client=" + loopback));
      if (i < first + 5) {
        EXPECT_THAT(entries[i], testing::Not(HasSubstr(" us=- ")));
      }
    }
  }
  EXPECT_EQ(2, counterValue("cql.cql_stats.request_unanswered"));
  EXPECT_EQ(0, counterValue("cql.cql_stats.request_untracked"));
  EXPECT_EQ(0, counterValue("cql.cql_stats.response_unmatched"));
}

} // namespace
} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
