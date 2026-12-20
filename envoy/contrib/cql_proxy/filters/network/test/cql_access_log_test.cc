#include <chrono>
#include <string>
#include <vector>

#include "source/common/formatter/substitution_format_string.h"
#include "source/common/formatter/substitution_formatter.h"

#include "test/mocks/stream_info/mocks.h"
#include "test/test_common/utility.h"

#include "contrib/cql_proxy/filters/network/source/cql_access_log.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"

using testing::NiceMock;

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {
namespace {

// The %CQL_...% commands inside Envoy's own formatters. What each command prints for each kind
// of request is covered by cql_requests_test.cc.

const char* const Commands[] = {
    "CQL_OPCODE",         "CQL_STREAM",          "CQL_PROTOCOL_VERSION",
    "CQL_ROLE",           "CQL_KEYSPACE",        "CQL_CONSISTENCY",
    "CQL_OUTCOME",        "CQL_RESPONSE_OPCODE", "CQL_RESULT_KIND",
    "CQL_ERROR_CODE",     "CQL_ERROR_NAME",      "CQL_REQUEST_BYTES",
    "CQL_RESPONSE_BYTES", "CQL_DURATION",        "CQL_UPSTREAM_DURATION",
    "CQL_START_TIME",     "CQL_PREPARED_ID",     "CQL_TOPOLOGY_REWRITTEN",
    "CQL_DRIVER_NAME",    "CQL_DRIVER_VERSION",  "CQL_COMPRESSION",
    "CQL_NODE",
};

// An EXECUTE that the server answered with Write_timeout after 2.5 ms.
class CqlAccessLogTest : public testing::Test {
public:
  CqlAccessLogTest() {
    record_.stream_ = 12;
    record_.version_ = 5;
    record_.opcode_ = 0x0A;
    record_.request_bytes_ = 120;
    record_.response_bytes_ = 80;
    record_.request_start_ = RequestTime(std::chrono::microseconds(1000));
    record_.request_end_ = record_.request_start_;
    record_.response_start_ = RequestTime(std::chrono::microseconds(3400));
    record_.response_end_ = RequestTime(std::chrono::microseconds(3500));
    record_.request_complete_ = true;
    record_.response_started_ = true;
    record_.response_complete_ = true;
    record_.response_opcode_ = 0x00;
    record_.consistency_ = 6;
    record_.error_code_ = 0x1100;
    record_.prepared_id_ = std::string("\x0a\xff", 2);
    connection_.protocol_version_ = 5;
    connection_.role_ = "alice";
    connection_.keyspace_ = "ks1";
    connection_.driver_name_ = "A driver";
    connection_.compression_ = cql::Compression::Lz4;
  }

  std::vector<Formatter::CommandParserPtr> parsers() {
    std::vector<Formatter::CommandParserPtr> parsers;
    parsers.push_back(createCqlCommandParser());
    return parsers;
  }

  RequestRecord record_;
  ConnectionState connection_;
  std::string node_{"11111111-1111-1111-1111-111111111111"};
  NiceMock<StreamInfo::MockStreamInfo> stream_info_;
};

TEST_F(CqlAccessLogTest, ParserKnowsItsCommandsAndLeavesTheRestToEnvoy) {
  const Formatter::CommandParserPtr parser = createCqlCommandParser();
  for (const char* command : Commands) {
    SCOPED_TRACE(command);
    auto provider = parser->parse(command, "", std::nullopt);
    ASSERT_TRUE(provider.ok());
    EXPECT_NE(nullptr, provider.value());
  }
  // No provider and no error: the built-in parsers get their turn.
  for (const char* command :
       {"UPSTREAM_HOST", "DOWNSTREAM_PEER_URI_SAN", "CQL_QUERY", "cql_role"}) {
    SCOPED_TRACE(command);
    auto provider = parser->parse(command, "", std::nullopt);
    ASSERT_TRUE(provider.ok());
    EXPECT_EQ(nullptr, provider.value());
  }
}

TEST_F(CqlAccessLogTest, TextFormatWithEnvoyCommands) {
  auto formatter = Formatter::FormatterImpl::create(
      "%CQL_OPCODE% stream=%CQL_STREAM% role=%CQL_ROLE% ks=%CQL_KEYSPACE% cl=%CQL_CONSISTENCY% "
      "error=%CQL_ERROR_CODE% %CQL_ERROR_NAME% us=%CQL_DURATION%/%CQL_UPSTREAM_DURATION% "
      "id=%CQL_PREPARED_ID% compression=%CQL_COMPRESSION% node=%CQL_NODE% "
      "version=%CQL_DRIVER_VERSION% sni=%REQUESTED_SERVER_NAME%",
      false, parsers());
  ASSERT_TRUE(formatter.ok()) << formatter.status();

  const CqlLogEntry entry(record_, connection_, node_,
                          SystemTime(std::chrono::seconds(1700000000)));
  Formatter::Context context;
  context.setExtension(entry);
  // %REQUESTED_SERVER_NAME% is Envoy's and has no value here; a CQL value that is not known
  // prints the same way.
  EXPECT_EQ("EXECUTE stream=12 role=alice ks=ks1 cl=LOCAL_QUORUM error=0x1100 Write_timeout "
            "us=2500/2400 id=0aff compression=lz4 node=11111111-1111-1111-1111-111111111111 "
            "version=- sni=-",
            (*formatter)->format(context, stream_info_));

  // Used where there is no CQL request (another filter's logger, say), the commands print
  // nothing rather than fail.
  Formatter::Context empty;
  EXPECT_EQ("- stream=- role=- ks=- cl=- error=- - us=-/- id=- compression=- node=- version=- "
            "protocol=-",
            (*formatter)->format(empty, stream_info_));
}

TEST_F(CqlAccessLogTest, StartTime) {
  auto formatter = Formatter::FormatterImpl::create("%CQL_START_TIME%", false, parsers());
  ASSERT_TRUE(formatter.ok()) << formatter.status();
  const CqlLogEntry entry(record_, connection_, node_,
                          SystemTime(std::chrono::milliseconds(1700000000123)));
  Formatter::Context context;
  context.setExtension(entry);
  EXPECT_EQ("2023-11-14T22:13:20.123Z", (*formatter)->format(context, stream_info_));
}

// In a JSON format, sizes, durations, the stream id and the version are numbers, and a value
// that is not known is null.
TEST_F(CqlAccessLogTest, JsonFormat) {
  Protobuf::Struct format;
  TestUtility::loadFromYaml(R"EOF(
opcode: "%CQL_OPCODE%"
stream: "%CQL_STREAM%"
version: "%CQL_PROTOCOL_VERSION%"
role: "%CQL_ROLE%"
consistency: "%CQL_CONSISTENCY%"
outcome: "%CQL_OUTCOME%"
error: "%CQL_ERROR_NAME%"
result: "%CQL_RESULT_KIND%"
request_bytes: "%CQL_REQUEST_BYTES%"
response_bytes: "%CQL_RESPONSE_BYTES%"
duration_us: "%CQL_DURATION%"
upstream_us: "%CQL_UPSTREAM_DURATION%"
rewritten: "%CQL_TOPOLOGY_REWRITTEN%"
sni: "%REQUESTED_SERVER_NAME%"
connection_bytes: "%BYTES_RECEIVED%"
mixed: "%CQL_OPCODE% in %BYTES_RECEIVED%"
)EOF",
                            format);
  auto formatter =
      Formatter::SubstitutionFormatStringUtils::createJsonFormatter(format, false, parsers());
  ASSERT_TRUE(formatter.ok()) << formatter.status();
  const CqlLogEntry entry(record_, connection_, node_,
                          SystemTime(std::chrono::seconds(1700000000)));
  Formatter::Context context;
  context.setExtension(entry);

  Protobuf::Struct logged;
  TestUtility::loadFromJson((*formatter)->format(context, stream_info_), logged);
  const auto& fields = logged.fields();
  EXPECT_EQ("EXECUTE", fields.at("opcode").string_value());
  EXPECT_EQ(Protobuf::Value::kNumberValue, fields.at("stream").kind_case());
  EXPECT_EQ(12, fields.at("stream").number_value());
  EXPECT_EQ(5, fields.at("version").number_value());
  EXPECT_EQ("alice", fields.at("role").string_value());
  EXPECT_EQ("LOCAL_QUORUM", fields.at("consistency").string_value());
  EXPECT_EQ("response", fields.at("outcome").string_value());
  EXPECT_EQ("Write_timeout", fields.at("error").string_value());
  EXPECT_EQ(Protobuf::Value::kNullValue, fields.at("result").kind_case());
  EXPECT_EQ(120, fields.at("request_bytes").number_value());
  EXPECT_EQ(80, fields.at("response_bytes").number_value());
  EXPECT_EQ(Protobuf::Value::kNumberValue, fields.at("duration_us").kind_case());
  EXPECT_EQ(2500, fields.at("duration_us").number_value());
  EXPECT_EQ(2400, fields.at("upstream_us").number_value());
  EXPECT_EQ("false", fields.at("rewritten").string_value());
  // Envoy's own commands next to the filter's, in one format and in one value.
  EXPECT_EQ(Protobuf::Value::kNullValue, fields.at("sni").kind_case());
  EXPECT_EQ(Protobuf::Value::kNumberValue, fields.at("connection_bytes").kind_case());
  EXPECT_EQ(0, fields.at("connection_bytes").number_value());
  EXPECT_EQ("EXECUTE in 0", fields.at("mixed").string_value());
}

TEST(CqlAccessLogNamesTest, Names) {
  EXPECT_STREQ("ANY", consistencyName(0));
  EXPECT_STREQ("LOCAL_ONE", consistencyName(10));
  EXPECT_EQ(nullptr, consistencyName(11));
  EXPECT_STREQ("Schema_change", resultKindName(5));
  EXPECT_EQ(nullptr, resultKindName(6));
  EXPECT_STREQ("Unprepared", errorCodeName(0x2500));
  EXPECT_EQ(nullptr, errorCodeName(0x9999));
  EXPECT_STREQ("snappy", compressionName(cql::Compression::Snappy));
}

} // namespace
} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
