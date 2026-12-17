#include <cctype>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "source/common/buffer/buffer_impl.h"
#include "source/common/stats/isolated_store_impl.h"

#include "test/mocks/network/mocks.h"
#include "test/test_common/environment.h"

#include "contrib/cql_proxy/filters/network/source/cql_filter.h"
#include "contrib/cql_proxy/filters/network/test/cql_test_utils.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"

using testing::_;
using testing::Invoke;
using testing::NiceMock;

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {
namespace {

constexpr uint8_t OpStartup = 0x01;
constexpr uint8_t OpReady = 0x02;
constexpr uint8_t OpAuthenticate = 0x03;
constexpr uint8_t OpOptions = 0x05;
constexpr uint8_t OpQuery = 0x07;
constexpr uint8_t OpResult = 0x08;
constexpr uint8_t OpAuthResponse = 0x0F;
constexpr uint8_t OpAuthSuccess = 0x10;
constexpr uint8_t OpError = 0x00;

constexpr int32_t BadCredentials = 0x0100;
constexpr int32_t Unauthorized = 0x2100;

const char RejectMessage[] =
    "cql_proxy: the statement is not allowed (experimental.reject_query_substring)";

// The body of AUTHENTICATE: one [string].
std::string authenticateBody() {
  const std::string name = "org.apache.cassandra.auth.PasswordAuthenticator";
  std::string body;
  body.push_back(static_cast<char>(name.size() >> 8));
  body.push_back(static_cast<char>(name.size()));
  return body + name;
}

// The body of AUTH_SUCCESS without a token: a null [bytes].
std::string nullToken() { return std::string(4, '\xff'); }

/**
 * A filter with mocked callbacks. The harness plays the parts of the connection and of tcp_proxy:
 * what the filter lets pass or injects toward the server ends in upstream_, what it lets pass or
 * injects toward the client in downstream_.
 */
class FilterHarness {
public:
  explicit FilterHarness(const SessionOptions& session_options = {}) {
    CqlFilterConfig::Options options;
    options.stat_prefix_ = "cql.test";
    options.session_ = session_options;
    config_ = std::make_shared<CqlFilterConfig>(options, *store_.rootScope());
    filter_ = std::make_unique<CqlFilter>(config_);
    filter_->initializeReadFilterCallbacks(read_callbacks_);
    filter_->initializeWriteFilterCallbacks(write_callbacks_);
    ON_CALL(read_callbacks_, injectReadDataToFilterChain(_, _))
        .WillByDefault(Invoke([this](Buffer::Instance& data, bool end_stream) {
          upstream_.append(data.toString());
          data.drain(data.length());
          upstream_end_stream_ = upstream_end_stream_ || end_stream;
        }));
    ON_CALL(write_callbacks_, injectWriteDataToFilterChain(_, _))
        .WillByDefault(Invoke([this](Buffer::Instance& data, bool) {
          downstream_.append(data.toString());
          data.drain(data.length());
        }));
    EXPECT_EQ(Network::FilterStatus::Continue, filter_->onNewConnection());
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

  Stats::IsolatedStoreImpl store_;
  NiceMock<Network::MockReadFilterCallbacks> read_callbacks_;
  NiceMock<Network::MockWriteFilterCallbacks> write_callbacks_;
  CqlFilterConfigSharedPtr config_;
  std::unique_ptr<CqlFilter> filter_;
  std::string upstream_;
  std::string downstream_;
  bool upstream_end_stream_{false};
  uint64_t continued_{0};
  uint64_t stopped_{0};
};

// ---- captured connections ----

struct FixtureCase {
  // Directory and connection below test/fixtures.
  const char* name_;
  // Protocol version the server accepted; 0 if no STARTUP was accepted.
  uint32_t version_;
  bool v5_segments_;
  bool ready_;
  const char* role_;
  const char* keyspace_;
  uint64_t requests_;
  uint64_t responses_;
  uint64_t auth_success_;
  uint64_t auth_failure_;
  uint64_t error_bad_credentials_;
  uint64_t error_protocol_;
  uint64_t error_syntax_;
  uint64_t error_unauthorized_;
  uint64_t error_invalid_;
  uint64_t protocol_unsupported_;
  uint64_t request_segments_;
  uint64_t response_segments_;
  // The capture uses protocol v5 LZ4 segments. The filter writes segments uncompressed, so a
  // rebuilt stream has the same frames but not the same bytes.
  bool lz4_segments_;
};

// What each capture contains, read off the connNN.txt dumps next to them in the cql-envoy
// repository (tools/cqldump.py) and off the codec's own decoding.
const FixtureCase FixtureCases[] = {
    // name, version, segments, ready, role, keyspace, requests, responses, auth ok, auth failed,
    // bad credentials, protocol, syntax, unauthorized, invalid, unsupported version,
    // request segments, response segments, lz4 segments
    {"gocql-v4/conn05", 4, false, true, "app_ro", "testbed", 6, 6, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0,
     false},
    {"gocql-v4/conn02", 4, false, true, "app_rw", "testbed", 74, 74, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0,
     false},
    // Bodies compressed with snappy and LZ4, among them the ERROR and Set_keyspace ones.
    {"gocql-v4-snappy/conn07", 4, false, true, "app_ro", "testbed", 6, 6, 1, 0, 0, 0, 0, 1, 0, 0, 0,
     0, false},
    {"gocql-v4-lz4/conn01", 4, false, true, "app_rw", "testbed", 54, 54, 1, 0, 0, 0, 1, 0, 1, 0, 0,
     0, false},
    {"java-v4/conn05", 4, false, true, "app_ro", "testbed", 7, 7, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0,
     false},
    // The Node driver does not send OPTIONS first.
    {"node-negotiate/conn03", 4, false, true, "app_rw", "testbed", 3, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0,
     0, false},
    {"gocql-v5/conn06", 5, true, true, "app_ro", "testbed", 5, 5, 1, 0, 0, 0, 0, 0, 0, 0, 3, 3,
     false},
    {"gocql-v5/conn03", 5, true, true, "app_rw", "testbed", 70, 70, 1, 0, 0, 0, 1, 0, 0, 0, 68, 68,
     false},
    // A control connection: EVENT frames and a 130 kB response stream.
    {"gocql-v5/conn00", 5, true, true, "app_rw", "", 65, 72, 1, 0, 0, 0, 0, 0, 0, 0, 63, 70, false},
    // Several frames per segment.
    {"java-negotiate/conn02", 5, true, true, "app_rw", "", 20, 20, 1, 0, 0, 0, 0, 0, 0, 0, 7, 12,
     false},
    {"gocql-v5-badcreds/conn00", 5, true, false, "", "", 3, 3, 0, 1, 1, 0, 0, 0, 0, 0, 1, 1, false},
    {"gocql-v5-lz4/conn06", 5, true, true, "app_ro", "testbed", 7, 7, 1, 0, 0, 0, 0, 0, 0, 0, 5, 5,
     true},
    // The Java driver sets the compression flag on v5 frames, where it means nothing.
    {"java-v5-lz4/conn05", 5, true, true, "app_ro", "testbed", 6, 6, 1, 0, 0, 0, 0, 0, 0, 0, 5, 5,
     true},
    // A DSE version probe (OPTIONS at version 0x42) and the server's Protocol_error.
    {"python-negotiate/conn00", 0, false, false, "", "", 1, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, false},
};

std::string fixtureCaseName(const testing::TestParamInfo<FixtureCase>& info) {
  std::string name = info.param.name_;
  for (char& c : name) {
    if (std::isalnum(static_cast<unsigned char>(c)) == 0) {
      c = '_';
    }
  }
  return name;
}

class CqlFilterFixtureTest : public testing::TestWithParam<FixtureCase> {
public:
  void SetUp() override {
    const std::string base = TestEnvironment::runfilesPath(
        std::string("contrib/cql_proxy/filters/network/test/fixtures/") + GetParam().name_);
    ASSERT_TRUE(capture_.load(TestEnvironment::readFileToStringForTest(base + ".request.bin"),
                              TestEnvironment::readFileToStringForTest(base + ".response.bin")))
        << capture_.error();
    const std::vector<ReplayUnit> lockstep = capture_.lockstep();
    const std::vector<ReplayUnit> pipelined = capture_.pipelined();
    chunkings_ = {
        {"one frame or segment per buffer", lockstep},
        {"one byte per buffer", splitUnits(lockstep, 1)},
        {"7 bytes per buffer", splitUnits(lockstep, 7)},
        {"1000 bytes per buffer", splitUnits(lockstep, 1000)},
        {"many frames per buffer", pipelined},
        {"4096 bytes per buffer", splitUnits(pipelined, 4096)},
    };
  }

  void expectStatsAndState(const FilterHarness& harness) {
    const FixtureCase& expected = GetParam();
    const CqlProxyStats& stats = harness.stats();
    // The counts of the table against the codec's independent pass over the capture.
    ASSERT_EQ(expected.requests_, capture_.requestFrames());
    ASSERT_EQ(expected.responses_, capture_.responseFrames());
    ASSERT_EQ(expected.request_segments_, capture_.requestSegments());
    ASSERT_EQ(expected.response_segments_, capture_.responseSegments());

    EXPECT_EQ(expected.requests_, stats.request_total_.value());
    EXPECT_EQ(expected.responses_, stats.response_total_.value());
    EXPECT_EQ(expected.request_segments_, stats.request_segments_.value());
    EXPECT_EQ(expected.response_segments_, stats.response_segments_.value());
    EXPECT_EQ(expected.auth_success_, stats.auth_success_.value());
    EXPECT_EQ(expected.auth_failure_, stats.auth_failure_.value());
    EXPECT_EQ(expected.error_bad_credentials_, stats.error_bad_credentials_.value());
    EXPECT_EQ(expected.error_protocol_, stats.error_protocol_.value());
    EXPECT_EQ(expected.error_syntax_, stats.error_syntax_.value());
    EXPECT_EQ(expected.error_unauthorized_, stats.error_unauthorized_.value());
    EXPECT_EQ(expected.error_invalid_, stats.error_invalid_.value());
    EXPECT_EQ(expected.error_bad_credentials_ + expected.error_protocol_ + expected.error_syntax_ +
                  expected.error_unauthorized_ + expected.error_invalid_,
              stats.response_error_.value());
    EXPECT_EQ(0, stats.error_other_.value());
    EXPECT_EQ(expected.protocol_unsupported_, stats.protocol_unsupported_.value());
    EXPECT_EQ(expected.version_ == 3 ? 1 : 0, stats.protocol_v3_.value());
    EXPECT_EQ(expected.version_ == 4 ? 1 : 0, stats.protocol_v4_.value());
    EXPECT_EQ(expected.version_ == 5 ? 1 : 0, stats.protocol_v5_.value());
    EXPECT_EQ(expected.auth_success_, stats.response_auth_success_.value());
    EXPECT_EQ(0, stats.decoder_error_.value());
    EXPECT_EQ(0, stats.local_reply_total_.value());
    EXPECT_EQ(1, stats.cx_total_.value());
    EXPECT_EQ(1, stats.cx_active_.value());

    const ConnectionState& state = harness.state();
    EXPECT_EQ(expected.version_, state.protocol_version_);
    EXPECT_EQ(expected.v5_segments_, state.v5_segments_);
    EXPECT_EQ(expected.ready_, state.ready_);
    EXPECT_EQ(expected.role_, state.role_);
    EXPECT_EQ(expected.keyspace_, state.keyspace_);
  }

  CapturedConnection capture_;
  std::vector<std::pair<std::string, std::vector<ReplayUnit>>> chunkings_;
};

INSTANTIATE_TEST_SUITE_P(Fixtures, CqlFilterFixtureTest, testing::ValuesIn(FixtureCases),
                         fixtureCaseName);

// By default the filter only watches: every call returns Continue and leaves the buffer as it
// was, whatever the chunking.
TEST_P(CqlFilterFixtureTest, ObservesAndPassesThrough) {
  for (const auto& chunking : chunkings_) {
    SCOPED_TRACE(chunking.first);
    FilterHarness harness;
    EXPECT_CALL(harness.read_callbacks_, injectReadDataToFilterChain(_, _)).Times(0);
    EXPECT_CALL(harness.write_callbacks_, injectWriteDataToFilterChain(_, _)).Times(0);
    harness.replay(chunking.second);
    EXPECT_EQ(0, harness.stopped_);
    EXPECT_EQ(chunking.second.size(), harness.continued_);
    EXPECT_TRUE(capture_.request() == harness.upstream_);
    EXPECT_TRUE(capture_.response() == harness.downstream_);
    expectStatsAndState(harness);
  }
}

// When the filter owns both directions it writes them again from the decoded frames. Nothing is
// rewritten yet, so the result has to be the capture, byte for byte.
TEST_P(CqlFilterFixtureTest, RebuildsBothDirections) {
  for (const auto& chunking : chunkings_) {
    SCOPED_TRACE(chunking.first);
    SessionOptions options;
    options.rebuild_requests_ = true;
    options.rebuild_responses_ = true;
    FilterHarness harness(options);
    harness.replay(chunking.second);
    EXPECT_EQ(0, harness.continued_);
    EXPECT_EQ(chunking.second.size(), harness.stopped_);
    if (GetParam().lz4_segments_) {
      CapturedConnection rebuilt;
      ASSERT_TRUE(rebuilt.load(harness.upstream_, harness.downstream_)) << rebuilt.error();
      EXPECT_EQ(capture_.requestFrames(), rebuilt.requestFrames());
      EXPECT_EQ(capture_.responseFrames(), rebuilt.responseFrames());
      EXPECT_EQ(capture_.requestSegments(), rebuilt.requestSegments());
      EXPECT_EQ(capture_.responseSegments(), rebuilt.responseSegments());
    } else {
      EXPECT_TRUE(capture_.request() == harness.upstream_);
      EXPECT_TRUE(capture_.response() == harness.downstream_);
    }
    expectStatsAndState(harness);
  }
}

// ---- hand-built exchanges ----

// The role name is taken from the SASL PLAIN token, but is not exposed before the server has
// accepted the credentials.
TEST(CqlFilterTest, RoleIsTrustedOnlyAfterAuthSuccess) {
  FilterHarness harness;
  harness.fromClient(legacyFrame(4, false, 0, OpOptions, ""));
  harness.fromClient(legacyFrame(4, false, 1, OpStartup, startupBody()));
  EXPECT_EQ(0, harness.state().protocol_version_);
  harness.fromServer(legacyFrame(4, true, 1, OpAuthenticate, authenticateBody()));
  EXPECT_EQ(4, harness.state().protocol_version_);
  EXPECT_FALSE(harness.state().v5_segments_);
  EXPECT_FALSE(harness.state().ready_);

  harness.fromClient(legacyFrame(4, false, 2, OpAuthResponse, authResponseBody("alice", "secret")));
  EXPECT_EQ("", harness.state().role_);
  EXPECT_FALSE(harness.state().ready_);

  harness.fromServer(legacyFrame(4, true, 2, OpAuthSuccess, nullToken()));
  EXPECT_EQ("alice", harness.state().role_);
  EXPECT_TRUE(harness.state().ready_);
  EXPECT_EQ(1, harness.stats().auth_success_.value());
  EXPECT_EQ(1, harness.stats().protocol_v4_.value());
  EXPECT_EQ(1, harness.stats().request_options_.value());
  EXPECT_EQ(1, harness.stats().request_startup_.value());
  EXPECT_EQ(1, harness.stats().request_auth_response_.value());
  EXPECT_EQ(1, harness.stats().response_authenticate_.value());
  EXPECT_EQ(1, harness.stats().response_auth_success_.value());

  // The keyspace comes from the server's answer, not from the USE statement.
  harness.fromClient(legacyFrame(4, false, 3, OpQuery, queryBody(4, "USE ks1")));
  EXPECT_EQ("", harness.state().keyspace_);
  harness.fromServer(legacyFrame(4, true, 3, OpResult, setKeyspaceBody("ks1")));
  EXPECT_EQ("ks1", harness.state().keyspace_);
  EXPECT_EQ(1, harness.stats().request_query_.value());
  EXPECT_EQ(1, harness.stats().response_result_.value());
  EXPECT_EQ(0, harness.stopped_);
}

TEST(CqlFilterTest, RejectedCredentialsLeaveNoRole) {
  FilterHarness harness;
  harness.fromClient(legacyFrame(4, false, 1, OpStartup, startupBody()));
  harness.fromServer(legacyFrame(4, true, 1, OpAuthenticate, authenticateBody()));
  harness.fromClient(legacyFrame(4, false, 2, OpAuthResponse, authResponseBody("mallory", "x")));
  harness.fromServer(
      legacyFrame(4, true, 2, OpError, errorBody(4, BadCredentials, "bad credentials")));
  EXPECT_EQ("", harness.state().role_);
  EXPECT_FALSE(harness.state().ready_);
  EXPECT_EQ(1, harness.stats().auth_failure_.value());
  EXPECT_EQ(0, harness.stats().auth_success_.value());
  EXPECT_EQ(1, harness.stats().error_bad_credentials_.value());

  // A later success on the same connection takes the name of the second attempt.
  harness.fromClient(legacyFrame(4, false, 3, OpAuthResponse, authResponseBody("alice", "secret")));
  harness.fromServer(legacyFrame(4, true, 3, OpAuthSuccess, nullToken()));
  EXPECT_EQ("alice", harness.state().role_);
}

// A server that needs no authentication answers STARTUP with READY.
TEST(CqlFilterTest, ReadyWithoutAuthentication) {
  FilterHarness harness;
  harness.fromClient(legacyFrame(5, false, 1, OpStartup, startupBody()));
  harness.fromServer(legacyFrame(5, true, 1, OpReady, ""));
  EXPECT_TRUE(harness.state().ready_);
  EXPECT_TRUE(harness.state().v5_segments_);
  EXPECT_EQ(5, harness.state().protocol_version_);
  EXPECT_EQ("", harness.state().role_);
  EXPECT_EQ(1, harness.stats().protocol_v5_.value());
  EXPECT_EQ(1, harness.stats().response_ready_.value());

  // From here on both directions are segments.
  harness.fromClient(segment({legacyFrame(5, false, 2, OpQuery, queryBody(5, "USE ks1")),
                              legacyFrame(5, false, 3, OpQuery, queryBody(5, "SELECT 1"))}));
  harness.fromServer(segment({legacyFrame(5, true, 2, OpResult, setKeyspaceBody("ks1"))}));
  EXPECT_EQ("ks1", harness.state().keyspace_);
  EXPECT_EQ(2, harness.stats().request_query_.value());
  EXPECT_EQ(1, harness.stats().request_segments_.value());
  EXPECT_EQ(1, harness.stats().response_segments_.value());
  EXPECT_EQ(0, harness.stats().decoder_error_.value());
}

// A frame that lies in several slices of one buffer is decoded like any other, and the buffer is
// left alone.
TEST(CqlFilterTest, FrameSplitAcrossSlices) {
  FilterHarness harness;
  const std::string startup = legacyFrame(4, false, 1, OpStartup, startupBody());
  const std::string query = legacyFrame(4, false, 2, OpQuery, queryBody(4, "SELECT 1"));
  const std::string all = startup + query;
  Buffer::OwnedImpl data;
  data.appendSliceForTest(all.substr(0, 4));
  data.appendSliceForTest(all.substr(4, startup.size()));
  data.appendSliceForTest(all.substr(4 + startup.size()));
  ASSERT_EQ(3, data.getRawSlices().size());
  EXPECT_EQ(Network::FilterStatus::Continue, harness.fromClient(data));
  EXPECT_EQ(all, harness.upstream_);
  EXPECT_EQ(2, harness.stats().request_total_.value());
  EXPECT_EQ(1, harness.stats().request_startup_.value());
  EXPECT_EQ(1, harness.stats().request_query_.value());
}

// Drivers probe with DSE protocol versions; the frames are forwarded and the server answers.
TEST(CqlFilterTest, UnsupportedVersionIsForwarded) {
  FilterHarness harness;
  const std::string probe = legacyFrame(0x42, false, 0, OpOptions, "");
  EXPECT_EQ(Network::FilterStatus::Continue, harness.fromClient(probe));
  EXPECT_EQ(probe, harness.upstream_);
  EXPECT_EQ(1, harness.stats().protocol_unsupported_.value());
  EXPECT_EQ(1, harness.stats().request_options_.value());
  EXPECT_EQ(0, harness.stats().decoder_error_.value());
}

// A stream that cannot be decoded closes the connection: nothing of the buffer is forwarded and
// nothing after it either.
TEST(CqlFilterTest, RequestDecodeErrorClosesTheConnection) {
  FilterHarness harness;
  EXPECT_CALL(harness.read_callbacks_.connection_.stream_info_,
              setConnectionTerminationDetails("cql_proxy_decode_error"));
  EXPECT_CALL(harness.read_callbacks_.connection_, close(Network::ConnectionCloseType::NoFlush));
  // Protocol version 2 has a different header layout and is always refused.
  const std::string bad = legacyFrame(2, false, 0, OpOptions, "");
  EXPECT_EQ(Network::FilterStatus::StopIteration,
            harness.fromClient(legacyFrame(4, false, 0, OpOptions, "") + bad));
  EXPECT_EQ("", harness.upstream_);
  EXPECT_EQ(1, harness.stats().decoder_error_.value());
  EXPECT_EQ(1, harness.stats().decoder_error_request_.value());
  EXPECT_EQ(0, harness.stats().decoder_error_response_.value());

  // Whatever still arrives in either direction is dropped.
  EXPECT_EQ(Network::FilterStatus::StopIteration,
            harness.fromClient(legacyFrame(4, false, 0, OpOptions, "")));
  EXPECT_EQ(Network::FilterStatus::StopIteration,
            harness.fromServer(legacyFrame(4, true, 0, OpReady, "")));
  EXPECT_EQ("", harness.upstream_);
  EXPECT_EQ("", harness.downstream_);
  EXPECT_EQ(1, harness.stats().decoder_error_.value());
}

TEST(CqlFilterTest, ResponseDecodeErrorClosesTheConnection) {
  FilterHarness harness;
  EXPECT_CALL(harness.read_callbacks_.connection_.stream_info_,
              setConnectionTerminationDetails("cql_proxy_decode_error"));
  EXPECT_CALL(harness.read_callbacks_.connection_, close(Network::ConnectionCloseType::NoFlush));
  // A frame without the response bit cannot come from a server.
  EXPECT_EQ(Network::FilterStatus::StopIteration,
            harness.fromServer(legacyFrame(4, false, 0, OpOptions, "")));
  EXPECT_EQ("", harness.downstream_);
  EXPECT_EQ(1, harness.stats().decoder_error_.value());
  EXPECT_EQ(0, harness.stats().decoder_error_request_.value());
  EXPECT_EQ(1, harness.stats().decoder_error_response_.value());
}

// The frame size limit is enforced on the header, before the body has arrived.
TEST(CqlFilterTest, MaxFrameSize) {
  SessionOptions options;
  options.max_frame_size_ = 64;
  FilterHarness harness(options);
  EXPECT_CALL(harness.read_callbacks_.connection_, close(Network::ConnectionCloseType::NoFlush));
  EXPECT_EQ(Network::FilterStatus::Continue,
            harness.fromClient(legacyFrame(4, false, 1, OpQuery, queryBody(4, "SELECT 1"))));
  const std::string large = legacyFrame(4, false, 2, OpQuery, queryBody(4, std::string(100, 'x')));
  EXPECT_EQ(Network::FilterStatus::StopIteration, harness.fromClient(large.substr(0, 9)));
  EXPECT_EQ(1, harness.stats().decoder_error_request_.value());
}

TEST(CqlFilterTest, ActiveConnectionGauge) {
  Stats::IsolatedStoreImpl store;
  CqlFilterConfig::Options options;
  options.stat_prefix_ = "cql.test";
  CqlFilterConfigSharedPtr config = std::make_shared<CqlFilterConfig>(options, *store.rootScope());
  {
    CqlFilter never_connected(config);
    CqlFilter filter(config);
    EXPECT_EQ(Network::FilterStatus::Continue, filter.onNewConnection());
    EXPECT_EQ(1, config->stats().cx_total_.value());
    EXPECT_EQ(1, config->stats().cx_active_.value());
  }
  EXPECT_EQ(1, config->stats().cx_total_.value());
  EXPECT_EQ(0, config->stats().cx_active_.value());
  EXPECT_EQ(1, store.rootScope()->counterFromString("cql.test.cx_total").value());
}

// ---- owning the request stream: withholding a request and answering it locally ----

class CqlFilterRejectTest : public testing::TestWithParam<uint32_t> {
public:
  CqlFilterRejectTest() : harness_(rejectOptions()) {}

  static SessionOptions rejectOptions() {
    SessionOptions options;
    options.reject_query_substring_ = "forbidden";
    return options;
  }

  uint8_t version() const { return static_cast<uint8_t>(GetParam()); }
  bool segments() const { return version() >= 5; }

  // After the handshake a v5 connection carries segments.
  std::string wrap(const std::vector<std::string>& frames) const {
    if (segments()) {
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

  std::string rejection(int16_t stream) const {
    return wrap({legacyFrame(version(), true, stream, OpError,
                             errorBody(version(), Unauthorized, RejectMessage))});
  }

  void handshake() {
    const std::string startup = legacyFrame(version(), false, 0, OpStartup, startupBody());
    const std::string ready = legacyFrame(version(), true, 0, OpReady, "");
    harness_.fromClient(startup);
    harness_.fromServer(ready);
    expected_upstream_ += startup;
    expected_downstream_ += ready;
  }

  FilterHarness harness_;
  std::string expected_upstream_;
  std::string expected_downstream_;
};

INSTANTIATE_TEST_SUITE_P(Versions, CqlFilterRejectTest, testing::Values(uint32_t{4}, uint32_t{5}));

// The rejected request never reaches the server, its stream gets an Unauthorized error, the
// connection stays open and the requests around it are served.
TEST_P(CqlFilterRejectTest, AnswersLocallyAndKeepsGoing) {
  EXPECT_CALL(harness_.read_callbacks_.connection_, close(_)).Times(0);
  handshake();

  // Three requests in one buffer (v5: in one segment); the one in the middle is rejected.
  const std::string before = query(1, "SELECT * FROM ks.allowed");
  const std::string rejected = query(2, "SELECT * FROM ks.forbidden");
  const std::string after = query(3, "USE ks");
  EXPECT_EQ(Network::FilterStatus::StopIteration,
            harness_.fromClient(wrap({before, rejected, after})));
  expected_upstream_ += wrap({before, after});
  expected_downstream_ += rejection(2);
  // The server has sent nothing since the handshake, so the error went out at once.
  EXPECT_EQ(expected_upstream_, harness_.upstream_);
  EXPECT_EQ(expected_downstream_, harness_.downstream_);
  EXPECT_EQ(0, harness_.filter_->session().pendingLocalReplies());

  const std::string answers =
      wrap({legacyFrame(version(), true, 1, OpResult, voidResultBody()),
            legacyFrame(version(), true, 3, OpResult, setKeyspaceBody("ks"))});
  EXPECT_EQ(Network::FilterStatus::Continue, harness_.fromServer(answers));
  expected_downstream_ += answers;
  EXPECT_EQ(expected_downstream_, harness_.downstream_);
  EXPECT_EQ("ks", harness_.state().keyspace_);

  EXPECT_EQ(1, harness_.stats().local_reply_total_.value());
  EXPECT_EQ(3, harness_.stats().request_query_.value());
  // Only what the server sent counts as a response.
  EXPECT_EQ(0, harness_.stats().response_error_.value());
  EXPECT_EQ(0, harness_.stats().decoder_error_.value());

  // What the client received is a well-formed stream.
  CapturedConnection seen;
  ASSERT_TRUE(seen.load(harness_.upstream_, harness_.downstream_)) << seen.error();
  EXPECT_EQ(3, seen.requestFrames());
  EXPECT_EQ(4, seen.responseFrames());
}

// While the server is in the middle of a frame (v5: of a segment), nothing can be inserted into
// its stream. The error waits and goes out right behind the buffer that completes the frame.
TEST_P(CqlFilterRejectTest, LocalReplyWaitsForAFrameBoundary) {
  handshake();
  const std::string first = query(1, "SELECT * FROM ks.allowed");
  harness_.fromClient(wrap({first}));
  expected_upstream_ += wrap({first});

  const std::string answer = wrap({legacyFrame(version(), true, 1, OpResult, voidResultBody())});
  ASSERT_GT(answer.size(), 5);
  EXPECT_EQ(Network::FilterStatus::Continue, harness_.fromServer(answer.substr(0, 5)));

  harness_.fromClient(wrap({query(2, "SELECT * FROM ks.forbidden")}));
  EXPECT_EQ(1, harness_.filter_->session().pendingLocalReplies());
  EXPECT_EQ(expected_downstream_ + answer.substr(0, 5), harness_.downstream_);

  // The rest of the answer arrives in two pieces; only the second ends on a boundary.
  EXPECT_EQ(Network::FilterStatus::Continue, harness_.fromServer(answer.substr(5, 2)));
  EXPECT_EQ(1, harness_.filter_->session().pendingLocalReplies());
  EXPECT_EQ(Network::FilterStatus::Continue, harness_.fromServer(answer.substr(7)));
  EXPECT_EQ(0, harness_.filter_->session().pendingLocalReplies());

  expected_downstream_ += answer + rejection(2);
  EXPECT_EQ(expected_upstream_, harness_.upstream_);
  EXPECT_EQ(expected_downstream_, harness_.downstream_);
}

// The same exchange a byte at a time in both directions.
TEST_P(CqlFilterRejectTest, ByteAtATime) {
  handshake();
  const std::string before = query(1, "SELECT * FROM ks.allowed");
  const std::string rejected = query(2, "SELECT * FROM ks.forbidden");
  harness_.clientInPieces(wrap({before}) + wrap({rejected}), 1);
  expected_upstream_ += wrap({before});
  expected_downstream_ += rejection(2);
  const std::string answer = wrap({legacyFrame(version(), true, 1, OpResult, voidResultBody())});
  harness_.serverInPieces(answer, 1);
  expected_downstream_ += answer;
  EXPECT_EQ(expected_upstream_, harness_.upstream_);
  EXPECT_EQ(expected_downstream_, harness_.downstream_);
  // Only the server's buffers pass through untouched: READY and each byte of the answer.
  EXPECT_EQ(1 + answer.size(), harness_.continued_);
}

// A frame larger than a v5 segment travels as a run of segments. A local reply must not land
// inside the run.
TEST(CqlFilterTest, LocalReplyWaitsForTheEndOfAFrameSpanningSegments) {
  SessionOptions options;
  options.reject_query_substring_ = "forbidden";
  FilterHarness harness(options);
  harness.fromClient(legacyFrame(5, false, 0, OpStartup, startupBody()));
  harness.fromServer(legacyFrame(5, true, 0, OpReady, ""));
  harness.fromClient(segment({legacyFrame(5, false, 1, OpQuery, queryBody(5, "SELECT 1"))}));

  const std::string large =
      segmentedFrame(5, true, 1, OpResult, voidResultBody() + std::string(300000, 'x'));
  // The first two segments of three.
  const size_t cut = 2 * (131071 + 6 + 4);
  ASSERT_GT(large.size(), cut);
  harness.fromServer(large.substr(0, cut));
  harness.fromClient(segment({legacyFrame(5, false, 2, OpQuery, queryBody(5, "forbidden"))}));
  EXPECT_EQ(1, harness.filter_->session().pendingLocalReplies());
  harness.fromServer(large.substr(cut));
  EXPECT_EQ(0, harness.filter_->session().pendingLocalReplies());

  const std::string expected =
      legacyFrame(5, true, 0, OpReady, "") + large +
      segment({legacyFrame(5, true, 2, OpError, errorBody(5, Unauthorized, RejectMessage))});
  EXPECT_TRUE(expected == harness.downstream_);
  EXPECT_EQ(3, harness.stats().response_segments_.value());
}

// With both directions owned, a frame spanning segments is written again exactly as it came.
TEST(CqlFilterTest, RebuildsAFrameSpanningSegments) {
  SessionOptions options;
  options.rebuild_requests_ = true;
  options.rebuild_responses_ = true;
  FilterHarness harness(options);
  const std::string startup = legacyFrame(5, false, 0, OpStartup, startupBody());
  const std::string ready = legacyFrame(5, true, 0, OpReady, "");
  const std::string query =
      segmentedFrame(5, false, 1, OpQuery, queryBody(5, std::string(200000, 'q')));
  const std::string result =
      segmentedFrame(5, true, 1, OpResult, voidResultBody() + std::string(300000, 'x'));
  harness.fromClient(startup);
  harness.fromServer(ready);
  harness.clientInPieces(query, 50000);
  harness.serverInPieces(result, 70000);
  EXPECT_TRUE(startup + query == harness.upstream_);
  EXPECT_TRUE(ready + result == harness.downstream_);
  EXPECT_EQ(0, harness.continued_);
}

// The end of the client's stream reaches tcp_proxy even when the filter owns the direction and
// has no bytes to forward.
TEST(CqlFilterTest, EndStreamIsForwardedWhenRequestsAreOwned) {
  SessionOptions options;
  options.rebuild_requests_ = true;
  FilterHarness harness(options);
  harness.fromClient(legacyFrame(4, false, 0, OpOptions, ""));
  EXPECT_FALSE(harness.upstream_end_stream_);
  Buffer::OwnedImpl empty;
  EXPECT_EQ(Network::FilterStatus::StopIteration, harness.fromClient(empty, true));
  EXPECT_TRUE(harness.upstream_end_stream_);
}

// A client that keeps sending after a v5 STARTUP, before the server answered: the codec cannot
// know the framing of those bytes yet and holds them. When the filter owns the request stream it
// must hand them on as soon as the answer has settled the framing.
TEST(CqlFilterTest, RequestsHeldDuringStartupAreReleasedByTheAnswer) {
  SessionOptions options;
  options.rebuild_requests_ = true;
  FilterHarness harness(options);
  const std::string startup = legacyFrame(5, false, 0, OpStartup, startupBody());
  const std::string query = segment({legacyFrame(5, false, 1, OpQuery, queryBody(5, "SELECT 1"))});
  harness.fromClient(startup + query);
  EXPECT_EQ(startup, harness.upstream_);
  harness.fromServer(legacyFrame(5, true, 0, OpReady, ""));
  EXPECT_EQ(startup + query, harness.upstream_);
  EXPECT_EQ(1, harness.stats().request_query_.value());
}

} // namespace
} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
