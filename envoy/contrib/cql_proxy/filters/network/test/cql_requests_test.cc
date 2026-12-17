#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

#include "contrib/cql_proxy/filters/network/source/cql_filter.h"
#include "contrib/cql_proxy/filters/network/source/cql_requests.h"
#include "contrib/cql_proxy/filters/network/source/cql_session.h"
#include "contrib/cql_proxy/filters/network/source/cql_topology_config.h"
#include "contrib/cql_proxy/filters/network/test/cql_filter_harness.h"
#include "contrib/cql_proxy/filters/network/test/cql_test_utils.h"
#include "gtest/gtest.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {
namespace {

// Observability (PLAN.md section 6.2 of the cql-envoy repository): the record the filter keeps of
// every request, the statistics made from the records, and the per-request access log.

constexpr uint8_t OpError = 0x00;
constexpr uint8_t OpStartup = 0x01;
constexpr uint8_t OpReady = 0x02;
constexpr uint8_t OpAuthenticate = 0x03;
constexpr uint8_t OpQuery = 0x07;
constexpr uint8_t OpResult = 0x08;
constexpr uint8_t OpPrepare = 0x09;
constexpr uint8_t OpExecute = 0x0A;
constexpr uint8_t OpRegister = 0x0B;
constexpr uint8_t OpEvent = 0x0C;
constexpr uint8_t OpBatch = 0x0D;
constexpr uint8_t OpAuthResponse = 0x0F;
constexpr uint8_t OpAuthSuccess = 0x10;

constexpr uint8_t FlagCompression = 0x01;
constexpr uint8_t FlagTracing = 0x02;
constexpr uint8_t FlagCustomPayload = 0x04;
constexpr uint8_t FlagWarning = 0x08;

using std::chrono::microseconds;

std::string query(uint8_t version, int16_t stream, const std::string& statement) {
  return legacyFrame(version, false, stream, OpQuery, queryBody(version, statement));
}

std::string result(uint8_t version, int16_t stream, const std::string& body) {
  return legacyFrame(version, true, stream, OpResult, body);
}

// After the handshake a v5 connection carries segments.
std::string wrap(uint8_t version, const std::vector<std::string>& frames) {
  if (version >= 5) {
    return segment(frames);
  }
  std::string out;
  for (const std::string& frame : frames) {
    out += frame;
  }
  return out;
}

// ---- the session's records ----

// Keeps a copy of every record the session completes.
class RecordingCallbacks : public SessionCallbacks {
public:
  void onRequestFrame(const cql::FrameHeader&) override {}
  void onResponseFrame(const cql::FrameHeader&) override {}
  void onUnsupportedVersion(cql::Direction, const cql::FrameHeader&) override {}
  void onStartupAccepted(uint8_t) override {}
  void onAuthResult(bool) override {}
  void onErrorResponse(const cql::FrameHeader&, int32_t) override {}
  void onSegment(cql::Direction, uint32_t) override {}
  void onLocalReply(const cql::FrameHeader&, int32_t) override {}
  void onRequestComplete(const RequestRecord& record) override { records_.push_back(record); }
  void onRequestUntracked(const cql::FrameHeader& header) override {
    untracked_.push_back(header.stream);
  }
  void onResponseUnmatched(const cql::FrameHeader& header) override {
    unmatched_.push_back(header.stream);
  }
  void onTopologyOutcome(const cql::FrameHeader&, const cql::topology::Outcome&) override {}
  void onStatementAnalyzed(const cql::FrameHeader&, const cql::analyzer::Analysis&) override {}

  std::vector<RequestRecord> records_;
  std::vector<int16_t> untracked_;
  std::vector<int16_t> unmatched_;
};

// A session with a clock that the test moves.
class SessionRig {
public:
  explicit SessionRig(const SessionOptions& options = {}) : session_(options, callbacks_) {}

  void advance(int64_t us) { now_ += microseconds(us); }
  void client(const std::string& bytes) {
    session_.setTime(now_);
    EXPECT_TRUE(session_.onRequestData(cql::asBytes(bytes))) << session_.error().message;
  }
  void server(const std::string& bytes) {
    session_.setTime(now_);
    EXPECT_TRUE(session_.onResponseData(cql::asBytes(bytes))) << session_.error().message;
  }
  // Microseconds since the rig was made.
  int64_t at(RequestTime time) const {
    return std::chrono::duration_cast<microseconds>(time - start_).count();
  }
  const std::vector<RequestRecord>& records() const { return callbacks_.records_; }

  RecordingCallbacks callbacks_;
  Session session_;
  const RequestTime start_{std::chrono::seconds(1000)};
  RequestTime now_{start_};
};

SessionOptions capturing() {
  SessionOptions options;
  options.capture_request_fields_ = true;
  return options;
}

TEST(CqlRequestsTest, RecordFollowsARequestAndItsResponse) {
  SessionRig rig;
  // The request arrives in two buffers, 30 microseconds apart.
  const std::string request = query(4, 7, "SELECT * FROM ks.t");
  rig.advance(100);
  rig.client(request.substr(0, 12));
  EXPECT_EQ(1, rig.session_.requestsInFlight());
  rig.advance(30);
  rig.client(request.substr(12));
  // The response starts 400 microseconds later and takes another 250 to arrive.
  const std::string response = result(4, 7, voidResultBody() + std::string(5000, 'r'));
  rig.advance(400);
  rig.server(response.substr(0, 1000));
  EXPECT_EQ(0, rig.records().size());
  rig.advance(250);
  rig.server(response.substr(1000));

  ASSERT_EQ(1, rig.records().size());
  EXPECT_EQ(0, rig.session_.requestsInFlight());
  const RequestRecord& record = rig.records()[0];
  EXPECT_TRUE(RequestOutcome::Response == record.outcome_);
  EXPECT_EQ(7, record.stream_);
  EXPECT_EQ(4, record.version_);
  EXPECT_EQ(OpQuery, record.opcode_);
  EXPECT_EQ(request.size(), record.request_bytes_);
  EXPECT_EQ(response.size(), record.response_bytes_);
  EXPECT_EQ(100, rig.at(record.request_start_));
  EXPECT_EQ(130, rig.at(record.request_end_));
  EXPECT_EQ(530, rig.at(record.response_start_));
  EXPECT_EQ(780, rig.at(record.response_end_));
  // First request byte to last response byte, and request forwarded to first response byte.
  ASSERT_TRUE(record.duration().has_value());
  EXPECT_EQ(680, record.duration()->count());
  ASSERT_TRUE(record.upstreamDuration().has_value());
  EXPECT_EQ(400, record.upstreamDuration()->count());
  ASSERT_TRUE(record.response_opcode_.has_value());
  EXPECT_EQ(OpResult, *record.response_opcode_);
  // The kind of a result is read as it streams by.
  ASSERT_TRUE(record.result_kind_.has_value());
  EXPECT_EQ(1, *record.result_kind_);
  EXPECT_FALSE(record.error_code_.has_value());
  EXPECT_FALSE(record.failed());
  // The consistency level is only read when something wants it.
  EXPECT_FALSE(record.consistency_.has_value());
}

// A frame that starts in the buffer that ends another starts when that buffer arrived, and one
// that is cut by the end of a buffer started when its first byte arrived.
TEST(CqlRequestsTest, StartTimesOfFramesThatShareBuffers) {
  SessionRig rig;
  const std::string first = query(4, 1, "SELECT 1");
  const std::string second = query(4, 2, "SELECT 2");
  const std::string third = query(4, 3, "SELECT 3");
  rig.advance(100);
  rig.client(first.substr(0, 20));
  rig.advance(100);
  // The rest of the first, the second, and five bytes of the third: not even a header.
  rig.client(first.substr(20) + second + third.substr(0, 5));
  rig.advance(100);
  rig.client(third.substr(5));
  rig.advance(100);
  const std::string results = result(4, 1, voidResultBody()) + result(4, 2, voidResultBody()) +
                              result(4, 3, voidResultBody());
  rig.server(results.substr(0, results.size() - 4));
  rig.advance(100);
  rig.server(results.substr(results.size() - 4));

  ASSERT_EQ(3, rig.records().size());
  EXPECT_EQ(100, rig.at(rig.records()[0].request_start_));
  EXPECT_EQ(200, rig.at(rig.records()[0].request_end_));
  EXPECT_EQ(200, rig.at(rig.records()[1].request_start_));
  EXPECT_EQ(200, rig.at(rig.records()[1].request_end_));
  EXPECT_EQ(200, rig.at(rig.records()[2].request_start_));
  EXPECT_EQ(300, rig.at(rig.records()[2].request_end_));
  for (const RequestRecord& record : rig.records()) {
    EXPECT_EQ(400, rig.at(record.response_start_));
  }
  EXPECT_EQ(400, rig.at(rig.records()[1].response_end_));
  EXPECT_EQ(500, rig.at(rig.records()[2].response_end_));
}

// Responses come back in any order; each closes the record of its own stream.
TEST(CqlRequestsTest, ResponsesOutOfOrder) {
  for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
    SCOPED_TRACE(static_cast<int>(version));
    SessionRig rig;
    rig.client(legacyFrame(version, false, 0, OpStartup, startupBody()));
    rig.server(legacyFrame(version, true, 0, OpReady, ""));
    ASSERT_EQ(1, rig.records().size());

    rig.advance(10);
    rig.client(wrap(version, {query(version, 1, "SELECT 1"), query(version, 2, "SELECT 2")}));
    rig.advance(10);
    rig.client(wrap(version, {query(version, 3, "SELECT 3")}));
    EXPECT_EQ(3, rig.session_.requestsInFlight());
    rig.advance(100);
    rig.server(wrap(version, {result(version, 3, voidResultBody())}));
    rig.advance(100);
    rig.server(wrap(
        version, {result(version, 1, voidResultBody()),
                  legacyFrame(version, true, 2, OpError, errorBody(version, 0x2200, "invalid"))}));

    ASSERT_EQ(4, rig.records().size());
    EXPECT_EQ(3, rig.records()[1].stream_);
    EXPECT_EQ(100, rig.records()[1].duration()->count());
    EXPECT_EQ(1, rig.records()[2].stream_);
    EXPECT_EQ(210, rig.records()[2].duration()->count());
    EXPECT_EQ(2, rig.records()[3].stream_);
    EXPECT_EQ(210, rig.records()[3].duration()->count());
    ASSERT_TRUE(rig.records()[3].error_code_.has_value());
    EXPECT_EQ(0x2200, *rig.records()[3].error_code_);
    EXPECT_TRUE(rig.records()[3].failed());
    EXPECT_FALSE(rig.records()[3].result_kind_.has_value());
    EXPECT_EQ(0, rig.session_.requestsInFlight());
  }
}

// Drivers reuse stream ids, some for nearly every request. A record is closed before the id gets
// a new one; a request whose response never came is closed by the next request on its id.
TEST(CqlRequestsTest, StreamReuse) {
  SessionRig rig;
  for (int round = 0; round < 3; round++) {
    rig.advance(50);
    rig.client(query(4, 0, "SELECT 1"));
    rig.advance(20);
    rig.server(result(4, 0, voidResultBody()));
  }
  ASSERT_EQ(3, rig.records().size());
  for (const RequestRecord& record : rig.records()) {
    EXPECT_TRUE(RequestOutcome::Response == record.outcome_);
    EXPECT_EQ(20, record.duration()->count());
  }

  rig.client(query(4, 0, "SELECT 1"));
  rig.advance(500);
  // No response, and the id is used again.
  rig.client(legacyFrame(4, false, 0, OpPrepare, prepareBody(4, "SELECT 2")));
  ASSERT_EQ(4, rig.records().size());
  EXPECT_TRUE(RequestOutcome::Superseded == rig.records()[3].outcome_);
  EXPECT_EQ(OpQuery, rig.records()[3].opcode_);
  EXPECT_FALSE(rig.records()[3].duration().has_value());
  EXPECT_TRUE(rig.records()[3].failed());
  EXPECT_EQ(1, rig.session_.requestsInFlight());

  rig.advance(5);
  rig.server(result(4, 0, voidResultBody()));
  ASSERT_EQ(5, rig.records().size());
  EXPECT_EQ(OpPrepare, rig.records()[4].opcode_);
  EXPECT_EQ(5, rig.records()[4].duration()->count());
}

TEST(CqlRequestsTest, ConnectionCloseEndsTheRequestsInFlight) {
  SessionRig rig;
  rig.client(query(4, 1, "SELECT 1") + query(4, 2, "SELECT 2"));
  rig.advance(10);
  rig.server(result(4, 1, voidResultBody()));
  // Half of a third request.
  rig.client(query(4, 3, "SELECT 3").substr(0, 11));
  EXPECT_EQ(2, rig.session_.requestsInFlight());
  rig.session_.finish();
  EXPECT_EQ(0, rig.session_.requestsInFlight());
  ASSERT_EQ(3, rig.records().size());
  EXPECT_EQ(2, rig.records()[1].stream_);
  EXPECT_TRUE(RequestOutcome::ConnectionClosed == rig.records()[1].outcome_);
  EXPECT_TRUE(rig.records()[1].request_complete_);
  EXPECT_FALSE(rig.records()[1].response_started_);
  EXPECT_EQ(3, rig.records()[2].stream_);
  EXPECT_FALSE(rig.records()[2].request_complete_);
  EXPECT_TRUE(rig.records()[2].failed());
  rig.session_.finish();
  EXPECT_EQ(3, rig.records().size());
}

// Up to 32768 stream ids can be in flight on a connection. The filter follows a bounded number;
// the rest is forwarded without a record and counted.
TEST(CqlRequestsTest, TheNumberOfRequestsFollowedIsBounded) {
  SessionOptions options;
  options.max_tracked_requests_ = 2;
  SessionRig rig(options);
  rig.client(query(4, 1, "SELECT 1") + query(4, 2, "SELECT 2") + query(4, 3, "SELECT 3"));
  EXPECT_EQ(2, rig.session_.requestsInFlight());
  ASSERT_EQ(1, rig.callbacks_.untracked_.size());
  EXPECT_EQ(3, rig.callbacks_.untracked_[0]);

  // The response to the request that was not followed matches nothing.
  rig.server(result(4, 3, voidResultBody()));
  ASSERT_EQ(1, rig.callbacks_.unmatched_.size());
  EXPECT_EQ(3, rig.callbacks_.unmatched_[0]);
  EXPECT_EQ(0, rig.records().size());

  // With one of the two answered there is room again.
  rig.server(result(4, 1, voidResultBody()));
  rig.client(query(4, 4, "SELECT 4"));
  EXPECT_EQ(2, rig.session_.requestsInFlight());
  EXPECT_EQ(1, rig.callbacks_.untracked_.size());
  // Reusing a stream id that is on record takes no extra room.
  rig.client(query(4, 2, "SELECT 2"));
  EXPECT_EQ(2, rig.session_.requestsInFlight());
  EXPECT_EQ(1, rig.callbacks_.untracked_.size());
}

// An EVENT is pushed by the server: it is reported, has no request and disturbs none.
TEST(CqlRequestsTest, EventsHaveNoRequest) {
  SessionRig rig;
  rig.client(legacyFrame(4, false, 1, OpRegister, registerBody()));
  rig.server(legacyFrame(4, true, 1, OpReady, ""));
  rig.client(query(4, 2, "SELECT 1"));
  rig.advance(40);
  const std::string event =
      legacyFrame(4, true, -1, OpEvent, nodeEventBody("STATUS_CHANGE", "UP", "10.0.0.1", 9042));
  rig.server(event);
  ASSERT_EQ(2, rig.records().size());
  const RequestRecord& record = rig.records()[1];
  EXPECT_TRUE(RequestOutcome::Event == record.outcome_);
  EXPECT_EQ(-1, record.stream_);
  EXPECT_EQ(OpEvent, record.opcode_);
  EXPECT_EQ(event.size(), record.response_bytes_);
  EXPECT_FALSE(record.duration().has_value());
  EXPECT_FALSE(record.upstreamDuration().has_value());
  EXPECT_FALSE(record.failed());
  EXPECT_EQ(1, rig.session_.requestsInFlight());
  EXPECT_EQ(0, rig.callbacks_.unmatched_.size());
}

// The consistency level of QUERY and EXECUTE and the prepared id are read from the bodies as
// they stream by, however the bytes are cut.
TEST(CqlRequestsTest, RequestFields) {
  const std::string id = "0123456789abcdef";
  for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
    for (const size_t piece : {size_t{1}, size_t{5}, size_t{1} << 20}) {
      SCOPED_TRACE(static_cast<int>(version));
      SCOPED_TRACE(piece);
      SessionRig rig(capturing());
      const auto client = [&](const std::string& bytes) {
        for (size_t pos = 0; pos < bytes.size(); pos += piece) {
          rig.client(bytes.substr(pos, piece));
        }
      };
      const auto server = [&](const std::string& bytes) {
        for (size_t pos = 0; pos < bytes.size(); pos += piece) {
          rig.server(bytes.substr(pos, piece));
        }
      };
      client(legacyFrame(version, false, 0, OpStartup, startupBody()));
      server(legacyFrame(version, true, 0, OpReady, ""));

      // QUERY, with a statement long enough to span many pieces. queryBody() sets consistency
      // ONE.
      client(wrap(version,
                  {query(version, 1, "SELECT * FROM ks.t WHERE k = " + std::string(300, '1'))}));
      server(wrap(version, {result(version, 1, voidResultBody())}));
      // PREPARE: the id comes back in the result, behind a warning as Cassandra attaches one to
      // every PREPARE made under USE. Small enough to be buffered, and too large for that.
      for (const size_t padding : {size_t{0}, size_t{3000}}) {
        client(wrap(version, {legacyFrame(version, false, 2, OpPrepare,
                                          prepareBody(version, "SELECT * FROM t WHERE k = ?"))}));
        server(wrap(version, {legacyFrameWithFlags(
                                 version, true, 2, OpResult, FlagWarning | FlagTracing,
                                 std::string(16, 't') +
                                     warningsPrefix({"a warning", std::string(padding, 'w')}) +
                                     preparedResultBody(version, id, "t"))}));
      }
      // EXECUTE, with a custom payload in front of the message.
      client(wrap(version, {legacyFrameWithFlags(version, false, 3, OpExecute, FlagCustomPayload,
                                                 customPayloadPrefix("key", "value") +
                                                     executeBody(version, id))}));
      server(wrap(version, {result(version, 3, voidResultBody())}));
      // BATCH: its consistency level sits behind all its statements and is not read.
      client(wrap(version, {legacyFrame(version, false, 4, OpBatch, std::string(40, '\0'))}));
      server(wrap(version, {result(version, 4, voidResultBody())}));

      ASSERT_EQ(6, rig.records().size());
      const RequestRecord& queried = rig.records()[1];
      ASSERT_TRUE(queried.consistency_.has_value());
      EXPECT_EQ(1, *queried.consistency_);
      EXPECT_EQ("", queried.prepared_id_);
      EXPECT_EQ(1, *queried.result_kind_);
      for (const size_t index : {size_t{2}, size_t{3}}) {
        const RequestRecord& prepared = rig.records()[index];
        EXPECT_EQ(OpPrepare, prepared.opcode_);
        EXPECT_FALSE(prepared.consistency_.has_value());
        ASSERT_TRUE(prepared.result_kind_.has_value());
        EXPECT_EQ(4, *prepared.result_kind_);
        EXPECT_EQ(id, prepared.prepared_id_);
      }
      const RequestRecord& executed = rig.records()[4];
      ASSERT_TRUE(executed.consistency_.has_value());
      EXPECT_EQ(1, *executed.consistency_);
      EXPECT_EQ(id, executed.prepared_id_);
      EXPECT_FALSE(rig.records()[5].consistency_.has_value());
      EXPECT_EQ(OpBatch, rig.records()[5].opcode_);
    }
  }
}

// A v3/v4 body that is compressed as a whole cannot be read as it streams by: the fields stay
// unknown rather than wrong.
TEST(CqlRequestsTest, CompressedBodiesAreNotScanned) {
  SessionRig rig(capturing());
  rig.client(legacyFrameWithFlags(4, false, 1, OpQuery, FlagCompression, std::string(50, 'z')));
  rig.server(legacyFrameWithFlags(4, true, 1, OpResult, FlagCompression, std::string(2000, 'z')));
  ASSERT_EQ(1, rig.records().size());
  EXPECT_FALSE(rig.records()[0].consistency_.has_value());
  EXPECT_FALSE(rig.records()[0].result_kind_.has_value());
}

TEST(CqlRequestsTest, FieldScanner) {
  FieldScanner scanner;
  cql::FrameHeader header;
  header.version = 4;
  header.opcode = OpQuery;
  // Ends before the consistency level: nothing is found, nothing is made up.
  const std::string body = queryBody(4, "SELECT 1");
  scanner.start(header);
  scanner.feed(cql::asBytes(body.substr(0, body.size() - 3)));
  EXPECT_FALSE(scanner.done());
  EXPECT_FALSE(scanner.consistency().has_value());
  scanner.feed(cql::asBytes(body.substr(body.size() - 3)));
  EXPECT_TRUE(scanner.done());
  EXPECT_EQ(1, *scanner.consistency());

  // A negative statement length is not followed.
  scanner.start(header);
  scanner.feed(cql::asBytes(std::string("\xff\xff\xff\xff\x00\x01", 6)));
  EXPECT_TRUE(scanner.done());
  EXPECT_FALSE(scanner.consistency().has_value());

  // A prepared id longer than what is kept is cut, and the scan goes on behind it.
  header.opcode = OpExecute;
  scanner.start(header);
  scanner.feed(cql::asBytes(executeBody(4, std::string(100, 'i'))));
  EXPECT_TRUE(scanner.done());
  EXPECT_EQ(FieldScanner::MaxPreparedIdSize, scanner.preparedId().size());
  EXPECT_EQ(1, *scanner.consistency());

  // Opcodes without fields of interest, and versions the codec does not know, are left alone.
  header.opcode = OpBatch;
  scanner.start(header);
  EXPECT_TRUE(scanner.done());
  header.opcode = OpQuery;
  header.version = 0x42;
  scanner.start(header);
  EXPECT_TRUE(scanner.done());

  // A result with a null value in its custom payload.
  header.version = 4;
  header.opcode = OpResult;
  header.response = true;
  header.flags = FlagCustomPayload;
  scanner.start(header);
  scanner.feed(
      cql::asBytes(std::string("\x00\x01\x00\x01k\xff\xff\xff\xff", 9) + voidResultBody()));
  EXPECT_TRUE(scanner.done());
  EXPECT_EQ(1, *scanner.resultKind());
}

// ---- statistics ----

TEST(CqlRequestsTest, LatencyHistogramsAndGauges) {
  ConfigHolder config;
  {
    FilterHarness harness(config);
    const CqlProxyStats& stats = harness.stats();
    harness.fromClient(legacyFrame(4, false, 0, OpStartup, startupBody("A driver")));
    EXPECT_EQ(1, stats.request_active_.value());
    harness.advanceTime(microseconds(300));
    harness.fromServer(legacyFrame(4, true, 0, OpReady, ""));
    EXPECT_EQ(0, stats.request_active_.value());
    EXPECT_EQ(1, stats.cx_active_v4_.value());
    EXPECT_EQ(0, stats.cx_active_v5_.value());
    EXPECT_EQ(1, stats.compression_none_.value());

    const std::string requests = query(4, 1, "SELECT 1") + query(4, 2, "SELECT 2");
    harness.fromClient(requests);
    EXPECT_EQ(2, stats.request_active_.value());
    harness.advanceTime(microseconds(1500));
    const std::string first = result(4, 2, voidResultBody() + std::string(3000, 'r'));
    harness.fromServer(first.substr(0, 100));
    harness.advanceTime(microseconds(700));
    harness.fromServer(first.substr(100));
    EXPECT_EQ(1, stats.request_active_.value());
    harness.advanceTime(microseconds(50));
    const std::string second = legacyFrame(4, true, 1, OpError, errorBody(4, 0x1200, "timeout"));
    harness.fromServer(second);
    EXPECT_EQ(0, stats.request_active_.value());

    // Total: first request byte to last response byte. Upstream: request forwarded to first
    // response byte. In microseconds.
    EXPECT_EQ((std::vector<uint64_t>{300, 2200, 2250}), config.histogramValues("request_time"));
    EXPECT_EQ((std::vector<uint64_t>{300, 1500, 2250}),
              config.histogramValues("request_upstream_time"));
    EXPECT_EQ((std::vector<uint64_t>{2200, 2250}), config.histogramValues("request_query_time"));
    EXPECT_EQ((std::vector<uint64_t>{1500, 2250}),
              config.histogramValues("request_query_upstream_time"));
    EXPECT_EQ((std::vector<uint64_t>{300}), config.histogramValues("request_startup_time"));
    EXPECT_EQ(0, config.histogramValues("request_execute_time").size());

    EXPECT_EQ(1, stats.result_void_.value());
    EXPECT_EQ(1, stats.error_code_read_timeout_.value());
    EXPECT_EQ(1, stats.error_timeout_.value());
    EXPECT_EQ(0, stats.error_code_write_timeout_.value());
    // What was decoded, by direction.
    EXPECT_EQ(legacyFrame(4, false, 0, OpStartup, startupBody("A driver")).size() + requests.size(),
              stats.request_bytes_.value());
    EXPECT_EQ(legacyFrame(4, true, 0, OpReady, "").size() + first.size() + second.size(),
              stats.response_bytes_.value());

    // A request without an answer when the connection ends.
    harness.fromClient(query(4, 3, "SELECT 3"));
    EXPECT_EQ(1, stats.request_active_.value());
    harness.closeConnection();
    EXPECT_EQ(0, stats.request_active_.value());
    EXPECT_EQ(1, stats.request_unanswered_.value());
    EXPECT_EQ(1, stats.cx_active_v4_.value());
    harness.destroyFilter();
  }
  EXPECT_EQ(0, config.config_->stats().cx_active_v4_.value());
  EXPECT_EQ(0, config.config_->stats().cx_active_.value());
  EXPECT_EQ(0, config.config_->stats().request_active_.value());
}

// What the filter publishes about the connection as dynamic metadata, for tcp_proxy's access log
// entry of the connection.
TEST(CqlRequestsTest, ConnectionMetadata) {
  FilterHarness harness;
  harness.fromClient(legacyFrame(5, false, 0, OpStartup, startupBody("A driver")));
  harness.fromServer(legacyFrame(5, true, 0, OpAuthenticate, std::string("\0\x01x", 3)));
  EXPECT_EQ(5, harness.metadataNumber("protocol_version"));
  EXPECT_EQ("none", harness.metadataString("compression"));
  EXPECT_EQ("A driver", harness.metadataString("driver_name"));
  EXPECT_EQ("", harness.metadataString("role"));
  harness.fromClient(
      segment({legacyFrame(5, false, 1, OpAuthResponse, authResponseBody("alice", "secret"))}));
  harness.fromServer(segment({legacyFrame(5, true, 1, OpAuthSuccess, std::string(4, '\xff'))}));
  EXPECT_EQ("alice", harness.metadataString("role"));

  harness.fromClient(segment({query(5, 2, "USE ks1"), query(5, 3, "SELEKT")}));
  harness.fromServer(
      segment({result(5, 2, setKeyspaceBody("ks1")),
               legacyFrame(5, true, 3, OpError, errorBody(5, 0x2000, "syntax error"))}));
  harness.closeConnection();
  EXPECT_EQ("ks1", harness.metadataString("keyspace"));
  EXPECT_EQ(4, harness.metadataNumber("requests"));
  EXPECT_EQ(1, harness.metadataNumber("requests_failed"));
}

// ---- access log ----

// Every command of the filter, so that each entry below shows what each prints.
const char LogFormat[] =
    "%CQL_OPCODE% stream=%CQL_STREAM% v%CQL_PROTOCOL_VERSION% role=%CQL_ROLE% "
    "ks=%CQL_KEYSPACE% cl=%CQL_CONSISTENCY% outcome=%CQL_OUTCOME% rs=%CQL_RESPONSE_OPCODE% "
    "result=%CQL_RESULT_KIND% error=%CQL_ERROR_CODE%/%CQL_ERROR_NAME% "
    "bytes=%CQL_REQUEST_BYTES%/%CQL_RESPONSE_BYTES% us=%CQL_DURATION%/%CQL_UPSTREAM_DURATION% "
    "id=%CQL_PREPARED_ID% rewritten=%CQL_TOPOLOGY_REWRITTEN% "
    "driver=%CQL_DRIVER_NAME%/%CQL_DRIVER_VERSION% compression=%CQL_COMPRESSION% node=%CQL_NODE%";

HarnessOptions logging() {
  HarnessOptions options;
  options.log_format_ = LogFormat;
  return options;
}

// The size of a frame with this body.
std::string frameSize(const std::string& body) { return std::to_string(9 + body.size()); }

TEST(CqlRequestsTest, AccessLogEntries) {
  for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
    SCOPED_TRACE(static_cast<int>(version));
    const std::string v = std::to_string(version);
    const std::string tail = " driver=A driver/- compression=none node=-";
    FilterHarness harness(logging());
    std::vector<std::string>& lines = harness.logLines();

    // The handshake.
    const std::string startup = startupBody("A driver");
    harness.fromClient(legacyFrame(version, false, 0, OpStartup, startup));
    harness.advanceTime(microseconds(250));
    const std::string authenticate("\0\x01x", 3);
    harness.fromServer(legacyFrame(version, true, 0, OpAuthenticate, authenticate));
    ASSERT_EQ(1, lines.size());
    EXPECT_EQ("STARTUP stream=0 v" + v +
                  " role=- ks=- cl=- outcome=response rs=AUTHENTICATE result=- error=-/- bytes=" +
                  frameSize(startup) + "/" + frameSize(authenticate) +
                  " us=250/250 id=- rewritten=false" + tail,
              lines[0]);
    const std::string credentials = authResponseBody("alice", "secret");
    harness.fromClient(
        wrap(version, {legacyFrame(version, false, 1, OpAuthResponse, credentials)}));
    harness.fromServer(
        wrap(version, {legacyFrame(version, true, 1, OpAuthSuccess, std::string(4, '\xff'))}));
    ASSERT_EQ(2, lines.size());
    // The role is known when the entry of the AUTH_RESPONSE is written. Nothing of the token is.
    EXPECT_EQ("AUTH_RESPONSE stream=1 v" + v +
                  " role=alice ks=- cl=- outcome=response rs=AUTH_SUCCESS result=- error=-/- "
                  "bytes=" +
                  frameSize(credentials) + "/13 us=0/0 id=- rewritten=false" + tail,
              lines[1]);
    EXPECT_TRUE(lines[1].find("secret") == std::string::npos);

    // USE, then a query that takes 1.2 ms on the server and 0.3 ms to stream back.
    const std::string use = queryBody(version, "USE ks1");
    harness.fromClient(wrap(version, {legacyFrame(version, false, 2, OpQuery, use)}));
    harness.fromServer(wrap(version, {result(version, 2, setKeyspaceBody("ks1"))}));
    const std::string select = queryBody(version, "SELECT * FROM t WHERE secret = 'hunter2'");
    harness.fromClient(wrap(version, {legacyFrame(version, false, 3, OpQuery, select)}));
    harness.advanceTime(microseconds(1200));
    const std::string rows =
        voidResultBody().substr(0, 3) + std::string("\x02", 1) + std::string(300000, 'r');
    const std::string response =
        version >= 5 ? segmentedFrame(version, true, 3, OpResult, rows) : result(version, 3, rows);
    harness.fromServer(response.substr(0, 1000));
    harness.advanceTime(microseconds(300));
    harness.fromServer(response.substr(1000));
    ASSERT_EQ(4, lines.size());
    EXPECT_EQ("QUERY stream=2 v" + v +
                  " role=alice ks=ks1 cl=ONE outcome=response rs=RESULT result=Set_keyspace "
                  "error=-/- bytes=" +
                  frameSize(use) + "/" + frameSize(setKeyspaceBody("ks1")) +
                  " us=0/0 id=- rewritten=false" + tail,
              lines[2]);
    EXPECT_EQ("QUERY stream=3 v" + v +
                  " role=alice ks=ks1 cl=ONE outcome=response rs=RESULT result=Rows error=-/- "
                  "bytes=" +
                  frameSize(select) + "/" + frameSize(rows) + " us=1500/1200 id=- rewritten=false" +
                  tail,
              lines[3]);
    // No statement text and nothing a client bound reaches the log.
    EXPECT_TRUE(lines[3].find("hunter2") == std::string::npos);

    // PREPARE and EXECUTE carry the id of the statement.
    const std::string id("\x01\x23\x45\x67\x89\xab\xcd\xef", 8);
    const std::string prepare = prepareBody(version, "SELECT * FROM t WHERE k = ?");
    harness.fromClient(wrap(version, {legacyFrame(version, false, 4, OpPrepare, prepare)}));
    harness.fromServer(wrap(version, {result(version, 4, preparedResultBody(version, id, "t"))}));
    const std::string execute = executeBody(version, id);
    harness.fromClient(wrap(version, {legacyFrame(version, false, 4, OpExecute, execute)}));
    const std::string unavailable = errorBody(version, 0x1000, "unavailable");
    harness.fromServer(wrap(version, {legacyFrame(version, true, 4, OpError, unavailable)}));
    ASSERT_EQ(6, lines.size());
    EXPECT_EQ("PREPARE stream=4 v" + v +
                  " role=alice ks=ks1 cl=- outcome=response rs=RESULT result=Prepared error=-/- "
                  "bytes=" +
                  frameSize(prepare) + "/" + frameSize(preparedResultBody(version, id, "t")) +
                  " us=0/0 id=0123456789abcdef rewritten=false" + tail,
              lines[4]);
    EXPECT_EQ("EXECUTE stream=4 v" + v +
                  " role=alice ks=ks1 cl=ONE outcome=response rs=ERROR result=- "
                  "error=0x1000/Unavailable bytes=" +
                  frameSize(execute) + "/" + frameSize(unavailable) +
                  " us=0/0 id=0123456789abcdef rewritten=false" + tail,
              lines[5]);

    // An EVENT has an entry of its own, without a request.
    harness.fromClient(wrap(version, {legacyFrame(version, false, 5, OpRegister, registerBody())}));
    harness.fromServer(wrap(version, {legacyFrame(version, true, 5, OpReady, "")}));
    const std::string event = schemaEventBody("ks2");
    harness.fromServer(wrap(version, {legacyFrame(version, true, -1, OpEvent, event)}));
    ASSERT_EQ(8, lines.size());
    EXPECT_EQ("EVENT stream=-1 v" + v +
                  " role=alice ks=ks1 cl=- outcome=event rs=EVENT result=- error=-/- bytes=-/" +
                  frameSize(event) + " us=-/- id=- rewritten=false" + tail,
              lines[7]);

    // A request whose stream id is taken over, and one that is in flight when the connection
    // ends.
    harness.fromClient(wrap(version, {query(version, 6, "SELECT 1")}));
    harness.fromClient(wrap(version, {query(version, 6, "SELECT 2")}));
    ASSERT_EQ(9, lines.size());
    EXPECT_EQ("QUERY stream=6 v" + v +
                  " role=alice ks=ks1 cl=ONE outcome=superseded rs=- result=- error=-/- bytes=" +
                  frameSize(queryBody(version, "SELECT 1")) + "/- us=-/- id=- rewritten=false" +
                  tail,
              lines[8]);
    harness.closeConnection();
    ASSERT_EQ(10, lines.size());
    EXPECT_EQ("QUERY stream=6 v" + v +
                  " role=alice ks=ks1 cl=ONE outcome=connection_closed rs=- result=- error=-/- "
                  "bytes=" +
                  frameSize(queryBody(version, "SELECT 2")) + "/- us=-/- id=- rewritten=false" +
                  tail,
              lines[9]);
  }
}

// A request the filter answers itself, and a result that topology rewriting replaced.
TEST(CqlRequestsTest, AccessLogOfLocalRepliesAndRewrites) {
  HarnessOptions options = logging();
  options.session_.reject_query_substring_ = "forbidden";
  std::string error;
  options.session_.topology_state_ =
      std::make_shared<cql::topology::TopologyState>(makeTopologySnapshot(
          "192.0.2.10", 9042,
          {{"11111111-1111-1111-1111-111111111111", "192.0.2.11", 9042, "10.0.0.1", 9042},
           {"22222222-2222-2222-2222-222222222222", "192.0.2.12", 9042, "10.0.0.2", 9042}},
          error));
  FilterHarness harness(options);
  harness.setUpstreamHost("10.0.0.1", 9042);
  std::vector<std::string>& lines = harness.logLines();
  harness.fromClient(legacyFrame(4, false, 0, OpStartup, startupBody("A driver")));
  harness.fromServer(legacyFrame(4, true, 0, OpReady, ""));

  harness.advanceTime(microseconds(10));
  harness.fromClient(query(4, 1, "SELECT * FROM forbidden.t"));
  ASSERT_EQ(2, lines.size());
  EXPECT_TRUE(lines[1].find("QUERY stream=1 v4 role=- ks=- cl=ONE outcome=local_reply rs=ERROR "
                            "result=- error=0x2100/Unauthorized") == 0)
      << lines[1];
  EXPECT_TRUE(lines[1].find(" us=0/- ") != std::string::npos) << lines[1];
  EXPECT_TRUE(lines[1].find(" node=11111111-1111-1111-1111-111111111111") != std::string::npos)
      << lines[1];

  harness.fromClient(query(4, 2, "SELECT * FROM system.peers_v2"));
  harness.fromServer(result(
      4, 2,
      peersResultBody(4, "peers_v2",
                      {{"22222222-2222-2222-2222-222222222222", "10.1.0.2", "10.0.0.2", 9042}})));
  ASSERT_EQ(3, lines.size());
  EXPECT_TRUE(lines[2].find("outcome=response rs=RESULT result=Rows") != std::string::npos)
      << lines[2];
  EXPECT_TRUE(lines[2].find(" rewritten=true ") != std::string::npos) << lines[2];
}

// Which requests are logged.
TEST(CqlRequestsTest, AccessLogSelection) {
  // Three requests: fast and fine, slow and fine, fast and failed. Then an EVENT and a request
  // that never gets an answer.
  const auto exchange = [](FilterHarness& harness) {
    harness.fromClient(query(4, 1, "SELECT 1"));
    harness.advanceTime(microseconds(100));
    harness.fromServer(result(4, 1, voidResultBody()));
    harness.fromClient(query(4, 2, "SELECT 2"));
    harness.advanceTime(microseconds(5000));
    harness.fromServer(result(4, 2, voidResultBody()));
    harness.fromClient(query(4, 3, "SELECT 3"));
    harness.advanceTime(microseconds(100));
    harness.fromServer(legacyFrame(4, true, 3, OpError, errorBody(4, 0x2200, "invalid")));
    harness.fromServer(legacyFrame(4, true, -1, OpEvent, schemaEventBody("ks")));
    harness.fromClient(query(4, 4, "SELECT 4"));
    harness.closeConnection();
  };
  HarnessOptions options;
  options.log_format_ = "%CQL_STREAM%";
  {
    FilterHarness harness(options);
    exchange(harness);
    EXPECT_EQ((std::vector<std::string>{"1", "2", "3", "-1", "4"}), harness.logLines());
  }
  {
    HarnessOptions errors = options;
    errors.log_errors_only_ = true;
    FilterHarness harness(errors);
    exchange(harness);
    EXPECT_EQ((std::vector<std::string>{"3", "4"}), harness.logLines());
  }
  {
    // A request without a response took at least until the connection ended.
    HarnessOptions slow = options;
    slow.log_min_duration_ = microseconds(1000);
    FilterHarness harness(slow);
    exchange(harness);
    EXPECT_EQ((std::vector<std::string>{"2", "4"}), harness.logLines());
  }
  {
    HarnessOptions sampled = options;
    sampled.log_sample_one_in_ = 2;
    FilterHarness harness(sampled);
    exchange(harness);
    EXPECT_EQ((std::vector<std::string>{"1", "3", "4"}), harness.logLines());
  }
  {
    // Without a logger nothing is written, and the request fields are not even read.
    FilterHarness harness;
    exchange(harness);
    EXPECT_EQ(0, harness.logLines().size());
    EXPECT_EQ(1, harness.stats().request_unanswered_.value());
  }
}

// Captured driver connections: every request gets exactly one entry and one latency sample.
TEST(CqlRequestsTest, CapturedConnections) {
  for (const char* name :
       {"gocql-v4/conn02", "gocql-v5/conn00", "java-negotiate/conn02", "gocql-v4-snappy/conn04",
        "java-v5-lz4/conn04", "node-negotiate/conn01", "gocql-v5-badcreds/conn00"}) {
    SCOPED_TRACE(name);
    CapturedConnection capture;
    ASSERT_TRUE(capture.load(readFixture(std::string(name) + ".request.bin"),
                             readFixture(std::string(name) + ".response.bin")))
        << capture.error();
    for (const bool pipelined : {false, true}) {
      SCOPED_TRACE(pipelined ? "many frames per buffer" : "one frame or segment per buffer");
      HarnessOptions options;
      options.log_format_ = "%CQL_OPCODE% %CQL_OUTCOME% %CQL_DURATION%";
      FilterHarness harness(options);
      for (const ReplayUnit& unit : pipelined ? capture.pipelined() : capture.lockstep()) {
        harness.advanceTime(microseconds(10));
        if (unit.request_) {
          harness.fromClient(unit.bytes_);
        } else {
          harness.fromServer(unit.bytes_);
        }
      }
      const CqlProxyStats& stats = harness.stats();
      const uint64_t events = stats.response_event_.value();
      const uint64_t answered = stats.response_total_.value() - events;
      EXPECT_EQ(capture.requestFrames(), stats.request_total_.value());
      EXPECT_EQ(0, stats.request_untracked_.value());
      EXPECT_EQ(0, stats.response_unmatched_.value());
      EXPECT_EQ(0, stats.request_superseded_.value());
      EXPECT_EQ(capture.requestFrames() - answered, stats.request_active_.value());
      // One latency sample per answered request, one entry per answered request and per event.
      EXPECT_EQ(answered, harness.config_.histogramValues("request_time").size());
      EXPECT_EQ(answered, harness.config_.histogramValues("request_upstream_time").size());
      EXPECT_EQ(answered + events, harness.logLines().size());
      for (const std::string& line : harness.logLines()) {
        // Every entry names its opcode, and every answered request has a duration.
        EXPECT_TRUE(line.find("- ") != 0) << line;
        if (line.find(" response ") != std::string::npos) {
          EXPECT_TRUE(line.back() != '-') << line;
        }
      }
      harness.closeConnection();
      EXPECT_EQ(0, stats.request_active_.value());
      EXPECT_EQ(capture.requestFrames() + events, harness.logLines().size());
      EXPECT_EQ(capture.requestFrames(), harness.metadataNumber("requests"));
    }
  }
}

} // namespace
} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
