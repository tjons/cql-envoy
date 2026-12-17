#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "envoy/common/pure.h"

#include "cql_analyzer/cache.h"
#include "cql_codec/connection.h"
#include "cql_codec/messages.h"
#include "cql_topology/tracker.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

// Everything in this file and in cql_session.cc depends only on the C++ standard library and on
// the Envoy-independent CQL libraries (codec, topology, analyzer). The Envoy filter in
// cql_filter.h feeds it bytes and turns its callbacks into stats and logs.

/**
 * What the filter knows about one client connection.
 */
struct ConnectionState {
  // Protocol version of the STARTUP the server accepted. Zero until then.
  uint8_t protocol_version_{0};
  // True once both directions use protocol v5 segments.
  bool v5_segments_{false};
  // Compression negotiated by STARTUP.
  cql::Compression compression_{cql::Compression::None};
  // True once the server answered the handshake with READY or AUTH_SUCCESS.
  bool ready_{false};
  // The role name from the SASL PLAIN token. Empty until the server answered AUTH_SUCCESS: a name
  // the server has not accepted is never exposed.
  std::string role_;
  // The keyspace in use, from the last Set_keyspace result.
  std::string keyspace_;
};

/**
 * Events of one connection, in wire order per direction.
 */
class SessionCallbacks {
public:
  virtual ~SessionCallbacks() = default;

  // A request or response frame header was decoded.
  virtual void onRequestFrame(const cql::FrameHeader& header) PURE;
  virtual void onResponseFrame(const cql::FrameHeader& header) PURE;
  // A frame with a protocol version the codec does not know is being forwarded untouched (drivers
  // probe with DSE versions and step down on the server's Protocol_error).
  virtual void onUnsupportedVersion(cql::Direction direction, const cql::FrameHeader& header) PURE;
  // The server accepted a STARTUP of this protocol version.
  virtual void onStartupAccepted(uint8_t version) PURE;
  // The server answered the authentication exchange.
  virtual void onAuthResult(bool success) PURE;
  // An ERROR frame from the server. `code` is -1 if the body could not be read.
  virtual void onErrorResponse(const cql::FrameHeader& header, int32_t code) PURE;
  // A protocol v5 segment ended; `frames` frames ended inside it.
  virtual void onSegment(cql::Direction direction, uint32_t frames) PURE;
  // The request was not forwarded; an ERROR with `error_code` was queued for the client.
  virtual void onLocalReply(const cql::FrameHeader& request, int32_t error_code) PURE;
  // Extension point (authorization): the statement of a QUERY or PREPARE was analyzed.
  virtual void onStatementAnalyzed(const cql::FrameHeader& request,
                                   const cql::analyzer::Analysis& analysis) PURE;
};

struct SessionOptions {
  // Largest frame body accepted in either direction.
  uint32_t max_frame_size_{cql::kDefaultMaxFrameSize};
  // Write the request (response) byte stream again frame by frame instead of letting the received
  // buffers pass. Needed to withhold or replace a frame.
  bool rebuild_requests_{false};
  bool rebuild_responses_{false};
  // Development switch: answer a QUERY whose text contains this string with Unauthorized instead
  // of forwarding it. Implies rebuild_requests_.
  std::string reject_query_substring_;
  // Extension point (topology rewriting, PLAN.md section 4.5). Null: disabled. Nothing creates
  // one yet. Implies rebuild_requests_ and rebuild_responses_.
  std::shared_ptr<cql::topology::TopologyState> topology_state_;
  // Extension point (authorization, PLAN.md sections 4.2 and 5). Null: disabled. Nothing
  // creates one yet.
  std::shared_ptr<cql::analyzer::StatementCache> statement_cache_;
};

/**
 * Writes one direction of a connection again from decoded frames, keeping the sender's protocol
 * v5 segmentation. Used when the filter owns a direction of the byte stream.
 */
class StreamRebuilder {
public:
  // A frame whose body follows in chunks.
  void beginStreamedFrame(const cql::FrameHeader& header, cql::Framing framing);
  void addChunk(cql::Bytes chunk, cql::Framing framing);
  // A complete frame. `header.length` is ignored; the size of `body` is written.
  void addFrame(const cql::FrameHeader& header, cql::Bytes body, cql::Framing framing);
  // The sender's segment ended. Returns false if what was collected for it cannot be written as
  // one segment of this kind.
  bool endSegment(bool self_contained, cql::Framing framing);

  // The bytes to forward. The caller takes them and clears the buffer.
  cql::Buffer& output() { return output_; }

private:
  void flushSegment(bool self_contained, cql::Framing framing);

  cql::Buffer output_;
  // Payload of the protocol v5 segment being collected.
  cql::Buffer segment_;
};

/**
 * Protocol state of one client connection: decodes both directions, tracks the handshake, the
 * role and the keyspace, and, when it owns a direction, produces the bytes to forward.
 */
class Session {
public:
  // Bodies above this size are never buffered for inspection.
  static constexpr uint32_t MaxInspectedBodySize = 64 * 1024;
  // RESULT bodies up to this size are buffered to look for Set_keyspace.
  static constexpr uint32_t MaxInspectedResultSize = 1024;

  Session(const SessionOptions& options, SessionCallbacks& callbacks);

  // Decodes bytes received from the client (server). Any chunking is accepted. Returns false
  // once a direction has failed; error() then says why and nothing more must be forwarded.
  bool onRequestData(cql::Bytes data);
  bool onResponseData(cql::Bytes data);

  // True if the filter must not let the received buffers pass and has to forward
  // requestOutput() (responseOutput()) instead.
  bool ownsRequests() const { return owns_requests_; }
  bool ownsResponses() const { return owns_responses_; }
  cql::Buffer& requestOutput() { return request_out_.output(); }
  cql::Buffer& responseOutput() { return response_out_.output(); }

  // Appends the queued local replies to `out`, framed for the client, and returns true. Returns
  // false and leaves them queued if there are none or if the response stream is in the middle of
  // a frame or segment, where nothing can be inserted.
  bool takeLocalReplies(cql::Buffer& out);
  size_t pendingLocalReplies() const { return local_replies_.size(); }

  const ConnectionState& state() const { return state_; }
  const cql::Status& error() const { return error_; }
  // Direction that failed. Meaningful only after a decode call returned false.
  cql::Direction errorDirection() const { return error_direction_; }

private:
  class Sink : public cql::FrameSink {
  public:
    Sink(Session& session, cql::Direction direction) : session_(session), direction_(direction) {}

    // cql::FrameSink
    cql::BodyMode onHeader(const cql::FrameHeader& header) override;
    bool onUnsupportedVersion(const cql::FrameHeader& header) override;
    void onFrame(const cql::Frame& frame) override;
    void onBodyChunk(const cql::FrameHeader& header, cql::Bytes chunk, bool last) override;
    void onSegmentEnd(const cql::SegmentInfo& info) override;

  private:
    Session& session_;
    const cql::Direction direction_;
  };

  struct LocalReply {
    cql::FrameHeader header_;
    cql::Buffer body_;
  };

  bool isRequest(cql::Direction direction) const { return direction == cql::Direction::Request; }
  bool owns(cql::Direction direction) const {
    return isRequest(direction) ? owns_requests_ : owns_responses_;
  }
  cql::FrameDecoder& decoder(cql::Direction direction) {
    return isRequest(direction) ? codec_.request() : codec_.response();
  }
  StreamRebuilder& rebuilder(cql::Direction direction) {
    return isRequest(direction) ? request_out_ : response_out_;
  }

  bool fail(cql::Direction direction, const cql::Status& status);
  void syncHandshakeState();

  bool wantsRequestBody(const cql::FrameHeader& header) const;
  bool wantsResponseBody(const cql::FrameHeader& header) const;
  void onRequestFrame(const cql::Frame& frame);
  void onResponseFrame(const cql::Frame& frame);

  // The message part of a buffered frame body, decompressed if needed. False if it cannot be
  // read.
  bool plainMessage(const cql::Frame& frame, cql::Buffer& scratch, cql::Bytes& message) const;
  void noteAuthResponse(const cql::Frame& frame);
  void noteError(const cql::Frame& frame);
  void noteResult(const cql::Frame& frame);
  bool queryContains(const cql::Frame& frame, const std::string& needle) const;
  void analyzeStatement(const cql::Frame& frame);

  static LocalReply makeError(uint8_t version, int16_t stream, int32_t code,
                              const std::string& message);
  void rejectRequest(const cql::FrameHeader& request, int32_t code, const std::string& message);

  const SessionOptions options_;
  SessionCallbacks& callbacks_;
  const bool owns_requests_;
  const bool owns_responses_;
  cql::ConnectionCodec codec_;
  Sink request_sink_;
  Sink response_sink_;
  StreamRebuilder request_out_;
  StreamRebuilder response_out_;
  // Extension point (topology rewriting): null unless options_.topology_state_ is set.
  std::unique_ptr<cql::topology::ConnectionTracker> tracker_;

  ConnectionState state_;
  cql::Status error_;
  cql::Direction error_direction_{cql::Direction::Request};
  bool startup_reported_{false};
  // User name of the last SASL PLAIN token, not yet confirmed by the server.
  std::string claimed_role_;
  uint32_t frames_in_segment_[2] = {0, 0};
  std::vector<LocalReply> local_replies_;
};

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
