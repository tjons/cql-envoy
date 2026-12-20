#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "envoy/common/pure.h"

#include "contrib/cql_proxy/filters/network/source/cql_node_map.h"
#include "contrib/cql_proxy/filters/network/source/cql_requests.h"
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
  // DRIVER_NAME and DRIVER_VERSION of the STARTUP, as the client sent them.
  std::string driver_name_;
  std::string driver_version_;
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
  // A request has ended: its response has passed completely, the filter answered it, another
  // request took its stream id, or the connection ended. Also called for every EVENT frame, with
  // RequestOutcome::Event. The record is gone when the call returns.
  virtual void onRequestComplete(const RequestRecord& record) PURE;
  // A request could not be followed because too many are in flight on the connection. It is
  // forwarded all the same; it gets no record, no latency sample and no access log entry.
  virtual void onRequestUntracked(const cql::FrameHeader& header) PURE;
  // A response arrived on a stream id with no request on record.
  virtual void onResponseUnmatched(const cql::FrameHeader& header) PURE;
  // Topology rewriting looked at a RESULT or EVENT from the server; outcome.action says what
  // became of the frame.
  virtual void onTopologyOutcome(const cql::FrameHeader& header,
                                 const cql::topology::Outcome& outcome) PURE;
  // A STATUS_CHANGE or TOPOLOGY_CHANGE from the server was not forwarded: it repeats what the
  // filter has already told this client with an event of its own.
  virtual void onServerEventSuppressed(const cql::FrameHeader&) {}
  // The connection's tracker options are settled (after STARTUP): `advertised` says whether the
  // internode address columns are advertised on it.
  virtual void onInternodeAddressMode(bool /*advertised*/) {}
  // A read of a peers table by key was answered with an error instead of the server's result,
  // because the key the client has is an advertised address.
  virtual void onPeerLookupRefused(const cql::FrameHeader&) {}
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
  // Requests in flight that are followed per connection. A driver uses up to 32768 stream ids;
  // a record is about 150 bytes.
  size_t max_tracked_requests_{1024};
  // Read the consistency level and the prepared id out of QUERY and EXECUTE bodies as they
  // stream by. Only access logging needs them.
  bool capture_request_fields_{false};
  // Topology rewriting for mirrored mode (PLAN.md sections 4.4 and 4.5). Null: disabled. The
  // state is shared by every connection that uses the same topology configuration.
  std::shared_ptr<cql::topology::TopologyState> topology_state_;
  // Which addresses TOPOLOGY_CHANGE and STATUS_CHANGE events carry. Unset: decided for each
  // connection from the DRIVER_NAME of its STARTUP, see eventAddressModeForDriver().
  std::optional<cql::topology::EventAddressMode> event_addresses_;
  // What the internode address columns (`peer`, `broadcast_address`) carry. Unset: decided for
  // each connection from the DRIVER_NAME of its STARTUP, see internodeAddressModeForDriver().
  std::optional<cql::topology::InternodeAddressMode> internode_addresses_;
  // Extension point (authorization, PLAN.md sections 4.2 and 5). Null: disabled. Nothing
  // creates one yet.
  std::shared_ptr<cql::analyzer::StatementCache> statement_cache_;
};

/**
 * How events have to name nodes for the driver that sent this DRIVER_NAME in its STARTUP. Most
 * drivers match an event against the native address and port they read from system.peers_v2,
 * which mirrored mode rewrites, so events are rewritten the same way. gocql matches events by IP
 * address against `peer` / `broadcast_address`, which are not rewritten, so it needs the address
 * Cassandra sent (PLAN.md section 4.5).
 */
cql::topology::EventAddressMode eventAddressModeForDriver(const std::string& driver_name);

/**
 * What the internode address columns have to carry for the driver that sent this DRIVER_NAME.
 * gocql keys its hosts by them and marks a host down by its connect address, so it needs the
 * advertised address there; with the real one it never notices by itself that a node it
 * reaches through the proxy is gone. Every other driver gets the columns as they are: Java
 * sends `peer` back to Cassandra as a key.
 */
cql::topology::InternodeAddressMode internodeAddressModeForDriver(const std::string& driver_name);

/**
 * What became of an event the proxy wanted to send on a connection.
 */
enum class NodeEventResult {
  // Queued; it goes out like a local reply, at the next frame boundary of the server's stream.
  Queued,
  // The client has not registered for this kind of event, or the handshake is not done.
  NotRegistered,
  // The client has been told the same already, by the server or by the proxy.
  Redundant,
  // The node has no address this client would recognise it by.
  NoAddress,
};

/**
 * Why a session stopped. Anything but None means the connection has to be closed.
 */
enum class SessionFailure {
  None,
  // A stream could not be decoded.
  Decode,
  // More topology requests were in flight than the tracker follows. Their results could not be
  // rewritten, and they must not reach the client as they are.
  TopologyOverflow,
  // A frame that topology rewriting has to see whole arrived while the response stream was not
  // owned. This is a bug in the ownership rules, not something a peer can cause.
  TopologyUnowned,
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
  // A complete frame whose body is not compressed, for a connection that negotiated
  // `compression`. In protocol v3/v4 the body is compressed again if the codec can and it helps;
  // in v5, where segments are compressed, this is addFrame().
  void addPlainFrame(const cql::FrameHeader& header, cql::Bytes plain_body, cql::Framing framing,
                     cql::Compression compression);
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

  // The time of the filter call that is being handled. Every frame event in the decode calls
  // that follow is stamped with it.
  void setTime(RequestTime now) { now_ = now; }
  // Requests awaiting a response.
  size_t requestsInFlight() const { return requests_.size(); }
  // Ends every request still in flight with RequestOutcome::ConnectionClosed. For the end of
  // the connection.
  void finish();
  // The host_id of the node this connection is bound to, as far as topology rewriting knows
  // it. Empty otherwise.
  std::string boundNode() const;

  // Decodes bytes received from the client (server). Any chunking is accepted. Returns false
  // once a direction has failed; error() then says why and nothing more must be forwarded.
  bool onRequestData(cql::Bytes data);
  bool onResponseData(cql::Bytes data);

  // True if the filter must not let the received buffers pass and has to forward
  // requestOutput() (responseOutput()) instead. Requests are owned for the whole connection or
  // not at all. Responses are owned only while something may have to be replaced; see
  // beginResponseData().
  bool ownsRequests() const { return owns_requests_; }
  bool ownsResponses() const { return responses_owned_; }
  cql::Buffer& requestOutput() { return request_out_.output(); }
  cql::Buffer& responseOutput() { return response_out_.output(); }

  enum class ResponseMode {
    // The buffer passes through untouched.
    Observe,
    // The buffer is replaced by responseOutput().
    Owned,
    // The response stream has to become owned, but the server is in the middle of a frame or
    // segment that has partly gone out untouched. Feed the buffer through
    // alignResponseData() first.
    Align,
  };
  // Decides how the next bytes from the server are handled. Call it before each buffer.
  //
  // The response stream is owned while a topology request awaits its result, and from the
  // moment the client has sent REGISTER (an EVENT may then arrive at any time). Otherwise it is
  // observed. Ownership can only change between two frames (v5: segments).
  ResponseMode beginResponseData();
  // For ResponseMode::Align: decodes `data`. Up to the end of the frame or segment in flight
  // the stream is still observed; if that end lies in `data`, `aligned` is set, the stream is
  // owned from there, and the rest of `data` has been decoded as owned. Returns how many bytes
  // at the front of `data` pass through untouched (all of them if `aligned` stays false).
  // Check failure() afterwards.
  size_t alignResponseData(cql::Bytes data, bool& aligned);

  // Which node is this connection bound to? With topology rewriting, system.local has to carry
  // that node's advertised endpoint. Three sources, in this order:
  //   1. the address of the upstream host tcp_proxy connected to, if a listed node has it as its
  //      native address: it is the node that was reached;
  //   2. the local address of the downstream connection, if it is a node's advertised endpoint:
  //      the client asked for that node, and the listener routes to it;
  //   3. the first system.local row with a host_id (the tracker learns it by itself).
  void setUpstreamAddress(const std::string& address, uint32_t port);
  void setDownstreamLocalAddress(const std::string& address, uint32_t port);
  // The host_id of the node whose advertised endpoint the client connected to; empty if it
  // connected elsewhere.
  std::string listenerNode() const {
    return listener_host_id_.has_value() ? listener_host_id_->toString() : "";
  }
  // True if the client read system.peers and never system.peers_v2 (the Node driver). That
  // table has no port column, so such a client dials every node on the port it was configured
  // with.
  bool legacyPeersOnly() const {
    return tracker_ != nullptr && tracker_->sawLegacyPeers() && !tracker_->sawPeersV2();
  }
  // True if this is such a client and some node is advertised on another port than the contact
  // port: it cannot reach that node.
  bool legacyClientMissesNodes() const;

  // Tells the client about a node, if it registered for such events (see NodeMap for where the
  // changes come from). The EVENT is queued with the local replies; send them afterwards. The
  // server's own event for the same change, if it comes later, is not forwarded.
  NodeEventResult queueNodeEvent(const NodeChange& change);
  // True if the client registered for STATUS_CHANGE or TOPOLOGY_CHANGE events.
  bool registeredForNodeEvents() const {
    return registered_status_change_ || registered_topology_change_;
  }

  // Appends the queued local replies to `out`, framed for the client, and returns true. Returns
  // false and leaves them queued if there are none or if the response stream is in the middle of
  // a frame or segment, where nothing can be inserted.
  bool takeLocalReplies(cql::Buffer& out);
  // The same for a buffer from the server that is passing through: the replies can go in at the
  // last frame boundary (v5: segment boundary) inside the buffers decoded since
  // beginResponseData(). `offset` is where, counted from the first byte decoded since then.
  // Returns false if there are no replies or no boundary in those bytes.
  bool takeLocalRepliesInBuffer(cql::Buffer& out, uint64_t& offset);
  size_t pendingLocalReplies() const { return local_replies_.size(); }

  const ConnectionState& state() const { return state_; }
  const cql::Status& error() const { return error_; }
  SessionFailure failure() const { return failure_; }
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

  // What the client was last told about a node, and by whom.
  struct NodeTold {
    enum class Status { Unknown, Up, Down };
    enum class Membership { Unknown, Added, Removed };
    Status status_{Status::Unknown};
    bool status_by_proxy_{false};
    Membership membership_{Membership::Unknown};
    bool membership_by_proxy_{false};
  };
  // Nodes whose last event is remembered per connection. Past it, nothing is suppressed.
  static constexpr size_t MaxNodesTold = 1024;

  bool isRequest(cql::Direction direction) const { return direction == cql::Direction::Request; }
  bool owns(cql::Direction direction) const {
    return isRequest(direction) ? owns_requests_ : responses_owned_;
  }
  cql::FrameDecoder& decoder(cql::Direction direction) {
    return isRequest(direction) ? codec_.request() : codec_.response();
  }
  StreamRebuilder& rebuilder(cql::Direction direction) {
    return isRequest(direction) ? request_out_ : response_out_;
  }

  bool fail(cql::Direction direction, const cql::Status& status);
  // Fails a direction from inside a codec callback.
  void failFromCallback(cql::Direction direction, SessionFailure failure, cql::ErrorCode code,
                        const std::string& message);
  bool wantsResponseOwnership() const;
  void makeTracker(cql::topology::EventAddressMode event_addresses,
                   cql::topology::InternodeAddressMode internode_addresses);
  void applyLocalHostId();
  void noteStartup(const cql::Frame& frame);
  void syncHandshakeState();

  bool wantsRequestBody(const cql::FrameHeader& header) const;
  bool wantsResponseBody(const cql::FrameHeader& header) const;
  void onRequestFrame(const cql::Frame& frame);
  void onResponseFrame(const cql::Frame& frame);

  // The message part of a buffered frame body, decompressed if needed. False if it cannot be
  // read.
  bool plainMessage(const cql::Frame& frame, cql::Buffer& scratch, cql::Bytes& message) const;
  // The body of a buffered frame, decompressed if needed. False if it cannot be read.
  bool plainBody(const cql::Frame& frame, cql::Buffer& scratch, cql::Bytes& body) const;
  void noteAuthResponse(const cql::Frame& frame);
  void noteRegister(const cql::Frame& frame);
  // The node a STATUS_CHANGE or TOPOLOGY_CHANGE from the server is about and what it says, if
  // it is such an event about a node that can be identified.
  bool nodeEventOf(const cql::Frame& frame, cql::topology::HostId& host_id,
                   NodeChange::Kind& kind) const;
  // Records what the client is told. Returns false if it has been told the same by the proxy
  // (`by_proxy` false) or by anyone (`by_proxy` true).
  bool tellNode(const cql::topology::HostId& host_id, NodeChange::Kind kind, bool by_proxy);
  // Request records.
  void openRequest(const cql::FrameHeader& header);
  void endRequestFrame();
  void beginResponse(const cql::FrameHeader& header);
  void endResponseFrame();
  void completeRequest(RequestRecord& record, RequestOutcome outcome);
  void noteError(const cql::Frame& frame);
  void noteResult(const cql::Frame& frame);
  bool queryContains(const cql::Frame& frame, const std::string& needle) const;
  void analyzeStatement(const cql::Frame& frame);

  static LocalReply makeError(uint8_t version, int16_t stream, int32_t code,
                              const std::string& message);
  void rejectRequest(const cql::FrameHeader& request, int32_t code, const std::string& message);
  void writeLocalReplies(cql::Buffer& out);

  const SessionOptions options_;
  SessionCallbacks& callbacks_;
  const bool owns_requests_;
  // Whether the response stream is owned right now.
  bool responses_owned_;
  // The client sent REGISTER: an EVENT may arrive at any time, so the response stream stays
  // owned for the rest of the connection.
  bool registered_for_events_{false};
  // The event types of the client's REGISTER frames.
  bool registered_status_change_{false};
  bool registered_topology_change_{false};
  std::map<cql::topology::HostId, NodeTold> nodes_told_;
  // Set while alignResponseData() looks for the end of the frame or segment in flight: the
  // response decoder is paused there.
  bool pause_at_response_boundary_{false};
  // Stream offset of the first byte from the server decoded since beginResponseData().
  uint64_t response_base_{0};
  cql::ConnectionCodec codec_;
  Sink request_sink_;
  Sink response_sink_;
  StreamRebuilder request_out_;
  StreamRebuilder response_out_;
  // Null unless options_.topology_state_ is set.
  std::unique_ptr<cql::topology::ConnectionTracker> tracker_;
  cql::topology::EventAddressMode tracker_event_addresses_{
      cql::topology::EventAddressMode::Rewrite};
  cql::topology::InternodeAddressMode tracker_internode_addresses_{
      cql::topology::InternodeAddressMode::Keep};
  // Streams whose request the tracker refused as a peer lookup. The request has gone to the
  // server all the same (the request stream is not owned); its response is replaced by an
  // error.
  std::set<int16_t> refused_peer_lookups_;
  // As many as the tracker follows topology requests.
  static constexpr size_t MaxRefusedPeerLookups = 256;
  // The connection's node according to the upstream host and to the listener address.
  std::optional<cql::topology::HostId> upstream_host_id_;
  std::optional<cql::topology::HostId> listener_host_id_;

  ConnectionState state_;
  cql::Status error_;
  SessionFailure failure_{SessionFailure::None};
  cql::Direction error_direction_{cql::Direction::Request};
  bool startup_reported_{false};
  // User name of the last SASL PLAIN token, not yet confirmed by the server.
  std::string claimed_role_;
  uint32_t frames_in_segment_[2] = {0, 0};

  RequestTime now_{};
  // When the first byte of the frame or segment that is being received arrived, per direction
  // (request, response). A v5 frame is only seen once its whole segment is there and verified,
  // which can be several calls after its first byte.
  RequestTime unit_start_[2] = {};
  RequestTable requests_;
  // The request and the response whose frame is passing, if they are followed. A direction
  // carries one frame at a time.
  RequestRecord* current_request_{nullptr};
  RequestRecord* current_response_{nullptr};
  // The record of an EVENT frame that is passing.
  RequestRecord event_record_;
  FieldScanner request_scanner_;
  FieldScanner response_scanner_;
  std::vector<LocalReply> local_replies_;
};

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
