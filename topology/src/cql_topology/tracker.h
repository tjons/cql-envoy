// Per-connection driver for the topology rewriter: correlates requests with responses and
// applies the rewrite to whole frame bodies. One instance per client connection, used from
// that connection's thread only. Shared state is reached through TopologyState.
//
// How a filter uses it:
//
//   request frame (QUERY / PREPARE / EXECUTE), body available:
//     switch (tracker.onRequest(header, body)) { Ignore / Track: forward; Reject: answer
//     the stream with an ERROR (Overloaded) and do not forward }
//   response frame header:
//     tracker.wantsResponse(header) ? buffer the body : stream it through untouched
//   buffered response frame:
//     Outcome o = tracker.onResponse(header, body, new_body);
//     Pass: forward the original bytes. Replace: forward outputHeader(header, new_body) and
//     new_body. Drop: forward nothing. Fail: see Action::Fail.
//   a stream whose request was tracked but whose response the filter produced itself:
//     tracker.forget(stream)
#pragma once

#include <memory>
#include <unordered_map>

#include "cql_codec/frame.h"
#include "cql_topology/rewriter.h"

namespace cql::topology {

struct TrackerOptions {
  // Topology requests awaiting their response. Only requests the classifier matched take a
  // slot, so a driver uses a handful; a request that would exceed the bound is rejected
  // rather than let through unrewritten.
  size_t max_pending = 256;
  // Limit for decompressing v3/v4 bodies sent with the compression flag.
  size_t max_decompressed_size = 64u * 1024 * 1024;
  EventAddressMode event_addresses = EventAddressMode::Rewrite;
  // For gocql connections: Advertise. See InternodeAddressMode. While it is in effect
  // (address-per-node snapshot) events are rewritten regardless of event_addresses, and
  // restricted reads of the peers tables are rejected (see RejectReason::PeerLookup). So a
  // gocql connection is configured as {KeepOriginal, Advertise}: advertised internode
  // columns and rewritten events with an address per node, kept columns and original
  // events with any other map.
  InternodeAddressMode internode_addresses = InternodeAddressMode::Keep;
};

enum class RequestAction : uint8_t {
  Ignore, // nothing to do with topology; the response need not be inspected
  Track,  // forward; the response on this stream must be given to onResponse()
  Reject, // do not forward; lastReject() says why
};

enum class RejectReason : uint8_t {
  None,
  PendingFull, // too many topology requests in flight on this connection
  // A `SELECT ... FROM system.peers[_v2] WHERE ...` on a connection whose `peer` column is
  // advertised. The client would be sending an advertised address back as the key, and
  // Cassandra knows no such row. gocql never does this; Java does, so this usually means
  // the mode was switched on for the wrong driver.
  PeerLookup,
};

class ConnectionTracker {
public:
  explicit ConnectionTracker(std::shared_ptr<TopologyState> state, TrackerOptions options = {});

  // Compression negotiated by STARTUP (ConnectionCodec::compression()). Needed to read v3 /
  // v4 bodies that carry the compression flag. Rewritten bodies are written uncompressed
  // with the flag cleared, which is always legal.
  void setCompression(Compression c) { compression_ = c; }
  // host_id of the node the upstream connection is bound to, if the filter knows it (from
  // EDS metadata). Otherwise it is learned from the first system.local row with host_id.
  void setLocalHostId(const HostId& id) { local_host_id_ = id; }
  const std::optional<HostId>& localHostId() const { return local_host_id_; }

  // Call for every request frame of opcode QUERY, PREPARE or EXECUTE (other opcodes are
  // accepted and ignored). `body` is the frame body as received.
  RequestAction onRequest(const FrameHeader& h, Bytes body);
  // True if the body of this response frame must be buffered and given to onResponse():
  // any EVENT, and any frame on a stream with a tracked request.
  bool wantsResponse(const FrameHeader& h) const;
  // Inspects a response or EVENT frame. On Replace, `new_body` holds the complete new
  // frame body (prefix sections included) and outputHeader() gives its header.
  Outcome onResponse(const FrameHeader& h, Bytes body, Buffer& new_body);
  // Header for a replaced body: same version, stream, opcode and flags, minus the
  // compression flag, with the new length.
  static FrameHeader outputHeader(const FrameHeader& h, const Buffer& new_body);
  // Why the most recent onRequest() returned Reject.
  RejectReason lastReject() const { return last_reject_; }
  // Drops the tracked request on `stream`, if any.
  void forget(int16_t stream) { pending_.erase(stream); }

  size_t pendingCount() const { return pending_.size(); }
  // Whether this connection has read each peers table. A client that reads system.peers
  // and never system.peers_v2 (the Node driver) learns node addresses but no ports: it
  // works only with a snapshot for which allOnContactPort() holds.
  bool sawPeersV2() const { return saw_peers_v2_; }
  bool sawLegacyPeers() const { return saw_legacy_peers_; }

private:
  enum class Kind : uint8_t { Query, Prepare, Execute };
  struct Pending {
    Kind kind;
    Classification classification;                               // Query, Prepare
    std::shared_ptr<const PreparedTopologyStatement> prepared;    // Execute
  };

  // Uncompressed view of a frame body; false if it cannot be decompressed.
  bool plainBody(const FrameHeader& h, Bytes body, Buffer& scratch, Bytes& plain) const;
  RequestAction track(int16_t stream, Pending pending);
  Outcome onEvent(const FrameHeader& h, Bytes body, Buffer& new_body);
  Outcome onPrepared(const Pending& pending, const Result& result);
  Outcome onRows(const FrameHeader& h, const Pending& pending, const BodyPrefix& prefix,
                 Result& result, Buffer& new_body);

  const std::shared_ptr<TopologyState> state_;
  const TrackerOptions options_;
  Compression compression_ = Compression::None;
  std::optional<HostId> local_host_id_;
  std::unordered_map<int16_t, Pending> pending_;
  bool saw_peers_v2_ = false;
  bool saw_legacy_peers_ = false;
  RejectReason last_reject_ = RejectReason::None;

  // True if this connection's internode columns are advertised under `snapshot`.
  bool advertisesInternode(const TopologySnapshot& snapshot) const {
    return options_.internode_addresses == InternodeAddressMode::Advertise && snapshot.addressPerNode();
  }
  // True if a restricted read of a peers table must be refused on this connection.
  bool refusesPeerLookup(const Classification& c) const;
};

} // namespace cql::topology
