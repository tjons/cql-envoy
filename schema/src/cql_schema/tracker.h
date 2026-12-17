// Per-connection learner: watches one client connection's frames and feeds the shared
// SchemaCache. One instance per connection, used from that connection's thread only. It
// never changes or delays traffic; everything it cannot use is simply not learned from.
//
// How a filter uses it:
//
//   request frame (QUERY / PREPARE / EXECUTE), body available:
//     tracker.onRequest(header, body);            // forward the request whatever it returns
//   response frame header:
//     tracker.wantsResponse(header) ? buffer the body : stream it through
//   buffered response frame:
//     Outcome o = tracker.onResponse(header, body);
//     if (o.kind == Outcome::Kind::Prepared) {    // optional second source, see README
//       names = <column of each pk_indexes marker, from the statement analysis>;
//       if (auto key = keyFromPrepared(prepared.metadata, names))
//         cache->learnPrepared(*key, o.ticket);
//     }
//   a tracked stream whose response the filter produced itself: tracker.forget(stream)
//
// onResponse() may also be given RESULT frames it did not ask for; a Schema_change result
// in any of them invalidates. A filter that parses every small RESULT anyway should do so:
// it catches DDL sent in ways the request classifier does not track (see README).
#pragma once

#include <deque>
#include <memory>
#include <unordered_map>

#include "cql_codec/frame.h"
#include "cql_schema/cache.h"
#include "cql_schema/classifier.h"

namespace cql::schema {

struct TrackerOptions {
  // Requests awaiting their response. Only schema reads, PREPAREs and DDL take a slot. When
  // the table is full a new request is not tracked (and so not learned from).
  size_t max_pending = 256;
  // Prepared schema reads and prepared DDL remembered for this connection's EXECUTEs. The
  // oldest is forgotten when full.
  size_t max_prepared = 64;
  // Paged schema reads in progress (a page seen, the next not yet requested). The oldest
  // is abandoned when full.
  size_t max_scans = 8;
  // Memory one schema read may hold while its pages are collected; beyond it the read is
  // abandoned.
  size_t max_scan_bytes = 16u * 1024 * 1024;
  // Limit for decompressing v3/v4 bodies sent with the compression flag.
  size_t max_decompressed_size = 64u * 1024 * 1024;
};

enum class RequestAction : uint8_t {
  Ignore, // the response need not be inspected
  Track,  // the response on this stream should be given to onResponse()
};

struct Outcome {
  enum class Kind : uint8_t {
    None,         // nothing learned
    Applied,      // a complete schema read went into the cache
    Page,         // one page of a schema read was collected; more follow
    Skipped,      // a schema read was recognised but could not be used; see `reason`
    Prepared,     // a PREPARED result; `ticket` is what learnPrepared() needs
    SchemaChange, // a SCHEMA_CHANGE event or result was applied to the cache
  };
  Kind kind = Kind::None;
  Source source = Source::None; // Applied, Page, Skipped
  const char* reason = "";      // Skipped
  uint64_t ticket = 0;          // Prepared
};

class ConnectionTracker {
public:
  explicit ConnectionTracker(std::shared_ptr<SchemaCache> cache, TrackerOptions options = {});

  // Compression negotiated by STARTUP (ConnectionCodec::compression()), needed to read v3 /
  // v4 bodies that carry the compression flag.
  void setCompression(Compression c) { compression_ = c; }

  // Call for every request frame of opcode QUERY, PREPARE or EXECUTE (others are accepted
  // and ignored). `body` is the frame body as received.
  RequestAction onRequest(const FrameHeader& h, Bytes body);
  // True if the body of this response frame should be buffered and given to onResponse():
  // any EVENT, and any frame on a stream with a tracked request.
  bool wantsResponse(const FrameHeader& h) const;
  Outcome onResponse(const FrameHeader& h, Bytes body);
  void forget(int16_t stream) { pending_.erase(stream); }

  size_t pendingCount() const { return pending_.size(); }
  size_t preparedCount() const { return prepared_.size(); }
  size_t scanCount() const { return scans_.size(); }

private:
  // A result column as far as row decoding needs it.
  struct Column {
    std::string name;
    uint16_t type = 0;
    uint16_t key_type = 0, value_type = 0; // Map
  };
  struct PreparedStatement {
    Classification classification;
    // Schema reads: where the rows really come from, per the PREPARED result's metadata,
    // and its columns for EXECUTEs that skip metadata.
    bool is_virtual = false;
    std::vector<Column> columns;
  };
  // A schema read being collected, possibly across pages.
  struct Collected {
    Scan scan;
    bool resolved = false; // scan.is_virtual settled by a page's metadata
    size_t bytes = 0;
    bool is_execute = false;
    std::string prepared_id;
  };
  struct Pending {
    enum class Kind : uint8_t { Read, Prepare, Ddl } kind = Kind::Ddl;
    Classification classification;                      // Read, Prepare
    uint64_t ticket = 0;                                // Prepare
    std::unique_ptr<Collected> collected;               // Read
    std::shared_ptr<const PreparedStatement> prepared;  // Read by EXECUTE
  };

  bool plainBody(const FrameHeader& h, Bytes body, Buffer& scratch, Bytes& plain) const;
  RequestAction track(int16_t stream, Pending pending);
  RequestAction trackRead(const FrameHeader& h, const Classification& c,
                          const QueryParameters& params,
                          std::shared_ptr<const PreparedStatement> prepared, Bytes prepared_id);
  Outcome onPrepared(Pending& pending, const Result& result);
  Outcome onRows(Pending& pending, const Rows& rows);
  // Decodes one page into `collected`. Returns nullptr, or why the page cannot be used.
  const char* collect(Collected& collected, const std::vector<Column>& columns, const Rows& rows);

  const std::shared_ptr<SchemaCache> cache_;
  const TrackerOptions options_;
  Compression compression_ = Compression::None;
  std::unordered_map<int16_t, Pending> pending_;
  std::unordered_map<std::string, std::shared_ptr<const PreparedStatement>> prepared_;
  std::deque<std::string> prepared_order_;
  // Reads waiting for their next page, by the paging state the server handed out.
  std::deque<std::pair<std::string, std::unique_ptr<Collected>>> scans_;
};

} // namespace cql::schema
