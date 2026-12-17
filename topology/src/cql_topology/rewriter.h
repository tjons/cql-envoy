// Rewrites topology result rows and node events for mirrored mode (PLAN.md §4.4, §4.5).
// These functions work on parsed messages; ConnectionTracker wraps them with request /
// response correlation and frame handling.
#pragma once

#include <optional>
#include <span>

#include "cql_codec/messages.h"
#include "cql_topology/state.h"

namespace cql::topology {

enum class Action : uint8_t {
  Pass,    // forward the original bytes untouched
  Replace, // forward the rewritten body instead
  Drop,    // do not forward (EVENT frames only)
  Fail,    // could not be inspected safely; must not be forwarded as it is. For a response
           // the caller answers the stream with an ERROR, for an EVENT it drops the frame.
};

struct Outcome {
  Action action = Action::Pass;
  // Topology table of a matched Rows result, None otherwise.
  Table table = Table::None;
  uint32_t rows_in = 0;
  // Peers rows removed because their host_id is not in the snapshot.
  uint32_t rows_dropped_hidden = 0;
  // Peers rows removed because no host_id could be established for them (null host_id, or
  // no host_id column and an address the directory does not know).
  uint32_t rows_dropped_unknown = 0;
  // Cells whose bytes changed.
  uint32_t cells_rewritten = 0;
  // Legacy system.peers rows were advertised at the VIP, but the table has no port column:
  // a driver that takes its hosts from this result will assume its own contact port for
  // every node.
  bool port_not_conveyed = false;
  // A peers result selected neither host_id nor any address column, so rows could not be
  // attributed to nodes and were all passed through.
  bool unfiltered = false;
  // The system.local row could not be mapped to a visible node (host unknown, or not in
  // the snapshot); its port was set to the contact port.
  bool local_unmapped = false;
  // The statement named a topology table but the result metadata names another table.
  bool metadata_mismatch = false;
  // Why, for Drop and Fail. Static string.
  const char* reason = "";
};

struct ColumnRef {
  std::string_view name;
  uint16_t type = 0;
};

struct RowsContext {
  const TopologySnapshot& snapshot;
  TopologyState& state;
  // host_id of the node this connection is bound to, if known. Used for system.local rows
  // that do not select host_id; set from the first row that does.
  std::optional<HostId>& local_host_id;
};

// Rewrites the rows of a result of `table` whose columns are `columns` (from the result
// metadata, or from the PREPARED result when the rows came without metadata). Writes the
// new row data and count and returns true if anything changed; returns false and leaves
// the outputs alone if the rows can go out as they are. Sets outcome.action to Fail if the
// row data does not match the column count.
bool rewriteRows(Table table, std::span<const ColumnRef> columns, const Rows& rows,
                 RowsContext& ctx, Buffer& row_data, int32_t& row_count, Outcome& outcome);

enum class EventAddressMode : uint8_t {
  // TOPOLOGY_CHANGE / STATUS_CHANGE carry VIP:<node port>, the same values the peers_v2
  // rewrite gives. Right for drivers that match events against native address and port
  // (Python, Java).
  Rewrite,
  // Events for visible nodes pass with the address Cassandra sent. For drivers that match
  // events against the internode address, which is not rewritten (gocql).
  KeepOriginal,
};

// Decides what to do with a TOPOLOGY_CHANGE or STATUS_CHANGE event. On Replace, `node`
// holds the new address (a view into the snapshot's VIP) and port.
Outcome rewriteNodeEvent(const Event& event, const TopologySnapshot& snapshot,
                         const TopologyState& state, EventAddressMode mode, Inet& node);

} // namespace cql::topology
