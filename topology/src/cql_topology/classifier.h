// Recognises the statements whose results describe cluster topology.
#pragma once

#include <cstdint>
#include <string_view>

namespace cql::topology {

enum class Table : uint8_t {
  None,
  Local,   // system.local
  Peers,   // system.peers (legacy, no port columns)
  PeersV2, // system.peers_v2
};
const char* tableName(Table t);
// Table for a (keyspace, table) pair exactly as result metadata spells it.
Table tableFromMetadata(std::string_view keyspace, std::string_view table);

struct Classification {
  Table table = Table::None;
  // True if the statement wrote the keyspace (`system.local`). False for a bare `local`,
  // `peers` or `peers_v2`, which is one of the system tables only if the keyspace in effect
  // is `system` (after USE, or with a v5 per-request keyspace). The classifier does not
  // know the keyspace; the tracker settles it from the keyspace and table names in the
  // result metadata.
  bool qualified = false;
  // True if a WHERE clause follows the table name. On the peers tables that is a lookup by
  // the key the client read earlier (`WHERE peer = ...`), so it carries a value from a
  // previous result back to Cassandra.
  bool restricted = false;
  explicit operator bool() const { return table != Table::None; }
};

// Classifies a QUERY or PREPARE string. Runs on every such request, so it is a single
// forward scan that stops at the table name: the statement must start with SELECT, and the
// first identifier after the first FROM keyword decides. Whitespace, comments, string
// literals, case and quoted identifiers are handled the way the CQL lexer does (unquoted
// identifiers fold to lower case, quoted ones are case-sensitive), so a table name inside
// a string literal, or a `peers` table of another keyspace, does not match.
Classification classifyStatement(std::string_view cql);

} // namespace cql::topology
