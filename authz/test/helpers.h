// Shared test fixtures: bound-value builders, a toy cluster that answers PREPARE the way
// Cassandra does (bind specs, pk_indexes = the LAST marker of each key column, sent only
// when every key column has one), and request builders.
#pragma once

#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "cql_analyzer/analysis.h"
#include "cql_authz/config.h"
#include "cql_authz/engine.h"
#include "cql_codec/messages.h"
#include "test.h"

namespace authz_test {

using namespace cql;
using namespace cql::authz;
using cql::analyzer::ValueType;

// ---- bound values ----

// One bound value: bytes, null or unset.
struct Val {
  enum class Kind { Data, Null, Unset } kind = Kind::Data;
  std::string bytes;
};
inline Val text(std::string s) { return {Val::Kind::Data, std::move(s)}; }
inline Val raw(std::string s) { return {Val::Kind::Data, std::move(s)}; }
inline Val null() { return {Val::Kind::Null, {}}; }
inline Val unset() { return {Val::Kind::Unset, {}}; }
inline Val int32(int32_t v) {
  std::string s(4, '\0');
  for (int i = 0; i < 4; i++) {
    s[i] = static_cast<char>((static_cast<uint32_t>(v) >> (24 - 8 * i)) & 0xff);
  }
  return {Val::Kind::Data, s};
}
inline Val int64(int64_t v) {
  std::string s(8, '\0');
  for (int i = 0; i < 8; i++) {
    s[i] = static_cast<char>((static_cast<uint64_t>(v) >> (56 - 8 * i)) & 0xff);
  }
  return {Val::Kind::Data, s};
}
// "11111111-1111-1111-1111-111111111111" -> 16 bytes
inline Val uuid(const std::string& s) {
  std::string out;
  int hi = -1;
  for (const char c : s) {
    if (c == '-') {
      continue;
    }
    const int d = c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10;
    if (hi < 0) {
      hi = d;
    } else {
      out.push_back(static_cast<char>(hi * 16 + d));
      hi = -1;
    }
  }
  return {Val::Kind::Data, out};
}
// A bound list<...> (the value of `IN ?`): [int n] then n [bytes].
inline Val list(const std::vector<Val>& items) {
  std::string out = int32(static_cast<int32_t>(items.size())).bytes;
  for (const Val& v : items) {
    out += int32(v.kind == Val::Kind::Data ? static_cast<int32_t>(v.bytes.size()) : -1).bytes;
    out += v.bytes;
  }
  return {Val::Kind::Data, out};
}

// The result points into `vals`, which must outlive it (so: never pass a temporary).
std::vector<Value> toValues(std::vector<Val>&&) = delete;
inline std::vector<Value> toValues(const std::vector<Val>& vals) {
  std::vector<Value> out;
  for (const Val& v : vals) {
    out.push_back(v.kind == Val::Kind::Null ? Value::null() : v.kind == Val::Kind::Unset ? Value::unset()
                                                                                       : Value::of(asBytes(v.bytes)));
  }
  return out;
}

// ---- a toy cluster ----

struct Column {
  std::string name;
  std::string type; // CQL name
};
struct Table {
  std::vector<Column> columns;
  std::vector<std::string> partition_key;
  std::string base_table; // materialized view
};

inline uint16_t protocolTypeId(const std::string& cql) {
  static const std::map<std::string, uint16_t> ids = {
      {"ascii", 0x01}, {"bigint", 0x02}, {"blob", 0x03},    {"boolean", 0x04}, {"double", 0x07},
      {"int", 0x09},   {"timestamp", 0x0B}, {"uuid", 0x0C}, {"text", 0x0D},    {"varint", 0x0E},
      {"timeuuid", 0x0F}, {"inet", 0x10},   {"date", 0x11}, {"smallint", 0x13}, {"tinyint", 0x14},
  };
  return ids.at(cql);
}

// What a toy PREPARE returns. Owns the storage the Prepared views point into.
struct PreparedResult {
  std::string id;
  std::string keyspace, table;
  std::deque<std::string> names;
  Prepared prepared;
};

class Cluster {
public:
  void addTable(const std::string& keyspace, const std::string& name, Table table) {
    tables_[keyspace + "." + name] = std::move(table);
  }
  const Table* find(const std::string& keyspace, const std::string& name) const {
    const auto it = tables_.find(keyspace + "." + name);
    return it == tables_.end() ? nullptr : &it->second;
  }
  // The schema as a schema cache that has learned everything would present it.
  std::shared_ptr<MapSchema> schema() const {
    auto out = std::make_shared<MapSchema>();
    for (const auto& [name, table] : tables_) {
      TableSchema ts;
      for (const std::string& k : table.partition_key) {
        for (const Column& c : table.columns) {
          if (c.name == k) {
            ts.partition_key.push_back({k, analyzer::valueTypeFromCqlName(c.type)});
          }
        }
      }
      ts.base_table = table.base_table;
      const size_t dot = name.find('.');
      out->set(name.substr(0, dot), name.substr(dot + 1), std::move(ts));
    }
    return out;
  }

  // PREPARE `query` under `keyspace`. The statement must parse; its table need not exist.
  std::unique_ptr<PreparedResult> prepare(const std::string& query, const std::string& keyspace,
                                          bool with_pk_indexes = true) const {
    const analyzer::Analysis a = analyzer::analyze(query);
    auto out = std::make_unique<PreparedResult>();
    // An id that depends on the query and the keyspace, as Cassandra's MD5 does.
    uint64_t h1 = 1469598103934665603ull, h2 = 0x9E3779B97F4A7C15ull;
    for (const char c : keyspace + "\0" + query) {
      h1 = (h1 ^ static_cast<uint8_t>(c)) * 1099511628211ull;
      h2 = (h2 + static_cast<uint8_t>(c)) * 0xff51afd7ed558ccdull;
    }
    out->id.assign(reinterpret_cast<const char*>(&h1), 8);
    out->id.append(reinterpret_cast<const char*>(&h2), 8);
    out->prepared.id = asBytes(out->id);

    const analyzer::Statement& s = a.statement;
    const std::string ks = s.keyspace ? *s.keyspace : keyspace;
    const Table* table = a.parseable && !a.isBatch() ? find(ks, s.table) : nullptr;
    PreparedMetadata& m = out->prepared.metadata;
    m.columns.resize(a.marker_count);
    for (ColumnSpec& spec : m.columns) {
      spec.name = "x"; // a marker the analysis does not tie to a column (SET, LIMIT, ...)
      spec.type.id = protocolTypeId("int");
    }
    std::map<std::string, uint16_t> last_marker;
    if (a.parseable && !a.isBatch()) {
      for (const analyzer::Restriction& r : s.restrictions) {
        for (const analyzer::Operand& op : r.operands) {
          if (!op.is_marker || op.marker_index >= m.columns.size()) {
            continue;
          }
          ColumnSpec& spec = m.columns[op.marker_index];
          const bool whole = r.kind == analyzer::RestrictionKind::InMarker;
          out->names.push_back(!op.marker_name.empty() ? op.marker_name : whole ? "in(" + r.column + ")" : r.column);
          spec.name = out->names.back();
          std::string type = "int";
          if (table != nullptr) {
            for (const Column& c : table->columns) {
              if (c.name == r.column) {
                type = c.type;
              }
            }
          }
          if (whole) {
            spec.type.id = TypeId::List;
            spec.type.params.resize(1);
            spec.type.params[0].id = protocolTypeId(type);
          } else {
            spec.type.id = protocolTypeId(type);
          }
          if (r.kind == analyzer::RestrictionKind::Eq || r.kind == analyzer::RestrictionKind::In) {
            last_marker[r.column] = op.marker_index;
          }
        }
      }
    }
    if (table != nullptr) {
      out->keyspace = ks;
      out->table = s.table;
      if (a.marker_count > 0) {
        m.flags = RowsFlags::GlobalTablesSpec;
        m.keyspace = out->keyspace;
        m.table = out->table;
      } else if (s.kind == analyzer::StatementKind::Select) {
        out->prepared.result_metadata.flags = RowsFlags::GlobalTablesSpec;
        out->prepared.result_metadata.keyspace = out->keyspace;
        out->prepared.result_metadata.table = out->table;
      }
      bool all = with_pk_indexes && !table->partition_key.empty();
      for (const std::string& k : table->partition_key) {
        all = all && last_marker.count(k) != 0;
      }
      if (all) {
        for (const std::string& k : table->partition_key) {
          m.pk_indexes.push_back(last_marker[k]);
        }
      }
    }
    m.column_count = static_cast<int32_t>(m.columns.size());
    return out;
  }

private:
  std::map<std::string, Table> tables_;
};

// ---- policies ----

inline std::shared_ptr<const PolicySnapshot> policyFromYaml(const std::string& yaml) {
  LoadResult loaded = loadAuthorization(yaml);
  for (const std::string& e : loaded.errors) {
    CHECK_MSG(false, "policy does not load: " << e);
  }
  auto snapshot = PolicySnapshot::create(std::move(loaded.authorization));
  CHECK(snapshot != nullptr);
  return snapshot != nullptr ? snapshot : PolicySnapshot::allowAll();
}

// ---- requests ----

// Owns everything a typed request message points into.
struct Request {
  std::vector<Val> vals;
  std::vector<std::string> names;
  Query query;
  Execute execute;

  static Query makeQuery(const std::string& cql, const std::vector<Value>& values,
                         const std::vector<std::string>& names) {
    Query q;
    q.query = cql;
    q.params.values = values;
    if (!values.empty()) {
      q.params.flags |= QueryFlags::Values;
    }
    if (!names.empty()) {
      q.params.flags |= QueryFlags::NamesForValues;
      for (const std::string& n : names) {
        q.params.names.push_back(n);
      }
    }
    return q;
  }
};

inline Decision runQuery(Engine& engine, ConnectionState& c, const std::string& cql,
                         const std::vector<Val>& vals = {}, const std::vector<std::string>& names = {}) {
  const std::vector<Value> values = toValues(vals);
  return engine.authorize(c, Request::makeQuery(cql, values, names));
}

inline Decision runExecute(Engine& engine, ConnectionState& c, const std::string& id,
                           const std::vector<Val>& vals = {}, const std::vector<std::string>& names = {}) {
  const std::vector<Value> values = toValues(vals);
  Execute e;
  e.id = asBytes(id);
  e.params.values = values;
  for (const std::string& n : names) {
    e.params.names.push_back(n);
  }
  return engine.authorize(c, e);
}

inline std::ostream& operator<<(std::ostream& os, const Decision& d) {
  os << (d.verdict == Verdict::Allow ? "ALLOW" : d.verdict == Verdict::Deny ? "DENY" : "UNPREPARED") << "/"
     << reasonName(d.reason);
  if (!d.message.empty()) {
    os << " (" << d.message << ")";
  }
  return os;
}

} // namespace authz_test
