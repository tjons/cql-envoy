// ConnectionTracker with hand-built frames: what is learned from which request / response
// pairs, and what is refused.
#include <atomic>
#include <optional>
#include <thread>

#include "cql_schema/tracker.h"
#include "test.h"

using namespace cql;
using namespace cql::schema;

namespace {

constexpr uint16_t kVarchar = 0x000D, kInt = 0x0009, kBoolean = 0x0004, kUuid = 0x000C;
constexpr uint16_t kTextMap = 0xFFFE; // stands for map<text, text> in the helpers below

using Cell = std::optional<std::string>;
using Row = std::vector<Cell>;

std::string be32(int32_t v) {
  std::string s(4, '\0');
  for (int i = 0; i < 4; i++) {
    s[i] = static_cast<char>((static_cast<uint32_t>(v) >> (24 - 8 * i)) & 0xff);
  }
  return s;
}
// A serialized map<text, text>.
std::string textMap(std::initializer_list<std::pair<std::string, std::string>> entries) {
  std::string s = be32(static_cast<int32_t>(entries.size()));
  for (const auto& [k, v] : entries) {
    s += be32(static_cast<int32_t>(k.size())) + k + be32(static_cast<int32_t>(v.size())) + v;
  }
  return s;
}

struct ColDef {
  ColDef(const char* n, uint16_t t = kVarchar) : name(n), type(t) {}
  std::string name;
  uint16_t type;
  std::string keyspace, table; // per-column spec; empty: the result's global spec
};

ColumnType typeOf(uint16_t id) {
  ColumnType t;
  if (id == kTextMap) {
    t.id = TypeId::Map;
    ColumnType text;
    text.id = kVarchar;
    t.params = {text, text};
  } else {
    t.id = id;
  }
  return t;
}

FrameHeader header(Opcode op, int16_t stream, uint8_t version = 4, uint8_t flags = 0) {
  FrameHeader h;
  h.version = version;
  h.response = op == Opcode::Result || op == Opcode::Event || op == Opcode::Error;
  h.flags = flags;
  h.stream = stream;
  h.opcode = static_cast<uint8_t>(op);
  return h;
}

struct Params {
  Params(std::vector<std::string> v = {}, std::optional<std::string> state = {}, bool skip = false,
         bool by_name = false, bool with_null = false)
      : values(std::move(v)), paging_state(std::move(state)), skip_metadata(skip), names(by_name),
        null_value(with_null) {}
  std::vector<std::string> values;
  std::optional<std::string> paging_state;
  bool skip_metadata;
  bool names;      // send values by name
  bool null_value; // append a null value
};

void fill(QueryParameters& p, const Params& in, std::vector<std::string_view>& names) {
  p.consistency = 1;
  if (!in.values.empty() || in.null_value) {
    p.flags |= QueryFlags::Values;
    for (const std::string& v : in.values) {
      p.values.push_back(Value::of(asBytes(v)));
    }
    if (in.null_value) {
      p.values.push_back(Value::null());
    }
    if (in.names) {
      p.flags |= QueryFlags::NamesForValues;
      for (size_t i = 0; i < p.values.size(); i++) {
        names.push_back("n");
      }
      p.names = names;
    }
  }
  if (in.paging_state) {
    p.flags |= QueryFlags::PagingState | QueryFlags::PageSize;
    p.page_size = 100;
    p.paging_state = Value::of(asBytes(*in.paging_state));
  }
  if (in.skip_metadata) {
    p.flags |= QueryFlags::SkipMetadata;
  }
}

Buffer queryBody(std::string_view cql, const Params& in = {}, uint8_t version = 4) {
  Query q;
  q.query = cql;
  std::vector<std::string_view> names;
  fill(q.params, in, names);
  Buffer out;
  serializeQuery(q, version, out);
  return out;
}

Buffer prepareBody(std::string_view cql, uint8_t version = 4) {
  Prepare p;
  p.query = cql;
  Buffer out;
  serializePrepare(p, version, out);
  return out;
}

Buffer executeBody(std::string_view id, const Params& in = {}, uint8_t version = 4) {
  Execute e;
  e.id = asBytes(id);
  const std::string metadata_id = "0123456789abcdef";
  e.result_metadata_id = asBytes(metadata_id);
  std::vector<std::string_view> names;
  fill(e.params, in, names);
  Buffer out;
  serializeExecute(e, version, out);
  return out;
}

struct RowsSpec {
  RowsSpec(std::string ks, std::string t, std::vector<ColDef> cols, std::vector<Row> r,
           std::optional<std::string> more = {})
      : keyspace(std::move(ks)), table(std::move(t)), columns(std::move(cols)), rows(std::move(r)),
        more_pages(std::move(more)) {}
  std::string keyspace, table;
  std::vector<ColDef> columns;
  std::vector<Row> rows;
  std::optional<std::string> more_pages; // paging state
  bool no_metadata = false;
  int32_t claim_rows = -1; // row_count to write, if not rows.size()
};

void fillMetadata(ResultMetadata& md, const RowsSpec& spec) {
  md.column_count = static_cast<int32_t>(spec.columns.size());
  bool per_column = false;
  for (const ColDef& c : spec.columns) {
    per_column = per_column || !c.keyspace.empty();
  }
  if (spec.no_metadata) {
    md.flags |= RowsFlags::NoMetadata;
    return;
  }
  if (!per_column) {
    md.flags |= RowsFlags::GlobalTablesSpec;
    md.keyspace = spec.keyspace;
    md.table = spec.table;
  }
  for (const ColDef& c : spec.columns) {
    ColumnSpec s;
    if (per_column) {
      s.keyspace = c.keyspace.empty() ? std::string_view(spec.keyspace) : std::string_view(c.keyspace);
      s.table = c.table.empty() ? std::string_view(spec.table) : std::string_view(c.table);
    }
    s.name = c.name;
    s.type = typeOf(c.type);
    md.columns.push_back(std::move(s));
  }
}

Buffer rowsBody(const RowsSpec& spec, uint8_t version = 4) {
  Result r;
  r.kind = ResultKind::Rows;
  fillMetadata(r.rows.metadata, spec);
  if (spec.more_pages) {
    r.rows.metadata.flags |= RowsFlags::HasMorePages;
    r.rows.metadata.paging_state = Value::of(asBytes(*spec.more_pages));
  }
  Buffer data;
  for (const Row& row : spec.rows) {
    for (const Cell& cell : row) {
      putValue(data, cell ? Value::of(asBytes(*cell)) : Value::null());
    }
  }
  r.rows.row_count = spec.claim_rows >= 0 ? spec.claim_rows : static_cast<int32_t>(spec.rows.size());
  r.rows.row_data = data;
  Buffer out;
  serializeResult(r, version, out);
  return out;
}

// PREPARED for a statement with `binds` markers against `bind_table`, whose rows are
// described by `result`.
Buffer preparedBody(std::string_view id, const std::vector<ColDef>& binds, std::vector<uint16_t> pk,
                    const std::string& bind_keyspace, const std::string& bind_table,
                    const RowsSpec& result, uint8_t version = 4) {
  Result r;
  r.kind = ResultKind::Prepared;
  r.prepared.id = asBytes(id);
  const std::string metadata_id = "0123456789abcdef";
  r.prepared.result_metadata_id = asBytes(metadata_id);
  PreparedMetadata& md = r.prepared.metadata;
  md.flags = RowsFlags::GlobalTablesSpec;
  md.column_count = static_cast<int32_t>(binds.size());
  if (version >= 4) {
    md.pk_indexes = std::move(pk);
  }
  md.keyspace = bind_keyspace;
  md.table = bind_table;
  if (binds.empty()) {
    md.flags = 0;
  }
  for (const ColDef& c : binds) {
    ColumnSpec s;
    s.name = c.name;
    s.type = typeOf(c.type);
    md.columns.push_back(std::move(s));
  }
  fillMetadata(r.prepared.result_metadata, result);
  Buffer out;
  serializeResult(r, version, out);
  return out;
}

SchemaChange schemaChange(const char* type, const char* target, const char* keyspace, const char* name) {
  SchemaChange c;
  c.change_type = type;
  c.target = target;
  c.keyspace = keyspace;
  c.name = name;
  return c;
}
Buffer changeResult(const char* type, const char* target, const char* keyspace, const char* name = "") {
  Result r;
  r.kind = ResultKind::SchemaChange;
  r.schema_change = schemaChange(type, target, keyspace, name);
  Buffer out;
  serializeResult(r, 4, out);
  return out;
}
Buffer changeEvent(const char* type, const char* target, const char* keyspace, const char* name = "") {
  Event e;
  e.type = "SCHEMA_CHANGE";
  e.schema_change = schemaChange(type, target, keyspace, name);
  Buffer out;
  serializeEvent(e, out);
  return out;
}

// The columns of the schema tables, as `SELECT *` returns them (Cassandra 5.0).
const std::vector<ColDef> kColumnsStar = {
    {"keyspace_name"}, {"table_name"}, {"column_name"}, {"clustering_order"},
    {"column_name_bytes", 0x0003}, {"kind"}, {"position", kInt}, {"type"}};
const std::vector<ColDef> kTablesStar = {{"keyspace_name"}, {"table_name"}, {"comment"},
                                         {"gc_grace_seconds", kInt}, {"id", kUuid}};
const std::vector<ColDef> kViewsStar = {{"keyspace_name"}, {"view_name"}, {"base_table_id", kUuid},
                                        {"base_table_name"}, {"include_all_columns", kBoolean}};
const std::vector<ColDef> kIndexesStar = {{"keyspace_name"}, {"table_name"}, {"index_name"}, {"kind"},
                                          {"options", kTextMap}};

Row col(const char* ks, const char* table, const char* column, const char* kind, int position,
        const char* type, const char* order = "none") {
  return {ks, table, column, order, column, kind, be32(position), type};
}

struct Conn {
  std::shared_ptr<SchemaCache> cache;
  ConnectionTracker tracker;
  int16_t next = 1;

  explicit Conn(std::shared_ptr<SchemaCache> c = std::make_shared<SchemaCache>(), TrackerOptions o = {})
      : cache(std::move(c)), tracker(cache, o) {}

  // Sends a request; returns its stream, or -1 if the tracker does not want the response.
  int16_t send(Opcode op, const Buffer& body, uint8_t version = 4, uint8_t flags = 0) {
    const int16_t stream = next++;
    const FrameHeader h = header(op, stream, version, flags);
    const RequestAction a = tracker.onRequest(h, body);
    CHECK_EQ(a == RequestAction::Track, tracker.wantsResponse(header(Opcode::Result, stream, version)));
    return a == RequestAction::Track ? stream : static_cast<int16_t>(-1);
  }
  int16_t query(std::string_view cql, const Params& p = {}) { return send(Opcode::Query, queryBody(cql, p)); }
  Outcome answer(int16_t stream, const Buffer& body, uint8_t version = 4, uint8_t flags = 0) {
    return tracker.onResponse(header(Opcode::Result, stream, version, flags), body);
  }
  Outcome event(const Buffer& body) {
    CHECK(tracker.wantsResponse(header(Opcode::Event, -1)));
    return tracker.onResponse(header(Opcode::Event, -1), body);
  }
  // A whole read in one step.
  Outcome read(std::string_view cql, const RowsSpec& rows, const Params& p = {}) {
    const int16_t s = query(cql, p);
    if (s < 0) {
      // Not tracked. A filter would not hand the response over; do it anyway, to show
      // that nothing is learned from it either way.
      return answer(next - 1, rowsBody(rows));
    }
    return answer(s, rowsBody(rows));
  }
  std::string key(const char* keyspace, const char* table) const {
    const Lookup l = cache->find(keyspace, table);
    if (!l.hasKey()) {
      return l.status == LookupStatus::Absent ? "<absent>" : l.status == LookupStatus::Known ? "<no key>" : "<unknown>";
    }
    std::string out;
    for (const KeyColumn& c : l.table->partition_key) {
      out += (out.empty() ? "" : ",") + c.name + ":" + c.type.toString();
    }
    out += "|";
    for (const KeyColumn& c : l.table->clustering) {
      out += c.name + ":" + c.type.toString() + (c.descending ? " desc" : "") + ",";
    }
    return out;
  }
};

RowsSpec columnsRows(std::vector<Row> rows, std::optional<std::string> more = {}) {
  return {"system_schema", "columns", kColumnsStar, std::move(rows), std::move(more)};
}

using K = Outcome::Kind;

} // namespace

TEST(tracker_full_reads_of_every_source) {
  Conn c;
  // Rows in the order Cassandra returns them: by table, then by column name.
  Outcome o = c.read("SELECT * FROM system_schema.columns",
                     columnsRows({col("app", "line_items", "line", "clustering", 0, "int", "desc"),
                                  col("app", "line_items", "order_id", "partition_key", 1, "uuid"),
                                  col("app", "line_items", "qty", "regular", -1, "int"),
                                  col("app", "line_items", "sku", "static", -1, "text"),
                                  col("app", "line_items", "tenant_id", "partition_key", 0, "text"),
                                  col("app", "by_sku", "sku", "partition_key", 0, "text"),
                                  col("app", "by_sku", "tenant_id", "clustering", 0, "text"),
                                  col("app", "users", "id", "partition_key", 0, "uuid"),
                                  col("app", "users", "tags", "regular", -1, "frozen<map<text, list<int>>>")}));
  CHECK(o.kind == K::Applied && o.source == Source::Columns);
  CHECK_EQ(c.key("app", "line_items"), std::string("tenant_id:text,order_id:uuid|line:int desc,"));
  CHECK_EQ(c.key("app", "users"), std::string("id:uuid|"));
  CHECK(c.cache->find("app", "users").table->kind == RelationKind::Unknown);

  o = c.read("SELECT * FROM system_schema.tables",
             {"system_schema", "tables", kTablesStar,
              {{"app", "line_items", "", be32(864000), std::string(16, 'i')},
               {"app", "users", std::nullopt, be32(1), std::string(16, 'j')}}});
  CHECK(o.kind == K::Applied && o.source == Source::Tables);
  CHECK(c.cache->find("app", "users").table->kind == RelationKind::Table);
  CHECK(c.cache->find("app", "by_sku").table->kind == RelationKind::Unknown);

  o = c.read("SELECT * FROM system_schema.views",
             {"system_schema", "views", kViewsStar,
              {{"app", "by_sku", std::string(16, 'i'), "line_items", std::string(1, '\0')}}});
  CHECK(o.kind == K::Applied);
  const Lookup view = c.cache->find("app", "by_sku");
  CHECK(view.table->kind == RelationKind::View && view.table->base_table == "line_items");
  CHECK_EQ(c.key("app", "by_sku"), std::string("sku:text|tenant_id:text,"));

  o = c.read("SELECT * FROM system_schema.indexes",
             {"system_schema", "indexes", kIndexesStar,
              {{"app", "users", "users_email_idx", "CUSTOM",
                textMap({{"class_name", "sai"}, {"target", "email"}})}}});
  CHECK(o.kind == K::Applied);
  const IndexLookup idx = c.cache->findIndex("app", "users_email_idx");
  CHECK(idx.found && idx.table == "users" && idx.index.kind == "CUSTOM" && idx.index.target == "email");
  CHECK_EQ(c.tracker.pendingCount(), size_t{0});

  // The virtual schema, on its own flag.
  o = c.read("SELECT * FROM system_virtual_schema.columns",
             {"system_virtual_schema", "columns", kColumnsStar,
              {col("system_views", "settings", "name", "partition_key", 0, "text")}});
  CHECK(o.kind == K::Applied);
  CHECK(c.cache->find("system_views", "settings").table->is_virtual);
  CHECK(c.cache->find("app", "users").hasKey());
  CHECK(c.cache->find("nowhere", "t").status == LookupStatus::Absent);
}

TEST(tracker_column_subsets) {
  // gocql's selection: enough.
  Conn c;
  const std::vector<ColDef> gocql = {{"keyspace_name"}, {"table_name"}, {"column_name"},
                                     {"clustering_order"}, {"type"}, {"kind"}, {"position", kInt}};
  Outcome o = c.read(
      "SELECT keyspace_name, table_name, column_name, clustering_order, type, kind, position FROM system_schema.columns",
      {"system_schema", "columns", gocql,
       {{"app", "t", "a", "none", "text", "partition_key", be32(0)},
        {"app", "t", "b", "desc", "timeuuid", "clustering", be32(0)}}});
  CHECK(o.kind == K::Applied);
  CHECK_EQ(c.key("app", "t"), std::string("a:text|b:timeuuid desc,"));
  // Without clustering_order the key is still learned (order is then not known to be DESC).
  Conn d;
  o = d.read("SELECT keyspace_name, table_name, column_name, type, kind, position FROM system_schema.columns",
             {"system_schema", "columns",
              {{"keyspace_name"}, {"table_name"}, {"column_name"}, {"type"}, {"kind"}, {"position", kInt}},
              {{"app", "t", "a", "text", "partition_key", be32(0)}}});
  CHECK(o.kind == K::Applied && d.key("app", "t") == "a:text|");
  // Any needed column missing: the result says too little, and nothing is concluded.
  const char* needed[] = {"keyspace_name", "table_name", "column_name", "type", "kind", "position"};
  for (const char* missing : needed) {
    Conn e;
    std::vector<ColDef> cols;
    Row row;
    std::string select;
    for (const char* n : needed) {
      if (std::string_view(n) == missing) {
        continue;
      }
      cols.push_back({n, std::string_view(n) == "position" ? kInt : kVarchar});
      row.push_back(std::string_view(n) == "position" ? be32(0) : std::string_view(n) == "kind" ? "partition_key" : "text");
      select += (select.empty() ? "" : ", ") + std::string(n);
    }
    o = e.read("SELECT " + select + " FROM system_schema.columns", {"system_schema", "columns", cols, {row}});
    CHECK_MSG(o.kind == K::Skipped && std::string_view(o.reason) == "needed columns were not selected", missing);
    CHECK_EQ(e.cache->generation(), uint64_t{0});
  }
  // Names only from the views table: not enough to say what the view is a view of.
  Conn f;
  o = f.read("SELECT keyspace_name, view_name FROM system_schema.views",
             {"system_schema", "views", {{"keyspace_name"}, {"view_name"}}, {{"app", "v"}}});
  CHECK(o.kind == K::Skipped);
  // Names only from the tables table is all that table has to say.
  o = f.read("SELECT keyspace_name, table_name FROM system_schema.tables",
             {"system_schema", "tables", {{"keyspace_name"}, {"table_name"}}, {{"app", "t"}}});
  CHECK(o.kind == K::Applied && f.cache->find("app", "t").table->kind == RelationKind::Table);
}

TEST(tracker_filtered_reads) {
  Conn c;
  c.read("SELECT * FROM system_schema.columns",
         columnsRows({col("app", "a", "k", "partition_key", 0, "int"),
                      col("app", "b", "k", "partition_key", 0, "int"),
                      col("other", "c", "k", "partition_key", 0, "int")}));
  // Python and Node after DDL: one table.
  Outcome o = c.read("SELECT * FROM system_schema.columns WHERE keyspace_name = 'app' AND table_name = 'a'",
                     columnsRows({col("app", "a", "k2", "partition_key", 0, "text")}));
  CHECK(o.kind == K::Applied);
  CHECK_EQ(c.key("app", "a"), std::string("k2:text|"));
  CHECK_EQ(c.key("app", "b"), std::string("k:int|"));
  CHECK_EQ(c.key("other", "c"), std::string("k:int|"));
  // The same table, now gone.
  o = c.read("SELECT * FROM system_schema.columns WHERE keyspace_name='app' AND table_name='a'", columnsRows({}));
  CHECK(o.kind == K::Applied && c.key("app", "a") == "<absent>" && c.key("app", "b") == "k:int|");
  // One keyspace.
  o = c.read("SELECT * FROM system_schema.columns WHERE keyspace_name = 'app'",
             columnsRows({col("app", "n", "k", "partition_key", 0, "int")}));
  CHECK(o.kind == K::Applied && c.key("app", "n") == "k:int|" && c.key("app", "b") == "<absent>");
  CHECK_EQ(c.key("other", "c"), std::string("k:int|"));
  // The views lookup Python sends for a table name: empty, and harmless.
  o = c.read("SELECT * FROM system_schema.views WHERE keyspace_name = 'app' AND view_name = 'n'",
             {"system_schema", "views", kViewsStar, {}});
  CHECK(o.kind == K::Applied && c.key("app", "n") == "k:int|");
  // Bound values instead of literals.
  o = c.read("SELECT * FROM system_schema.columns WHERE keyspace_name = ? AND table_name = ?",
             columnsRows({col("other", "c", "k9", "partition_key", 0, "int")}), {{"other", "c"}});
  CHECK(o.kind == K::Applied && c.key("other", "c") == "k9:int|");
  // Rows from outside the filter mean the filter was misread: the result is not used.
  o = c.read("SELECT * FROM system_schema.columns WHERE keyspace_name = 'app' AND table_name = 'n'",
             columnsRows({col("app", "n", "k", "partition_key", 0, "int"),
                          col("app", "zzz", "k", "partition_key", 0, "int")}));
  CHECK(o.kind == K::Skipped && std::string_view(o.reason) == "row outside the requested scope");
  CHECK(c.key("app", "zzz") == "<absent>");
  // A filter value the tracker cannot see: not tracked.
  CHECK(c.query("SELECT * FROM system_schema.columns WHERE keyspace_name = ?") < 0);
  CHECK(c.query("SELECT * FROM system_schema.columns WHERE keyspace_name = ?", {{"app"}, {}, false, true}) < 0);
  CHECK(c.query("SELECT * FROM system_schema.columns WHERE keyspace_name = ?", {{}, {}, false, false, true}) < 0);
}

TEST(tracker_paging) {
  Conn c;
  const char* q = "SELECT * FROM system_schema.columns";
  // line_items' two partition-key columns fall on different pages.
  int16_t s = c.query(q);
  Outcome o = c.answer(s, rowsBody(columnsRows({col("app", "a", "k", "partition_key", 0, "int"),
                                                col("app", "line_items", "order_id", "partition_key", 1, "uuid")},
                                               "state-1")));
  CHECK(o.kind == K::Page);
  // A page is partial knowledge: nothing is known yet, not even the tables it completed.
  CHECK(c.key("app", "a") == "<unknown>" && c.key("app", "line_items") == "<unknown>");
  CHECK_EQ(c.tracker.scanCount(), size_t{1});
  s = c.query(q, {{}, "state-1"});
  CHECK(s >= 0);
  o = c.answer(s, rowsBody(columnsRows({col("app", "line_items", "qty", "regular", -1, "int")}, "state-2")));
  CHECK(o.kind == K::Page && c.key("app", "line_items") == "<unknown>");
  s = c.query(q, {{}, "state-2"});
  o = c.answer(s, rowsBody(columnsRows({col("app", "line_items", "tenant_id", "partition_key", 0, "text"),
                                        col("app", "z", "k", "partition_key", 0, "int")})));
  CHECK(o.kind == K::Applied);
  CHECK_EQ(c.key("app", "line_items"), std::string("tenant_id:text,order_id:uuid|"));
  CHECK(c.key("app", "a") == "k:int|" && c.key("app", "z") == "k:int|");
  CHECK_EQ(c.tracker.scanCount(), size_t{0});

  // A read abandoned after its first page teaches nothing, and does not remove anything.
  s = c.query(q);
  c.answer(s, rowsBody(columnsRows({col("app", "a", "other", "partition_key", 0, "int")}, "state-x")));
  CHECK(c.key("app", "a") == "k:int|" && c.key("app", "z") == "k:int|");

  // A "later page" that does not continue a read this connection was seen to start is not
  // tracked: it could begin in the middle of a table.
  CHECK(c.query(q, {{}, "made-up-state"}) < 0);
  // The state of another statement, or of another scope, does not carry over.
  CHECK(c.query("SELECT * FROM system_schema.tables", {{}, "state-x"}) < 0);
  CHECK(c.query("SELECT * FROM system_schema.columns WHERE keyspace_name = 'app'", {{}, "state-x"}) < 0);
  // The real continuation still works, once.
  s = c.query(q, {{}, "state-x"});
  CHECK(s >= 0);
  CHECK(c.query(q, {{}, "state-x"}) < 0); // replay while the first is in flight
  o = c.answer(s, rowsBody(columnsRows({col("app", "b", "k", "partition_key", 0, "int")})));
  CHECK(o.kind == K::Applied && c.key("app", "a") == "other:int|" && c.key("app", "b") == "k:int|");
  CHECK(c.key("app", "z") == "<absent>");
  CHECK(c.query(q, {{}, "state-x"}) < 0); // and after it completed

  // A filtered, paged read.
  const char* f = "SELECT * FROM system_schema.columns WHERE keyspace_name = 'app' AND table_name = 't'";
  s = c.query(f);
  c.answer(s, rowsBody(columnsRows({col("app", "t", "a", "partition_key", 0, "int")}, "f1")));
  CHECK(c.key("app", "t") == "<absent>");
  s = c.query(f, {{}, "f1"});
  c.answer(s, rowsBody(columnsRows({col("app", "t", "b", "partition_key", 1, "int")})));
  CHECK_EQ(c.key("app", "t"), std::string("a:int,b:int|"));

  // An ERROR in the middle ends the read.
  s = c.query(q);
  c.answer(s, rowsBody(columnsRows({col("app", "t", "x", "partition_key", 0, "int")}, "e1")));
  s = c.query(q, {{}, "e1"});
  c.tracker.onResponse(header(Opcode::Error, s), {});
  CHECK(c.query(q, {{}, "e1"}) < 0);
  CHECK_EQ(c.key("app", "t"), std::string("a:int,b:int|"));
}

TEST(tracker_bare_table_names) {
  Conn c;
  // After `USE system_schema` the driver may leave the keyspace out; the metadata decides.
  Outcome o = c.read("SELECT * FROM columns", columnsRows({col("app", "t", "k", "partition_key", 0, "int")}));
  CHECK(o.kind == K::Applied && c.key("app", "t") == "k:int|");
  // The same statement in another keyspace reads a user's own table called `columns`,
  // filled with whatever its owner likes. The metadata says so, and nothing is learned.
  RowsSpec evil = columnsRows({col("app", "t", "evil", "partition_key", 0, "int"),
                               col("app", "new", "evil", "partition_key", 0, "int")});
  evil.keyspace = "evil";
  o = c.read("SELECT * FROM columns", evil);
  CHECK(o.kind == K::None);
  CHECK(c.key("app", "t") == "k:int|" && c.key("app", "new") == "<absent>");
  // A keyspace or table named almost like the real one.
  for (const char* ks : {"System_Schema", "system_schema2", "system", ""}) {
    evil.keyspace = ks;
    o = c.read("SELECT * FROM columns", evil);
    CHECK_MSG(o.kind == K::None && c.key("app", "t") == "k:int|", ks);
  }
  evil.keyspace = "system_schema";
  evil.table = "Columns";
  o = c.read("SELECT * FROM columns", evil);
  CHECK(o.kind == K::None && c.key("app", "t") == "k:int|");
  // A qualified statement answered with another table's rows: refused, and reported.
  evil.table = "columns";
  evil.keyspace = "evil";
  o = c.read("SELECT * FROM system_schema.columns", evil);
  CHECK(o.kind == K::Skipped && c.key("app", "t") == "k:int|");
  // The statement said `tables` and the rows are from `columns` (or the virtual schema).
  o = c.read("SELECT * FROM system_schema.tables", columnsRows({col("app", "t", "evil", "partition_key", 0, "int")}));
  CHECK(o.kind == K::Skipped && c.key("app", "t") == "k:int|");
  RowsSpec virt = columnsRows({col("app", "t", "evil", "partition_key", 0, "int")});
  virt.keyspace = "system_virtual_schema";
  o = c.read("SELECT * FROM system_schema.columns", virt);
  CHECK(o.kind == K::Skipped && c.key("app", "t") == "k:int|");
  // Columns that claim different tables.
  RowsSpec mixed = columnsRows({col("app", "t", "evil", "partition_key", 0, "int")});
  mixed.columns[0].keyspace = "system_schema";
  mixed.columns[0].table = "columns";
  mixed.columns[5].keyspace = "evil";
  mixed.columns[5].table = "columns";
  o = c.read("SELECT * FROM system_schema.columns", mixed);
  CHECK(o.kind == K::Skipped && c.key("app", "t") == "k:int|");
  // Per-column specs that all agree are fine.
  RowsSpec agree = columnsRows({col("app", "t", "k3", "partition_key", 0, "int")});
  for (ColDef& d : agree.columns) {
    d.keyspace = "system_schema";
    d.table = "columns";
  }
  o = c.read("SELECT * FROM system_schema.columns", agree);
  CHECK(o.kind == K::Applied && c.key("app", "t") == "k3:int|");
}

// What a client controls is the request. Every request shape that would make the result
// say something untrue is refused by the classifier (classifier_test.cc); here the results
// such requests would produce are fed in anyway, as an untracked response and as the
// response to an accepted statement, to show the result checks stand on their own.
TEST(tracker_hostile_results) {
  Conn c;
  c.read("SELECT * FROM system_schema.columns",
         columnsRows({col("app", "t", "tenant", "partition_key", 0, "text"),
                      col("app", "t", "order_id", "partition_key", 1, "uuid")}));
  const std::string good = "tenant:text,order_id:uuid|";
  CHECK_EQ(c.key("app", "t"), good);
  const uint64_t generation = c.cache->generation();

  // 1. Rejected statements: not tracked, and their results teach nothing even if handed in.
  const RowsSpec first_only = columnsRows({col("app", "t", "tenant", "partition_key", 0, "text")});
  for (const char* cql :
       {"SELECT * FROM system_schema.columns WHERE kind = 'partition_key' AND position = 0 ALLOW FILTERING",
        "SELECT * FROM system_schema.columns LIMIT 1",
        "SELECT * FROM system_schema.columns PER PARTITION LIMIT 1",
        "SELECT * FROM system_schema.columns WHERE keyspace_name = 'app' AND table_name = 't' AND column_name = 'tenant'",
        "SELECT keyspace_name, table_name, column_name, kind, position, type, kind AS kind2 FROM system_schema.columns",
        "SELECT JSON * FROM system_schema.columns"}) {
    CHECK_MSG(c.query(cql) < 0, cql);
    const Outcome o = c.answer(c.next - 1, rowsBody(first_only));
    CHECK_MSG(o.kind == K::None, cql);
  }
  CHECK_EQ(c.key("app", "t"), good);

  // 2. Results that do not fit an accepted statement.
  const char* q = "SELECT * FROM system_schema.columns";
  // An alias gives two columns one name: which is the real one cannot be told.
  RowsSpec dup = columnsRows({});
  dup.columns.push_back({"kind"});
  dup.rows.push_back({"app", "t", "tenant", "none", "tenant", "partition_key", be32(0), "text", "regular"});
  Outcome o = c.read(q, dup);
  CHECK(o.kind == K::Skipped);
  // A column of the right name and the wrong type (an alias of another column).
  RowsSpec wrong_type = columnsRows({col("app", "t", "tenant", "partition_key", 0, "text")});
  wrong_type.columns[6].type = kVarchar; // position as text
  CHECK(c.read(q, wrong_type).kind == K::Skipped);
  wrong_type = columnsRows({col("app", "t", "tenant", "partition_key", 0, "text")});
  wrong_type.columns[5].type = kInt; // kind as int
  CHECK(c.read(q, wrong_type).kind == K::Skipped);
  // SELECT JSON: one column called [json].
  CHECK(c.read(q, {"system_schema", "columns", {{"[json]"}}, {{"{\"keyspace_name\": \"app\"}"}}}).kind == K::Skipped);
  // Null where a primary key column should be.
  Row null_row = col("app", "t", "tenant", "partition_key", 0, "text");
  null_row[1] = std::nullopt;
  CHECK(c.read(q, columnsRows({null_row})).kind == K::Skipped);
  // Rows cut short, and a row count that promises more than there is.
  RowsSpec torn = columnsRows({col("app", "t", "tenant", "partition_key", 0, "text")});
  torn.rows[0].pop_back();
  CHECK(c.read(q, torn).kind == K::Skipped);
  RowsSpec overcount = columnsRows({col("app", "t", "tenant", "partition_key", 0, "text")});
  overcount.claim_rows = 2;
  CHECK(c.read(q, overcount).kind == K::Skipped);
  RowsSpec undercount = columnsRows({col("app", "t", "tenant", "partition_key", 0, "text"),
                                     col("app", "t", "x", "partition_key", 1, "text")});
  undercount.claim_rows = 1;
  CHECK(c.read(q, undercount).kind == K::Skipped);
  // No metadata on a statement that was never prepared.
  RowsSpec bare = columnsRows({col("app", "t", "tenant", "partition_key", 0, "text")});
  bare.no_metadata = true;
  CHECK(c.read(q, bare).kind == K::Skipped);
  // A body that is not a RESULT at all.
  const int16_t s = c.query(q);
  CHECK(c.answer(s, Buffer{0, 0, 0, 2, 0xff}).kind == K::Skipped);

  CHECK_EQ(c.key("app", "t"), good);
  CHECK_EQ(c.cache->generation(), generation);

  // 3. A well-formed result whose rows do not make sense leaves that table unknown, which
  // is the safe direction; it cannot produce a wrong key.
  o = c.read(q, columnsRows({col("app", "t", "order_id", "partition_key", 1, "uuid")}));
  CHECK(o.kind == K::Applied && c.key("app", "t") == "<unknown>");
  Row no_position = col("app", "u", "k", "partition_key", 0, "int");
  no_position[6] = std::nullopt;
  Row no_type = col("app", "v", "k", "partition_key", 0, "int");
  no_type[7] = std::nullopt;
  Row short_position = col("app", "w", "k", "partition_key", 0, "int");
  short_position[6] = std::string("\0\0", 2);
  o = c.read(q, columnsRows({no_position, no_type, short_position}));
  CHECK(o.kind == K::Applied);
  CHECK(c.key("app", "u") == "<unknown>" && c.key("app", "v") == "<unknown>" && c.key("app", "w") == "<unknown>");
  CHECK_EQ(c.cache->stats().keys_rejected, uint64_t{4});
}

TEST(tracker_prepared_schema_reads) {
  Conn c;
  // gocql: PREPARE, then EXECUTE with SKIP_METADATA.
  const char* q = "SELECT keyspace_name, table_name, column_name, clustering_order, type, kind, position FROM system_schema.columns";
  const std::vector<ColDef> cols = {{"keyspace_name"}, {"table_name"}, {"column_name"},
                                    {"clustering_order"}, {"type"}, {"kind"}, {"position", kInt}};
  int16_t s = c.send(Opcode::Prepare, prepareBody(q));
  CHECK(s >= 0);
  Outcome o = c.answer(s, preparedBody("id-columns", {}, {}, "", "", {"system_schema", "columns", cols, {}}));
  CHECK(o.kind == K::Prepared && o.ticket != 0);
  CHECK_EQ(c.tracker.preparedCount(), size_t{1});
  s = c.send(Opcode::Execute, executeBody("id-columns", {{}, {}, true}));
  CHECK(s >= 0);
  RowsSpec rows = {"system_schema", "columns", cols,
                   {{"app", "t", "a", "none", "text", "partition_key", be32(0)},
                    {"app", "t", "b", "asc", "int", "clustering", be32(0)}}};
  rows.no_metadata = true;
  o = c.answer(s, rowsBody(rows));
  CHECK(o.kind == K::Applied && c.key("app", "t") == "a:text|b:int,");
  // With metadata it works as well, and paging continues by prepared id.
  rows.no_metadata = false;
  rows.more_pages = "p1";
  rows.rows = {{"app", "t", "a2", "none", "text", "partition_key", be32(0)}};
  s = c.send(Opcode::Execute, executeBody("id-columns"));
  CHECK(c.answer(s, rowsBody(rows)).kind == K::Page);
  CHECK(c.query(q, {{}, "p1"}) < 0); // the paging state belongs to the EXECUTE, not to a QUERY
  rows.more_pages.reset();
  rows.no_metadata = true;
  rows.rows = {{"app", "u", "k", "none", "int", "partition_key", be32(0)}};
  s = c.send(Opcode::Execute, executeBody("id-columns", {{}, "p1", true}));
  CHECK(s >= 0);
  CHECK(c.answer(s, rowsBody(rows)).kind == K::Applied);
  CHECK(c.key("app", "t") == "a2:text|" && c.key("app", "u") == "k:int|");

  // A prepared, filtered read: the filter values come with each EXECUTE.
  const char* f = "SELECT * FROM system_schema.columns WHERE keyspace_name = ? AND table_name = ?";
  s = c.send(Opcode::Prepare, prepareBody(f));
  c.answer(s, preparedBody("id-filtered", {{"keyspace_name"}, {"table_name"}}, {0}, "system_schema", "columns",
                           columnsRows({})));
  s = c.send(Opcode::Execute, executeBody("id-filtered", {{"app", "t"}}));
  CHECK(s >= 0);
  o = c.answer(s, rowsBody(columnsRows({col("app", "t", "z", "partition_key", 0, "int")})));
  CHECK(o.kind == K::Applied && c.key("app", "t") == "z:int|" && c.key("app", "u") == "k:int|");
  // Too few values, or a null: not tracked.
  CHECK(c.send(Opcode::Execute, executeBody("id-filtered", {{"app"}})) < 0);
  CHECK(c.send(Opcode::Execute, executeBody("id-filtered", {{"app"}, {}, false, false, true})) < 0);

  // Not registered: an id this connection did not prepare, a statement whose PREPARED
  // result names another table, one with more bind markers than the classifier saw, one
  // without result metadata, and a statement in a rejected shape.
  CHECK(c.send(Opcode::Execute, executeBody("id-unknown")) < 0);
  RowsSpec evil = columnsRows({});
  evil.keyspace = "evil";
  s = c.send(Opcode::Prepare, prepareBody("SELECT * FROM columns"));
  CHECK(c.answer(s, preparedBody("id-evil", {}, {}, "", "", evil)).kind == K::Prepared);
  CHECK(c.send(Opcode::Execute, executeBody("id-evil")) < 0);
  s = c.send(Opcode::Prepare, prepareBody("SELECT * FROM system_schema.columns"));
  c.answer(s, preparedBody("id-markers", {{"x"}}, {}, "system_schema", "columns", columnsRows({})));
  CHECK(c.send(Opcode::Execute, executeBody("id-markers", {{"x"}})) < 0);
  RowsSpec none = columnsRows({});
  none.no_metadata = true;
  s = c.send(Opcode::Prepare, prepareBody("SELECT * FROM system_schema.columns"));
  c.answer(s, preparedBody("id-nometa", {}, {}, "", "", none));
  CHECK(c.send(Opcode::Execute, executeBody("id-nometa")) < 0);
  s = c.send(Opcode::Prepare, prepareBody("SELECT * FROM system_schema.columns LIMIT ?"));
  c.answer(s, preparedBody("id-limit", {{"[limit]", kInt}}, {}, "system_schema", "columns", columnsRows({})));
  CHECK(c.send(Opcode::Execute, executeBody("id-limit", {{be32(1)}})) < 0);
  // A PREPARE that failed registers nothing.
  s = c.send(Opcode::Prepare, prepareBody("SELECT * FROM system_schema.tables"));
  c.tracker.onResponse(header(Opcode::Error, s), {});
  CHECK_EQ(c.tracker.pendingCount(), size_t{0});
  // Another connection does not know this connection's statements.
  Conn other(c.cache);
  CHECK(other.send(Opcode::Execute, executeBody("id-columns")) < 0);
}

TEST(tracker_schema_change_signals) {
  Conn c;
  const auto fill = [&] {
    c.read("SELECT * FROM system_schema.columns",
           columnsRows({col("app", "t", "k", "partition_key", 0, "int"),
                        col("app", "u", "k", "partition_key", 0, "int")}));
  };
  fill();
  // The connection that runs the DDL gets the change as its result.
  int16_t s = c.query("ALTER TABLE app.t RENAME k TO k2");
  CHECK(s >= 0);
  CHECK(c.answer(s, changeResult("UPDATED", "TABLE", "app", "t")).kind == K::SchemaChange);
  CHECK(c.key("app", "t") == "<unknown>" && c.key("app", "u") == "k:int|");
  fill();
  // A registered connection gets it as an event. Events are always wanted.
  CHECK(c.event(changeEvent("DROPPED", "TABLE", "app", "u")).kind == K::SchemaChange);
  CHECK(c.key("app", "u") == "<absent>" && c.key("app", "t") == "k:int|");
  CHECK(c.event(changeEvent("CREATED", "TABLE", "app", "u")).kind == K::SchemaChange);
  CHECK(c.key("app", "u") == "<unknown>");
  CHECK(c.event(changeEvent("DROPPED", "KEYSPACE", "app")).kind == K::SchemaChange);
  CHECK(c.key("app", "t") == "<absent>");
  // Other events pass by.
  Event status;
  status.type = "STATUS_CHANGE";
  status.change = "UP";
  const uint8_t ip[4] = {10, 0, 0, 1};
  status.node = {Bytes(ip, 4), 9042};
  Buffer body;
  serializeEvent(status, body);
  CHECK(c.event(body).kind == K::None);
  // DDL that changed nothing (IF EXISTS on a missing table) answers Void.
  fill();
  s = c.query("DROP TABLE IF EXISTS app.nope");
  Result v;
  v.kind = ResultKind::Void;
  Buffer void_body;
  serializeResult(v, 4, void_body);
  CHECK(c.answer(s, void_body).kind == K::None && c.key("app", "t") == "k:int|");
  // Prepared DDL (gocql prepares everything): the EXECUTE is tracked on this connection.
  s = c.send(Opcode::Prepare, prepareBody("DROP TABLE app.t"));
  c.answer(s, preparedBody("id-drop", {}, {}, "", "", {"", "", {}, {}}));
  s = c.send(Opcode::Execute, executeBody("id-drop"));
  CHECK(s >= 0);
  CHECK(c.answer(s, changeResult("DROPPED", "TABLE", "app", "t")).kind == K::SchemaChange);
  CHECK(c.key("app", "t") == "<absent>");
  // A Schema_change result on a stream the tracker did not ask for (DDL prepared on another
  // connection) still invalidates if the filter hands it over.
  fill();
  CHECK(!c.tracker.wantsResponse(header(Opcode::Result, 999)));
  CHECK(c.answer(999, changeResult("UPDATED", "TABLE", "app", "u")).kind == K::SchemaChange);
  CHECK(c.key("app", "u") == "<unknown>");
  // With tracing and warnings in front of the message.
  fill();
  BodyPrefix prefix;
  const std::string trace(16, 't');
  prefix.tracing_id = asBytes(trace);
  prefix.warnings = {"careful"};
  FrameHeader h = header(Opcode::Result, 1000, 4, FrameFlags::Tracing | FrameFlags::Warning);
  Buffer traced;
  serializeBodyPrefix(h, prefix, traced);
  const Buffer msg = changeResult("UPDATED", "TABLE", "app", "t");
  traced.insert(traced.end(), msg.begin(), msg.end());
  CHECK(c.tracker.onResponse(h, traced).kind == K::SchemaChange);
  CHECK(c.key("app", "t") == "<unknown>");
}

// The race that the tickets exist for, through the tracker: a read is sent, the table
// changes, the event overtakes the answer.
TEST(tracker_answers_overtaken_by_events) {
  auto cache = std::make_shared<SchemaCache>();
  Conn control(cache), app(cache);
  control.read("SELECT * FROM system_schema.columns",
               columnsRows({col("app", "t", "tenant", "partition_key", 0, "text")}));
  // In flight: a full read, a filtered read, and an application PREPARE.
  const int16_t full = control.query("SELECT * FROM system_schema.columns");
  const int16_t filtered =
      control.query("SELECT * FROM system_schema.columns WHERE keyspace_name = 'app' AND table_name = 't'");
  const int16_t prep = app.send(Opcode::Prepare, prepareBody("SELECT * FROM app.t WHERE tenant = ?"));
  // The table is dropped and recreated with another key; the events arrive first.
  control.event(changeEvent("DROPPED", "TABLE", "app", "t"));
  control.event(changeEvent("CREATED", "TABLE", "app", "t"));
  const RowsSpec old_rows = columnsRows({col("app", "t", "tenant", "partition_key", 0, "text")});
  CHECK(control.answer(full, rowsBody(old_rows)).kind == K::Applied);
  CHECK(control.answer(filtered, rowsBody(old_rows)).kind == K::Applied);
  CHECK(control.key("app", "t") == "<unknown>");
  const Outcome o = app.answer(prep, preparedBody("id-t", {{"tenant"}}, {0}, "app", "t",
                                                  {"app", "t", {{"tenant"}}, {}}));
  CHECK(o.kind == K::Prepared);
  PreparedMetadata md;
  md.flags = RowsFlags::GlobalTablesSpec;
  md.keyspace = "app";
  md.table = "t";
  md.columns = {{"", "", "tenant", typeOf(kVarchar)}};
  md.pk_indexes = {0};
  const std::vector<std::string_view> names = {"tenant"};
  cache->learnPrepared(*keyFromPrepared(md, names), o.ticket);
  CHECK(control.key("app", "t") == "<unknown>");
  // What is sent after the change is believed.
  control.read("SELECT * FROM system_schema.columns WHERE keyspace_name = 'app' AND table_name = 't'",
               columnsRows({col("app", "t", "order_id", "partition_key", 0, "uuid")}));
  CHECK_EQ(control.key("app", "t"), std::string("order_id:uuid|"));
}

TEST(tracker_bounds) {
  TrackerOptions options;
  options.max_pending = 4;
  options.max_prepared = 2;
  options.max_scans = 2;
  options.max_scan_bytes = 600;
  Conn c(std::make_shared<SchemaCache>(), options);
  const char* q = "SELECT * FROM system_schema.columns";
  // Pending requests: the fifth is not tracked; answering one frees a slot.
  std::vector<int16_t> streams;
  for (int i = 0; i < 4; i++) {
    streams.push_back(c.query(q));
    CHECK(streams.back() >= 0);
  }
  CHECK(c.query(q) < 0);
  CHECK(c.send(Opcode::Prepare, prepareBody("SELECT * FROM t")) < 0);
  CHECK(c.query("DROP TABLE t") < 0);
  CHECK_EQ(c.tracker.pendingCount(), size_t{4});
  c.answer(streams[0], rowsBody(columnsRows({})));
  c.tracker.forget(streams[1]);
  CHECK(!c.tracker.wantsResponse(header(Opcode::Result, streams[1])));
  CHECK_EQ(c.tracker.pendingCount(), size_t{2});
  // A new request on a stream id replaces what was tracked there.
  c.tracker.onRequest(header(Opcode::Query, streams[2]), queryBody("SELECT * FROM app.t"));
  CHECK(!c.tracker.wantsResponse(header(Opcode::Result, streams[2])));
  c.tracker.forget(streams[3]);
  CHECK_EQ(c.tracker.pendingCount(), size_t{0});

  // Paged reads in progress: the oldest is abandoned.
  for (const char* state : {"s1", "s2", "s3"}) {
    const int16_t s = c.query(q);
    c.answer(s, rowsBody(columnsRows({col("app", "t", "k", "partition_key", 0, "int")}, state)));
  }
  CHECK_EQ(c.tracker.scanCount(), size_t{2});
  CHECK(c.query(q, {{}, "s1"}) < 0);
  int16_t s = c.query(q, {{}, "s3"});
  CHECK(s >= 0);
  CHECK(c.answer(s, rowsBody(columnsRows({}))).kind == K::Applied);
  CHECK_EQ(c.key("app", "t"), std::string("k:int|"));

  // A read that grows past the memory bound is dropped, whole.
  std::vector<Row> many;
  for (int i = 0; i < 20; i++) {
    const std::string name = "table_" + std::to_string(i);
    many.push_back(col("big", name.c_str(), "k", "partition_key", 0, "int"));
  }
  Outcome o = c.read(q, columnsRows(many));
  CHECK(o.kind == K::Skipped && std::string_view(o.reason) == "schema read too large");
  CHECK(c.key("big", "table_0") == "<unknown>" && c.key("app", "t") == "k:int|");
  // Regular columns do not count: only key columns are kept.
  many.clear();
  for (int i = 0; i < 200; i++) {
    const std::string name = "c" + std::to_string(i);
    many.push_back(col("app", "t", name.c_str(), "regular", -1, "int"));
  }
  many.push_back(col("app", "t", "k", "partition_key", 0, "int"));
  CHECK(c.read(q, columnsRows(many)).kind == K::Applied);
  // Across pages too.
  s = c.query(q);
  std::vector<Row> page;
  for (int i = 0; i < 5; i++) {
    const std::string name = "p" + std::to_string(i);
    page.push_back(col("big", name.c_str(), "k", "partition_key", 0, "int"));
  }
  CHECK(c.answer(s, rowsBody(columnsRows(page, "b1"))).kind == K::Page);
  s = c.query(q, {{}, "b1"});
  CHECK(c.answer(s, rowsBody(columnsRows(page, "b2"))).kind == K::Skipped);
  CHECK(c.query(q, {{}, "b2"}) < 0);

  // Prepared statements: the oldest is forgotten.
  for (const char* id : {"p1", "p2", "p3"}) {
    s = c.send(Opcode::Prepare, prepareBody("SELECT * FROM system_schema.tables"));
    c.answer(s, preparedBody(id, {}, {}, "", "", {"system_schema", "tables", kTablesStar, {}}));
  }
  CHECK_EQ(c.tracker.preparedCount(), size_t{2});
  CHECK(c.send(Opcode::Execute, executeBody("p1")) < 0);
  CHECK(c.send(Opcode::Execute, executeBody("p3")) >= 0);
}

TEST(tracker_protocol_versions_and_flags) {
  for (const uint8_t version : {uint8_t{3}, uint8_t{4}, uint8_t{5}}) {
    Conn c;
    const int16_t s = c.send(Opcode::Query, queryBody("SELECT * FROM system_schema.columns WHERE keyspace_name = ?",
                                                      {{"app"}}, version),
                             version);
    CHECK_MSG(s >= 0, int(version));
    const Outcome o = c.answer(s, rowsBody(columnsRows({col("app", "t", "k", "partition_key", 0, "int")}), version),
                               version);
    CHECK_MSG(o.kind == K::Applied && c.key("app", "t") == "k:int|", int(version));
  }
  Conn c;
  // A request with a custom payload in front of the statement.
  Buffer body;
  putU16(body, 1);
  putString(body, "k");
  putValue(body, Value::of(asBytes(std::string_view("v"))));
  const Buffer q = queryBody("SELECT * FROM system_schema.tables");
  body.insert(body.end(), q.begin(), q.end());
  CHECK(c.send(Opcode::Query, body, 4, FrameFlags::CustomPayload) >= 0);
  // Versions this library does not read are left alone.
  CHECK(c.send(Opcode::Query, queryBody("SELECT * FROM system_schema.tables"), 6) < 0);
  CHECK(c.tracker.onResponse(header(Opcode::Event, -1, 6), changeEvent("DROPPED", "KEYSPACE", "app")).kind == K::None);
  // Other opcodes, and bodies that do not parse.
  CHECK(c.send(Opcode::Batch, {}) < 0);
  CHECK(c.send(Opcode::Register, {}) < 0);
  CHECK(c.send(Opcode::Query, Buffer{1, 2, 3}) < 0);
  CHECK(c.send(Opcode::Query, {}) < 0);
  CHECK(c.event(Buffer{0, 1}).kind == K::None);
  // A compressed body on a connection that negotiated no compression cannot be read.
  CHECK(c.send(Opcode::Query, queryBody("SELECT * FROM system_schema.tables"), 4, FrameFlags::Compression) < 0);
}

// Several connections on several threads feed one cache while readers look tables up: the
// arrangement the filter runs in. Each thread owns its tracker; only the cache is shared.
// Run under TSan (make test-tsan).
TEST(tracker_concurrent_connections) {
  auto cache = std::make_shared<SchemaCache>();
  std::atomic<bool> stop{false};
  std::atomic<uint64_t> bad{0}, lookups{0};
  std::vector<std::thread> readers, writers;
  for (int r = 0; r < 2; r++) {
    readers.emplace_back([&] {
      SchemaReader reader(cache);
      uint64_t n = 0;
      while (!stop.load(std::memory_order_relaxed)) {
        const Lookup l = reader.find("app", "t");
        n++;
        if (l.hasKey() && !(l.table->partition_key.size() == 2 && l.table->partition_key[0].name == "tenant" &&
                            l.table->partition_key[1].name == "order_id")) {
          bad++;
        }
      }
      lookups += n;
    });
  }
  for (int w = 0; w < 3; w++) {
    writers.emplace_back([&, w] {
      Conn c(cache);
      for (int i = 0; i < 400; i++) {
        switch ((i + w) % 4) {
        case 0: // a paged full read, the key split across pages
        {
          const std::string state = "s" + std::to_string(i);
          int16_t s = c.query("SELECT * FROM system_schema.columns");
          c.answer(s, rowsBody(columnsRows({col("app", "t", "order_id", "partition_key", 1, "uuid")}, state)));
          s = c.query("SELECT * FROM system_schema.columns", {{}, state});
          c.answer(s, rowsBody(columnsRows({col("app", "t", "tenant", "partition_key", 0, "text")})));
          break;
        }
        case 1:
          c.read("SELECT * FROM system_schema.columns WHERE keyspace_name = 'app' AND table_name = 't'",
                 columnsRows({col("app", "t", "order_id", "partition_key", 1, "uuid"),
                              col("app", "t", "tenant", "partition_key", 0, "text")}));
          break;
        case 2:
          c.event(changeEvent(i % 8 < 4 ? "UPDATED" : "DROPPED", "TABLE", "app", "t"));
          break;
        case 3: {
          const int16_t s = c.query("ALTER TABLE app.t WITH comment = 'x'");
          c.answer(s, changeResult("UPDATED", "TABLE", "app", "t"));
          break;
        }
        }
      }
    });
  }
  for (auto& t : writers) {
    t.join();
  }
  stop = true;
  for (auto& t : readers) {
    t.join();
  }
  CHECK_EQ(bad.load(), uint64_t{0});
  CHECK(lookups.load() > 0);
}
