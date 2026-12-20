// SchemaCache on its own: scans built by hand, invalidations, PREPARED knowledge, ordering,
// bounds, and concurrent readers and writers.
#include <atomic>
#include <thread>

#include "cql_schema/cache.h"
#include "test.h"

using namespace cql;
using namespace cql::schema;

namespace {

struct Col {
  const char* table;
  const char* column;
  const char* kind; // "pk" or "ck"
  int position;
  const char* type;
};

Scan columnsScan(SchemaCache& cache, const char* keyspace, std::initializer_list<Col> cols,
                 Scope scope = {}) {
  Scan s;
  s.source = Source::Columns;
  s.scope = std::move(scope);
  s.ticket = cache.ticket();
  for (const Col& c : cols) {
    s.columns.push_back({keyspace, c.table, c.column, c.type, std::string_view(c.kind) == "pk",
                         c.position, false});
  }
  return s;
}

Scan namesScan(SchemaCache& cache, Source source, const char* keyspace,
               std::initializer_list<std::pair<const char*, const char*>> names, Scope scope = {}) {
  Scan s;
  s.source = source;
  s.scope = std::move(scope);
  s.ticket = cache.ticket();
  for (const auto& [name, base] : names) {
    s.names.push_back({keyspace, name, base});
  }
  return s;
}

SchemaChange change(const char* type, const char* target, const char* keyspace, const char* name = "") {
  SchemaChange c;
  c.change_type = type;
  c.target = target;
  c.keyspace = keyspace;
  c.name = name;
  return c;
}

std::string key(const Lookup& l) {
  if (!l.hasKey()) {
    return l.status == LookupStatus::Absent ? "<absent>" : l.status == LookupStatus::Known ? "<no key>" : "<unknown>";
  }
  std::string out;
  for (const KeyColumn& c : l.table->partition_key) {
    out += (out.empty() ? "" : ",") + c.name + ":" + c.type.toString();
  }
  if (l.table->clustering_known) {
    out += "|";
    for (const KeyColumn& c : l.table->clustering) {
      out += c.name + ":" + c.type.toString() + (c.descending ? " desc" : "") + ",";
    }
  }
  return out;
}

PreparedKey preparedKey(const char* keyspace, const char* table,
                        std::initializer_list<std::pair<const char*, const char*>> cols) {
  PreparedKey k;
  k.keyspace = keyspace;
  k.table = table;
  for (const auto& [name, type] : cols) {
    k.partition_key.push_back({name, *parseCqlType(type), false});
  }
  return k;
}

Scope ks(const char* keyspace) { return {std::string(keyspace), std::nullopt}; }
Scope tbl(const char* keyspace, const char* table) {
  return {std::string(keyspace), std::string(table)};
}

} // namespace

TEST(cache_three_states) {
  SchemaCache cache;
  CHECK(cache.find("app", "t").status == LookupStatus::Unknown);
  // Rows in any order; positions order the key.
  cache.apply(columnsScan(cache, "app",
                          {{"t", "c", "ck", 0, "timeuuid"},
                           {"t", "b", "pk", 1, "uuid"},
                           {"t", "a", "pk", 0, "text"},
                           {"u", "id", "pk", 0, "int"}}));
  CHECK_EQ(key(cache.find("app", "t")), std::string("a:text,b:uuid|c:timeuuid,"));
  CHECK_EQ(key(cache.find("app", "u")), std::string("id:int|"));
  const Lookup t = cache.find("app", "t");
  CHECK(t.status == LookupStatus::Known && t.table->key_source == KeySource::Schema &&
        t.table->kind == RelationKind::Unknown && t.table->keyspace == "app" && t.table->name == "t");
  // The full read makes absence knowable inside keyspaces it listed...
  CHECK(cache.find("app", "nope").status == LookupStatus::Absent);
  // ...and for other keyspaces once the virtual schema has been read in full as well.
  CHECK(cache.find("other", "t").status == LookupStatus::Unknown);
  Scan v = columnsScan(cache, "system_views", {{"settings", "name", "pk", 0, "text"}});
  v.is_virtual = true;
  cache.apply(v);
  CHECK(cache.find("other", "t").status == LookupStatus::Absent);
  CHECK(cache.find("system_views", "settings").table->is_virtual);
  CHECK(!cache.find("app", "t").table->is_virtual);
  // Names are exact.
  CHECK(cache.find("App", "t").status == LookupStatus::Absent);
  CHECK(cache.find("app", "T").status == LookupStatus::Absent);
}

TEST(cache_tables_and_views_confirm_kind) {
  SchemaCache cache;
  cache.apply(columnsScan(cache, "app",
                          {{"orders", "tenant", "pk", 0, "text"},
                           {"by_customer", "customer", "pk", 0, "uuid"},
                           {"by_customer", "tenant", "ck", 0, "text"}}));
  CHECK(cache.find("app", "orders").table->kind == RelationKind::Unknown);
  cache.apply(namesScan(cache, Source::Tables, "app", {{"orders", ""}}));
  cache.apply(namesScan(cache, Source::Views, "app", {{"by_customer", "orders"}}));
  CHECK(cache.find("app", "orders").table->kind == RelationKind::Table);
  const Lookup v = cache.find("app", "by_customer");
  CHECK(v.table->kind == RelationKind::View && v.table->base_table == "orders");
  CHECK_EQ(key(v), std::string("customer:uuid|tenant:text,"));
  const auto views = cache.snapshot()->viewsOf("app", "orders");
  CHECK(views.size() == 1 && views[0]->name == "by_customer");
  CHECK(cache.snapshot()->viewsOf("app", "by_customer").empty());

  // A later read of the views that no longer lists it withdraws the fact.
  cache.apply(namesScan(cache, Source::Views, "app", {}));
  CHECK(cache.find("app", "by_customer").table->kind == RelationKind::Unknown);
  // Either order of arrival gives the same result (Python's startup reads race).
  SchemaCache other;
  other.apply(namesScan(other, Source::Views, "app", {{"by_customer", "orders"}}));
  other.apply(namesScan(other, Source::Tables, "app", {{"orders", ""}}));
  CHECK(other.find("app", "orders").status == LookupStatus::Known && !other.find("app", "orders").hasKey());
  other.apply(columnsScan(other, "app",
                          {{"orders", "tenant", "pk", 0, "text"},
                           {"by_customer", "customer", "pk", 0, "uuid"}}));
  CHECK(other.find("app", "orders").table->kind == RelationKind::Table && other.find("app", "orders").hasKey());
  CHECK(other.find("app", "by_customer").table->kind == RelationKind::View);
}

TEST(cache_indexes) {
  SchemaCache cache;
  cache.apply(columnsScan(cache, "app", {{"users", "id", "pk", 0, "uuid"}}));
  Scan s;
  s.source = Source::Indexes;
  s.ticket = cache.ticket();
  s.indexes.push_back({"app", "users", {"users_email_idx", "CUSTOM", "email"}});
  s.indexes.push_back({"app", "users", {"a_idx", "COMPOSITES", "values(tags)"}});
  cache.apply(s);
  const Lookup users = cache.find("app", "users");
  CHECK(users.table->indexes.size() == 2 && users.table->indexes[0].name == "a_idx");
  const IndexLookup i = cache.findIndex("app", "users_email_idx");
  CHECK(i.found && i.table == "users" && i.index.kind == "CUSTOM" && i.index.target == "email");
  CHECK(!cache.findIndex("app", "users").found);
  CHECK(!cache.findIndex("nope", "users_email_idx").found);
  // CREATE / DROP INDEX arrive as UPDATED TABLE and forget the table with its indexes.
  cache.onSchemaChange(change("UPDATED", "TABLE", "app", "users"));
  CHECK(!cache.findIndex("app", "users_email_idx").found);
  CHECK(cache.find("app", "users").status == LookupStatus::Unknown);
  // A full read without the index removes it.
  cache.apply(columnsScan(cache, "app", {{"users", "id", "pk", 0, "uuid"}}));
  cache.apply(s = [&] { Scan again = s; again.ticket = cache.ticket(); return again; }());
  CHECK(cache.findIndex("app", "a_idx").found);
  Scan none;
  none.source = Source::Indexes;
  none.ticket = cache.ticket();
  cache.apply(none);
  CHECK(!cache.findIndex("app", "a_idx").found && cache.find("app", "users").hasKey());
}

TEST(cache_filtered_read_touches_only_its_scope) {
  SchemaCache cache;
  cache.apply(columnsScan(cache, "app", {{"a", "x", "pk", 0, "int"}, {"b", "y", "pk", 0, "int"}}));
  cache.apply(columnsScan(cache, "other", {{"c", "z", "pk", 0, "int"}}, ks("other")));
  // One table of one keyspace, with a new key (as after a re-create the cache missed).
  cache.apply(columnsScan(cache, "app", {{"a", "x2", "pk", 0, "text"}}, tbl("app", "a")));
  CHECK_EQ(key(cache.find("app", "a")), std::string("x2:text|"));
  CHECK_EQ(key(cache.find("app", "b")), std::string("y:int|"));
  CHECK_EQ(key(cache.find("other", "c")), std::string("z:int|"));
  CHECK_EQ(cache.stats().key_changes, uint64_t{1});
  // One keyspace: its missing table goes, other keyspaces stay.
  cache.apply(columnsScan(cache, "app", {{"a", "x2", "pk", 0, "text"}}, ks("app")));
  CHECK(cache.find("app", "b").status == LookupStatus::Absent);
  CHECK_EQ(key(cache.find("other", "c")), std::string("z:int|"));
  // One table that returns nothing: that table is gone, and only that table.
  cache.apply(columnsScan(cache, "other", {}, tbl("other", "c")));
  CHECK(cache.find("other", "c").status == LookupStatus::Absent);
  CHECK_EQ(key(cache.find("app", "a")), std::string("x2:text|"));
  // An empty answer about names the cache never heard of creates nothing.
  const uint64_t before = cache.generation();
  cache.apply(columnsScan(cache, "made_up", {}, ks("made_up")));
  cache.apply(columnsScan(cache, "app", {}, tbl("app", "made_up")));
  cache.apply(namesScan(cache, Source::Tables, "made_up", {}, tbl("made_up", "x")));
  CHECK_EQ(cache.generation(), before);
  CHECK(cache.find("made_up", "t").status == LookupStatus::Unknown);
  CHECK(cache.find("other", "made_up").status == LookupStatus::Absent); // `other` was read in full
}

TEST(cache_full_read_replaces_wholesale) {
  SchemaCache cache;
  cache.apply(columnsScan(cache, "app", {{"a", "x", "pk", 0, "int"}, {"b", "y", "pk", 0, "int"}}));
  cache.apply(columnsScan(cache, "gone", {{"t", "k", "pk", 0, "int"}}, ks("gone")));
  cache.learnPrepared(preparedKey("app", "p", {{"k", "int"}}), cache.ticket());
  Scan v = columnsScan(cache, "system_views", {{"settings", "name", "pk", 0, "text"}});
  v.is_virtual = true;
  cache.apply(v);
  // The next full read has only app.a: everything else in system_schema is gone, the
  // virtual keyspace is not its business.
  cache.apply(columnsScan(cache, "app", {{"a", "x", "pk", 0, "int"}}));
  CHECK(cache.find("app", "a").hasKey());
  CHECK(cache.find("app", "b").status == LookupStatus::Absent);
  CHECK(cache.find("app", "p").status == LookupStatus::Absent);
  CHECK(cache.find("gone", "t").status == LookupStatus::Absent);
  CHECK(cache.find("system_views", "settings").hasKey());
  CHECK_EQ(cache.snapshot()->tables().size(), size_t{2});
}

TEST(cache_bad_key_rows_do_not_make_a_key) {
  SchemaCache cache;
  cache.apply(columnsScan(cache, "app",
                          {{"gap", "a", "pk", 0, "int"}, {"gap", "c", "pk", 2, "int"}, // position 1 missing
                           {"nopk", "c", "ck", 0, "int"},
                           {"badtype", "a", "pk", 0, "list<"},
                           {"dup", "a", "pk", 0, "int"}, {"dup", "a", "pk", 1, "int"},
                           {"twice", "a", "pk", 0, "int"}, {"twice", "b", "pk", 0, "int"},
                           {"ckgap", "a", "pk", 0, "int"}, {"ckgap", "c", "ck", 1, "int"},
                           {"neg", "a", "pk", -1, "int"},
                           {"good", "a", "pk", 0, "frozen<tuple<int, \"T\">>"}}));
  for (const char* t : {"gap", "nopk", "badtype", "dup", "twice", "ckgap", "neg"}) {
    const Lookup l = cache.find("app", t);
    CHECK_MSG(!l.hasKey(), t << ": " << key(l));
  }
  CHECK_EQ(key(cache.find("app", "good")), std::string("a:frozen<tuple<int, \"T\">>|"));
  CHECK_EQ(cache.stats().keys_rejected, uint64_t{7});
  // A scan with a row outside its declared scope is not what it claims; nothing is taken.
  SchemaCache strict;
  strict.apply(columnsScan(strict, "app", {{"t", "a", "pk", 0, "int"}}, ks("other")));
  strict.apply(columnsScan(strict, "app", {{"t", "a", "pk", 0, "int"}}, tbl("app", "u")));
  CHECK(strict.find("app", "t").status == LookupStatus::Unknown);
  CHECK_EQ(strict.stats().scans_applied, uint64_t{0});
}

TEST(cache_invalidation) {
  SchemaCache cache;
  const auto fill = [&] {
    cache.apply(columnsScan(cache, "app",
                            {{"orders", "tenant", "pk", 0, "text"},
                             {"v", "customer", "pk", 0, "uuid"},
                             {"other", "id", "pk", 0, "int"}}));
    cache.apply(namesScan(cache, Source::Views, "app", {{"v", "orders"}}));
  };
  fill();
  // ALTER TABLE (a key column can be renamed): the table and its views are forgotten.
  cache.onSchemaChange(change("UPDATED", "TABLE", "app", "orders"));
  CHECK(cache.find("app", "orders").status == LookupStatus::Unknown);
  CHECK(cache.find("app", "v").status == LookupStatus::Unknown);
  CHECK(cache.find("app", "other").hasKey());
  fill();
  CHECK(cache.find("app", "orders").hasKey() && cache.find("app", "v").hasKey());
  // DROP: known not to exist. CREATE: exists, key unknown.
  cache.onSchemaChange(change("DROPPED", "TABLE", "app", "other"));
  CHECK(cache.find("app", "other").status == LookupStatus::Absent);
  cache.onSchemaChange(change("CREATED", "TABLE", "app", "other"));
  CHECK(cache.find("app", "other").status == LookupStatus::Unknown);
  cache.onSchemaChange(change("CREATED", "TABLE", "app", "brand_new"));
  CHECK(cache.find("app", "brand_new").status == LookupStatus::Unknown);
  CHECK(cache.find("app", "still_absent").status == LookupStatus::Absent);
  // Things that cannot change a key are ignored.
  const uint64_t g = cache.generation();
  cache.onSchemaChange(change("UPDATED", "KEYSPACE", "app"));
  cache.onSchemaChange(change("CREATED", "TYPE", "app", "address"));
  cache.onSchemaChange(change("UPDATED", "TYPE", "app", "address"));
  cache.onSchemaChange(change("DROPPED", "FUNCTION", "app", "f"));
  cache.onSchemaChange(change("CREATED", "AGGREGATE", "app", "a"));
  CHECK_EQ(cache.generation(), g);
  CHECK_EQ(cache.stats().ignored_changes, uint64_t{5});
  CHECK(cache.find("app", "orders").hasKey());
  // DROP KEYSPACE: everything in it is absent. CREATE KEYSPACE: unknown again.
  cache.onSchemaChange(change("DROPPED", "KEYSPACE", "app"));
  CHECK(cache.find("app", "orders").status == LookupStatus::Absent);
  CHECK(cache.find("app", "anything").status == LookupStatus::Absent);
  cache.onSchemaChange(change("CREATED", "KEYSPACE", "app"));
  CHECK(cache.find("app", "orders").status == LookupStatus::Unknown);
  // A target this library does not know: the keyspace is forgotten, to be safe.
  fill();
  cache.onSchemaChange(change("UPDATED", "SOMETHING_NEW", "app", "x"));
  CHECK(cache.find("app", "orders").status == LookupStatus::Unknown);
  // No keyspace at all: everything is forgotten.
  fill();
  cache.apply(columnsScan(cache, "k2", {{"t", "a", "pk", 0, "int"}}, ks("k2")));
  cache.onSchemaChange(change("UPDATED", "", ""));
  CHECK(cache.find("app", "orders").status == LookupStatus::Unknown);
  CHECK(cache.find("k2", "t").status == LookupStatus::Unknown);
  fill();
  cache.invalidateAll();
  CHECK(cache.find("app", "orders").status == LookupStatus::Unknown);
}

// A table dropped and recreated with a different key must never be answered with the old
// key, whatever order results and signals arrive in.
TEST(cache_drop_and_recreate_with_a_different_key) {
  SchemaCache cache;
  cache.apply(columnsScan(cache, "app", {{"t", "tenant", "pk", 0, "text"}}));
  cache.apply(namesScan(cache, Source::Tables, "app", {{"t", ""}}));
  CHECK_EQ(key(cache.find("app", "t")), std::string("tenant:text|"));

  // Three reads are already on their way to Cassandra and will come back with the old
  // schema: a full one, a filtered one, and a PREPARE.
  const Scan stale_full = columnsScan(cache, "app", {{"t", "tenant", "pk", 0, "text"}});
  const Scan stale_filtered =
      columnsScan(cache, "app", {{"t", "tenant", "pk", 0, "text"}}, tbl("app", "t"));
  const Scan stale_tables = namesScan(cache, Source::Tables, "app", {{"t", ""}});
  const uint64_t stale_prepare = cache.ticket();

  cache.onSchemaChange(change("DROPPED", "TABLE", "app", "t"));
  CHECK(cache.find("app", "t").status == LookupStatus::Absent);
  cache.onSchemaChange(change("CREATED", "TABLE", "app", "t"));
  CHECK(cache.find("app", "t").status == LookupStatus::Unknown);

  // The stale answers arrive after the events. None may bring the old key back.
  cache.apply(stale_full);
  cache.apply(stale_filtered);
  cache.apply(stale_tables);
  cache.learnPrepared(preparedKey("app", "t", {{"tenant", "text"}}), stale_prepare);
  CHECK(cache.find("app", "t").status == LookupStatus::Unknown);
  CHECK(cache.stats().tables_skipped_stale >= 3);

  // The same events again (every registered connection gets its own copy).
  cache.onSchemaChange(change("DROPPED", "TABLE", "app", "t"));
  cache.onSchemaChange(change("CREATED", "TABLE", "app", "t"));
  CHECK(cache.find("app", "t").status == LookupStatus::Unknown);

  // A read sent after the change brings the new key.
  cache.apply(columnsScan(cache, "app", {{"t", "order_id", "pk", 0, "uuid"}, {"t", "tenant", "ck", 0, "text"}},
                          tbl("app", "t")));
  CHECK_EQ(key(cache.find("app", "t")), std::string("order_id:uuid|tenant:text,"));
  CHECK_EQ(cache.stats().key_changes, uint64_t{0}); // the change was seen, not stumbled on

  // The same with the whole keyspace dropped and recreated.
  const Scan stale2 = columnsScan(cache, "app", {{"t", "order_id", "pk", 0, "uuid"}});
  cache.onSchemaChange(change("DROPPED", "KEYSPACE", "app"));
  cache.onSchemaChange(change("CREATED", "KEYSPACE", "app"));
  cache.onSchemaChange(change("CREATED", "TABLE", "app", "t"));
  cache.apply(stale2);
  CHECK(cache.find("app", "t").status == LookupStatus::Unknown);
  cache.apply(columnsScan(cache, "app", {{"t", "x", "pk", 0, "int"}}, ks("app")));
  CHECK_EQ(key(cache.find("app", "t")), std::string("x:int|"));
}

// Without any event (no connection registered, DDL sent around the proxy): reads are
// ordered by when they were sent, so an older answer never replaces a newer one.
TEST(cache_older_read_never_replaces_newer) {
  SchemaCache cache;
  const Scan older = columnsScan(cache, "app", {{"t", "old", "pk", 0, "int"}, {"dropped", "k", "pk", 0, "int"}});
  const Scan older_tables = namesScan(cache, Source::Tables, "app", {{"t", ""}, {"dropped", ""}});
  const Scan newer = columnsScan(cache, "app", {{"t", "new", "pk", 0, "text"}});
  cache.apply(newer);
  cache.apply(older);
  cache.apply(older_tables);
  CHECK_EQ(key(cache.find("app", "t")), std::string("new:text|"));
  // `dropped` was not in the newer read: the older ones cannot bring it back.
  CHECK(cache.find("app", "dropped").status == LookupStatus::Absent);
  // The older tables read may still confirm what the newer read listed.
  CHECK(cache.find("app", "t").table->kind == RelationKind::Table);
  // Same for a keyspace the newer full read did not list.
  SchemaCache c2;
  const Scan old_ks = columnsScan(c2, "gone", {{"t", "k", "pk", 0, "int"}}, ks("gone"));
  c2.apply(columnsScan(c2, "app", {{"t", "k", "pk", 0, "int"}}));
  c2.apply(old_ks);
  CHECK(!c2.find("gone", "t").hasKey());
}

TEST(cache_prepared_knowledge) {
  SchemaCache cache;
  // Alone: the partition key, nothing about clustering or whether it is a table.
  cache.learnPrepared(preparedKey("app", "t", {{"tenant", "text"}, {"order_id", "uuid"}}), cache.ticket());
  Lookup l = cache.find("app", "t");
  CHECK(l.hasKey() && l.table->key_source == KeySource::Prepared && !l.table->clustering_known &&
        l.table->kind == RelationKind::Unknown);
  CHECK_EQ(key(l), std::string("tenant:text,order_id:uuid"));
  CHECK(cache.find("app", "u").status == LookupStatus::Unknown);
  // The same again changes nothing.
  const uint64_t g = cache.generation();
  cache.learnPrepared(preparedKey("app", "t", {{"tenant", "text"}, {"order_id", "uuid"}}), cache.ticket());
  CHECK_EQ(cache.generation(), g);
  // A different key later replaces it (every PREPARED reflects the server's current view).
  cache.learnPrepared(preparedKey("app", "t", {{"order_id", "uuid"}}), cache.ticket());
  CHECK_EQ(key(cache.find("app", "t")), std::string("order_id:uuid"));
  // The schema tables say more, and take over.
  cache.apply(columnsScan(cache, "app", {{"t", "order_id", "pk", 0, "uuid"}, {"t", "line", "ck", 0, "int"}},
                          tbl("app", "t")));
  l = cache.find("app", "t");
  CHECK(l.table->key_source == KeySource::Schema && l.table->clustering_known);
  // An agreeing PREPARED leaves the richer knowledge in place.
  cache.learnPrepared(preparedKey("app", "t", {{"order_id", "uuid"}}), cache.ticket());
  CHECK(cache.find("app", "t").table->key_source == KeySource::Schema);
  CHECK_EQ(cache.stats().prepared_conflicts, uint64_t{0});
  // A disagreeing one means a change was missed: neither is trusted.
  cache.learnPrepared(preparedKey("app", "t", {{"tenant", "text"}}), cache.ticket());
  CHECK(cache.find("app", "t").status == LookupStatus::Unknown);
  CHECK_EQ(cache.stats().prepared_conflicts, uint64_t{1});
  // Disagreement in type only counts too; in frozen-ness it does not.
  cache.apply(columnsScan(cache, "app", {{"t", "k", "pk", 0, "frozen<list<int>>"}}, tbl("app", "t")));
  cache.learnPrepared(preparedKey("app", "t", {{"k", "list<int>"}}), cache.ticket());
  CHECK(cache.find("app", "t").hasKey());
  cache.learnPrepared(preparedKey("app", "t", {{"k", "list<text>"}}), cache.ticket());
  CHECK(cache.find("app", "t").status == LookupStatus::Unknown);
  // A PREPARE sent before a schema read was sent does not override that read.
  const uint64_t early = cache.ticket();
  cache.apply(columnsScan(cache, "app", {{"t", "k", "pk", 0, "int"}}, tbl("app", "t")));
  cache.learnPrepared(preparedKey("app", "t", {{"other", "int"}}), early);
  CHECK_EQ(key(cache.find("app", "t")), std::string("k:int|"));
  // A prepared write proves the target is a table, not a view (views refuse writes).
  SchemaCache w;
  PreparedKey write = preparedKey("app", "t", {{"k", "int"}});
  w.learnPrepared(write, w.ticket());
  CHECK(w.find("app", "t").table->kind == RelationKind::Unknown);
  write.written = true;
  w.learnPrepared(write, w.ticket());
  CHECK(w.find("app", "t").table->kind == RelationKind::Table);
  // An invalidation takes that away with the key.
  w.onSchemaChange(change("UPDATED", "TABLE", "app", "t"));
  CHECK(w.find("app", "t").status == LookupStatus::Unknown);
  // A name the schema says is a view, written to: the name was reused; forget it.
  w.apply(columnsScan(w, "app", {{"v", "k", "pk", 0, "int"}}, tbl("app", "v")));
  w.apply(namesScan(w, Source::Views, "app", {{"v", "t"}}, tbl("app", "v")));
  CHECK(w.find("app", "v").table->kind == RelationKind::View);
  PreparedKey view_write = preparedKey("app", "v", {{"k", "int"}});
  view_write.written = true;
  w.learnPrepared(view_write, w.ticket());
  CHECK(w.find("app", "v").status == LookupStatus::Unknown);
  // Malformed input is ignored.
  cache.learnPrepared(preparedKey("app", "z", {}), cache.ticket());
  cache.learnPrepared(preparedKey("app", "z", {{"", "int"}}), cache.ticket());
  cache.learnPrepared(preparedKey("app", "z", {{"k", "int"}}), 0);
  cache.learnPrepared(preparedKey("", "z", {{"k", "int"}}), cache.ticket());
  CHECK(!cache.find("app", "z").hasKey());
}

TEST(cache_key_from_prepared_metadata) {
  // INSERT INTO t (tenant_id, order_id, line) VALUES (?, ?, ?): pk_indexes [0, 1].
  PreparedMetadata md;
  md.flags = RowsFlags::GlobalTablesSpec;
  md.keyspace = "app";
  md.table = "t";
  ColumnType text, uuid, i;
  text.id = 0x000D;
  uuid.id = 0x000C;
  i.id = 0x0009;
  md.columns = {{"", "", "tenant_id", text}, {"", "", "order_id", uuid}, {"", "", "line", i}};
  md.column_count = 3;
  md.pk_indexes = {0, 1};
  std::vector<std::string_view> names = {"tenant_id", "order_id"};
  auto k = keyFromPrepared(md, names);
  CHECK(k && k->keyspace == "app" && k->table == "t" && k->partition_key.size() == 2);
  CHECK(k && k->partition_key[1].name == "order_id" && k->partition_key[1].type.toString() == "uuid");
  // Key order is the order of pk_indexes, not of the markers.
  md.pk_indexes = {1, 0};
  names = {"order_id", "tenant_id"};
  k = keyFromPrepared(md, names);
  CHECK(k && k->partition_key[0].name == "order_id" && k->partition_key[0].type.toString() == "uuid");
  // Named markers: the spec says `:t`, the caller says which column it is.
  md.columns[0].name = "t";
  md.pk_indexes = {0, 1};
  names = {"tenant_id", "order_id"};
  k = keyFromPrepared(md, names);
  CHECK(k && k->partition_key[0].name == "tenant_id");
  // Refused: no pk_indexes (v3, or a key column not bound), wrong number of names, an
  // index out of range, a repeated index or name, an empty name, no table.
  md.pk_indexes = {};
  CHECK(!keyFromPrepared(md, names));
  md.pk_indexes = {0, 1};
  names = {"tenant_id"};
  CHECK(!keyFromPrepared(md, names));
  names = {"tenant_id", "order_id"};
  md.pk_indexes = {0, 3};
  CHECK(!keyFromPrepared(md, names));
  md.pk_indexes = {0, 0};
  CHECK(!keyFromPrepared(md, names));
  md.pk_indexes = {0, 1};
  names = {"a", "a"};
  CHECK(!keyFromPrepared(md, names));
  names = {"a", ""};
  CHECK(!keyFromPrepared(md, names));
  names = {"tenant_id", "order_id"};
  md.table = "";
  CHECK(!keyFromPrepared(md, names));
  // Per-column table specs must agree.
  md.flags = 0;
  md.columns[0].keyspace = md.columns[1].keyspace = "app";
  md.columns[0].table = "t";
  md.columns[1].table = "u";
  CHECK(!keyFromPrepared(md, names));
  md.columns[1].table = "t";
  CHECK(keyFromPrepared(md, names).has_value());
}

TEST(cache_bounds) {
  CacheLimits limits;
  limits.max_keyspaces = 3;
  limits.max_tables_per_keyspace = 4;
  limits.max_key_columns = 3;
  limits.max_name_bytes = 16;
  SchemaCache cache(limits);
  // More key columns than allowed: no key for that table.
  cache.apply(columnsScan(cache, "a",
                          {{"wide", "c0", "pk", 0, "int"}, {"wide", "c1", "pk", 1, "int"},
                           {"wide", "c2", "pk", 2, "int"}, {"wide", "c3", "pk", 3, "int"},
                           {"ok", "k", "pk", 0, "int"},
                           {"longcol", "a_very_long_column_name", "pk", 0, "int"}},
                          ks("a")));
  CHECK(!cache.find("a", "wide").hasKey() && !cache.find("a", "longcol").hasKey());
  CHECK(cache.find("a", "ok").hasKey());
  // An over-long table name cannot exist; such a scan is not believed at all.
  cache.apply(columnsScan(cache, "a", {{"a_very_long_table_name", "k", "pk", 0, "int"}}, ks("a")));
  CHECK(cache.find("a", "ok").hasKey());
  // More tables than a keyspace may hold: the keyspace is forgotten as a whole, which
  // reads as Unknown, never as a wrong or partial answer.
  cache.apply(columnsScan(cache, "b",
                          {{"t1", "k", "pk", 0, "int"}, {"t2", "k", "pk", 0, "int"},
                           {"t3", "k", "pk", 0, "int"}, {"t4", "k", "pk", 0, "int"},
                           {"t5", "k", "pk", 0, "int"}},
                          ks("b")));
  for (const char* t : {"t1", "t5", "nope"}) {
    CHECK(cache.find("b", t).status == LookupStatus::Unknown);
  }
  CHECK(cache.stats().overflows >= 1);
  // Invalidation markers count against the same bound.
  for (int i = 0; i < 10; i++) {
    const std::string name = "n" + std::to_string(i);
    SchemaChange c = change("CREATED", "TABLE", "a", "");
    c.name = name;
    cache.onSchemaChange(c);
  }
  CHECK(cache.find("a", "ok").status == LookupStatus::Unknown);
  CHECK(cache.find("a", "n9").status == LookupStatus::Unknown);
  // More keyspaces than allowed: the extra ones are not learned, and a full read then
  // does not claim to be complete.
  SchemaCache small(limits);
  small.apply(columnsScan(small, "k1", {{"t", "k", "pk", 0, "int"}}, ks("k1")));
  small.apply(columnsScan(small, "k2", {{"t", "k", "pk", 0, "int"}}, ks("k2")));
  small.apply(columnsScan(small, "k3", {{"t", "k", "pk", 0, "int"}}, ks("k3")));
  small.apply(columnsScan(small, "k4", {{"t", "k", "pk", 0, "int"}}, ks("k4")));
  CHECK(small.find("k1", "t").hasKey() && small.find("k4", "t").status == LookupStatus::Unknown);
  Scan full = columnsScan(small, "k1", {{"t", "k", "pk", 0, "int"}});
  for (const char* k : {"k2", "k3", "k4", "k5"}) {
    full.columns.push_back({k, "t", "k", "int", true, 0, false});
  }
  small.apply(full);
  Scan v = columnsScan(small, "system_views", {});
  v.is_virtual = true;
  small.apply(v);
  CHECK(small.find("k5", "t").status == LookupStatus::Unknown);
  CHECK(small.find("k9", "t").status == LookupStatus::Unknown);
  // An event for a keyspace there is no room for forgets everything rather than nothing.
  small.onSchemaChange(change("UPDATED", "TABLE", "k9", "t"));
  CHECK(small.find("k1", "t").status == LookupStatus::Unknown);
}

TEST(cache_reader_follows_generations) {
  auto cache = std::make_shared<SchemaCache>();
  SchemaReader reader(cache);
  CHECK(reader.find("app", "t").status == LookupStatus::Unknown);
  const SchemaSnapshot* first = &reader.current();
  CHECK(&reader.current() == first); // nothing changed: the same snapshot, no lock taken
  cache->apply(columnsScan(*cache, "app", {{"t", "k", "pk", 0, "int"}}));
  CHECK(reader.find("app", "t").hasKey());
  // A lookup result stays valid after the cache moves on.
  const Lookup held = reader.find("app", "t");
  cache->onSchemaChange(change("DROPPED", "TABLE", "app", "t"));
  CHECK(reader.find("app", "t").status == LookupStatus::Absent);
  CHECK(held.table->partition_key[0].name == "k");
  // Re-applying what is already known publishes nothing.
  cache->apply(columnsScan(*cache, "app", {{"u", "k", "pk", 0, "int"}}));
  const uint64_t g = cache->generation();
  cache->apply(columnsScan(*cache, "app", {{"u", "k", "pk", 0, "int"}}));
  CHECK_EQ(cache->generation(), g);
  // Through the abstract interface, as the policy layer will use it.
  const SchemaLookup& lookup = reader;
  CHECK(lookup.find("app", "u").hasKey());
  const std::shared_ptr<const SchemaSnapshot> snap = cache->snapshot();
  const SchemaLookup& frozen = *snap;
  cache->invalidateAll();
  CHECK(frozen.find("app", "u").hasKey() && !lookup.find("app", "u").hasKey());
}

// Readers on several threads, writers on several others. Table `t` only ever has one of two
// keys, and whichever a reader sees must be one of them in full: never a mixture, never a
// key with a column missing. Run under TSan (make test-tsan).
TEST(cache_concurrent_readers_and_writers) {
  auto cache = std::make_shared<SchemaCache>();
  std::atomic<bool> stop{false};
  std::atomic<uint64_t> lookups{0}, keyed{0}, bad{0};
  std::vector<std::thread> threads;
  for (int r = 0; r < 4; r++) {
    threads.emplace_back([&, r] {
      SchemaReader reader(cache);
      const SchemaLookup& lookup = r % 2 ? static_cast<const SchemaLookup&>(reader) : *cache;
      uint64_t n = 0, k = 0;
      while (!stop.load(std::memory_order_relaxed)) {
        const Lookup l = lookup.find("app", "t");
        n++;
        if (l.hasKey()) {
          k++;
          const std::string s = key(l);
          if (s != "a:text,b:uuid|c:int," && s != "x:int|" && s != "a:text,b:uuid" && s != "x:int") {
            bad++;
          }
        }
        // `stable` may be known without its key (listed as a table, key not read yet), but
        // a key it has is the right one.
        const Lookup other = lookup.find("app", "stable");
        if (other.hasKey() && key(other) != "id:uuid|") {
          bad++;
        }
        lookup.findIndex("app", "idx");
      }
      lookups += n;
      keyed += k;
    });
  }
  for (int w = 0; w < 3; w++) {
    threads.emplace_back([&, w] {
      for (int i = 0; i < 3000; i++) {
        const bool first = (i + w) % 2 == 0;
        switch ((i + w) % 6) {
        case 0:
        case 1:
          cache->apply(first ? columnsScan(*cache, "app",
                                           {{"t", "a", "pk", 0, "text"}, {"t", "b", "pk", 1, "uuid"},
                                            {"t", "c", "ck", 0, "int"}, {"stable", "id", "pk", 0, "uuid"}})
                             : columnsScan(*cache, "app", {{"t", "x", "pk", 0, "int"}}, tbl("app", "t")));
          break;
        case 2:
          cache->onSchemaChange(change(first ? "UPDATED" : "DROPPED", "TABLE", "app", "t"));
          break;
        case 3:
          cache->learnPrepared(first ? preparedKey("app", "t", {{"a", "text"}, {"b", "uuid"}})
                                     : preparedKey("app", "t", {{"x", "int"}}),
                               cache->ticket());
          break;
        case 4:
          cache->apply(namesScan(*cache, Source::Tables, "app", {{"t", ""}, {"stable", ""}}, ks("app")));
          break;
        case 5: {
          Scan s;
          s.source = Source::Indexes;
          s.ticket = cache->ticket();
          s.indexes.push_back({"app", "stable", {"idx", "CUSTOM", "id"}});
          cache->apply(s);
          if (i % 500 == 5) {
            cache->onSchemaChange(change("DROPPED", "KEYSPACE", "app"));
          }
          break;
        }
        }
        cache->stats();
      }
    });
  }
  for (size_t i = 4; i < threads.size(); i++) {
    threads[i].join();
  }
  stop = true;
  for (size_t i = 0; i < 4; i++) {
    threads[i].join();
  }
  CHECK_EQ(bad.load(), uint64_t{0});
  CHECK(lookups.load() > 0);
  std::printf("  %llu lookups (%llu with a key) against 9000 writes\n",
              static_cast<unsigned long long>(lookups.load()),
              static_cast<unsigned long long>(keyed.load()));
}
