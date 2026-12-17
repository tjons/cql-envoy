# cql_schema

Passive schema cache for the Envoy CQL proxy (PLAN.md §4.3, §5.2): learns which columns form
each table's partition key, in order and with their types, from the `system_schema` reads
drivers do anyway, so that an unprepared QUERY can be checked against a partition-key
policy. C++20, standard library only, no Envoy dependencies. Builds against the codec
sources in `../codec/src`. The library does not use the analyzer or the policy engine; the
tests do (`../analyzer/src` to name the key columns of prepared statements the way the
filter will, `../authz/src` to drive the engine through the adapter).

**Status (2026-12-17): work suspended with query-level authorization.** Everything
described here is built and tested; the section "Not done, and next steps" at the end lists
what is open, including one safety gap that must be closed before this is wired into the
filter.

## Build and test

```sh
make                 # build/libcql_schema.a, build/libcql_codec.a, build/schema_test
make test            # all tests, against ../fixtures
make test-asan       # same, with ASan + UBSan
make test-tsan       # same, with TSan (clang++ and its libc++, as in ../topology)
make AUTHZ= test     # without the policy engine tests (if ../authz does not build)
make ANALYZER= test  # without the analyzer and the policy engine
build/schema_test ../fixtures tracker_paging        # one test (substring match)
CQL_SCHEMA_TRACE=1 build/schema_test ../fixtures fixtures_report   # every state change
```

`fixtures_*` replays every capture under `../fixtures` **in wire order**: TCP payloads are
reassembled from `capture.pcap`, checked byte for byte against the `connNN.*.bin` files, and
fed to one codec + tracker per connection sharing one cache. The order across connections
decides what the cache knows when, and the `.bin` files alone do not have it.

## Layout

| File | What |
|---|---|
| `src/cql_schema/types.{h,cc}` | `CqlType`: parser for `system_schema.columns.type` strings, conversion from protocol types |
| `src/cql_schema/schema.h` | `TableInfo`, `Lookup`, and `SchemaLookup`, the abstract read interface |
| `src/cql_schema/cache.{h,cc}` | `SchemaCache` (shared), `SchemaSnapshot`, `SchemaReader`, `Scan`, `keyFromPrepared` |
| `src/cql_schema/classifier.{h,cc}` | `classifyStatement`: is this QUERY / PREPARE a schema read in an accepted shape, or DDL |
| `src/cql_schema/tracker.{h,cc}` | `ConnectionTracker`: per-connection request / response correlation, paging, row decoding |
| `src/cql_schema/authz_source.h` | `AuthzSchemaSource`: the cache as `cql::authz::SchemaSource` (header-only, optional) |

## API

```cpp
using namespace cql::schema;

auto cache = std::make_shared<SchemaCache>();        // one per upstream cluster

// Learning: one tracker per client connection, on that connection's thread.
ConnectionTracker tracker(cache);
tracker.setCompression(codec.compression());         // after STARTUP
tracker.onRequest(header, body);                     // QUERY / PREPARE / EXECUTE; always forward
tracker.wantsResponse(header) ? BodyMode::Buffered : BodyMode::Streamed;
Outcome o = tracker.onResponse(header, body);        // never changes the frame
if (o.kind == Outcome::Kind::Prepared) {             // second source, needs the analyzer
  auto key = keyFromPrepared(prepared.metadata, names_of_pk_markers);
  if (key) { key->written = is_insert_update_or_delete; cache->learnPrepared(*key, o.ticket); }
}

// Reading: the policy layer sees only SchemaLookup.
SchemaReader reader(cache);                          // one per connection or worker thread
Lookup l = reader.find("orders", "line_items");
// l.status: Unknown | Known | Absent.   l.table (Known): kind (Table / View / Unknown),
// base_table, key_source (Schema / Prepared / None), partition_key, clustering_known,
// clustering, indexes, is_virtual.      l.hasKey(): Known and the partition key is known.
IndexLookup i = reader.findIndex("orders", "line_items_sku_idx");   // -> table, kind, target
cache->snapshot()->viewsOf("orders", "line_items");                 // views built on a table
```

Names are exact (unquoted identifiers in lower case, quoted ones as written), which is how
the analyzer reports them and `system_schema` stores them. Types are `CqlType` trees;
`type.toString()` gives the CQL name (`text`, `uuid`, `frozen<list<int>>`), which
`cql::analyzer::valueTypeFromCqlName` accepts.

**What a policy layer must do with an answer:**

- `Unknown` and `Absent` both mean "cannot authorize". `Absent` is advisory: a table
  created without any signal reaching the proxy still reads as Absent.
- Use a key only when `kind` is `Table` or `View`. `RelationKind::Unknown` means the name
  has columns but nothing has said whether it is a table or a view, and a view must be
  mapped to its base table or denied (PLAN §5.3).
- A `View` has its own key in `partition_key` and names its table in `base_table`.

### Adapter to the policy engine

`authz_source.h` implements `authz/src/cql_authz/schema.h` on the cache. `version()` is
`SchemaCache::generation()` (published first, moved second, so it never runs ahead of
`table()`). `table()` returns a `TableSchema` only for a relation whose complete partition
key is known **and** whose kind is confirmed (`Table`, or `View` with its base table);
everything else is nullptr, which the engine denies for constrained principals. Types the
analyzer cannot compare are passed as `ValueType::Unsupported`.
`AuthzSourceOptions::accept_prepared_keys = false` ignores PREPARED-only knowledge.

Where that interface and passive learning do not line up:

- The interface has two answers; the cache has more (unknown, absent, listed without key,
  key without kind). All but "fully known" fold to nullptr, so a constrained principal is
  denied on a table for about a second after every `CREATE` / `ALTER` / `CREATE INDEX`,
  and with Node over v4 on any table no statement has been prepared to write to.
- In the captures, of 78 unprepared workload statements on the three tables none was sent
  while its table was not fully known, and of 928 EXECUTEs 6 were (3 gocql v3, right after
  `CREATE TABLE`; 3 Node v4, before the first prepared write). The workloads pause after
  DDL; an application that does not would hit the window every time.
- `version()` moves on any published change in any keyspace, so every schema-dependent
  plan is rebuilt after each one (a few per schema change).

## Threading model

Immutable snapshots, swapped atomically. Everything a lookup touches is a
`shared_ptr<const SchemaSnapshot>`: a map of per-keyspace maps of `TableInfo`, none of which
changes after publication. Writers (results being learned, invalidations) take one mutex,
change a private master copy, rebuild only the keyspaces they changed, and swap the pointer;
re-learning what is already known publishes nothing. `SchemaReader` keeps the snapshot it
last saw and re-fetches it only when the atomic generation counter has moved, so a lookup is
one atomic load and two hash lookups with no lock and no reference-count traffic.
`SchemaCache::find()` copies the pointer under a small mutex, for callers without a reader.
A `ConnectionTracker` is single-threaded and shares nothing but the cache. On the request
path it costs: one token scan of every QUERY (as `topology/`'s classifier), one counter
increment per PREPARE, and nothing for EXECUTE unless this connection prepared a schema read
or DDL.

## Learning from results

**Which requests.** Only a statement in exactly this shape is tracked:

```
SELECT ( * | column [, column]... ) FROM [keyspace.]table
  [ WHERE keyspace_name = <term> [ AND table_name = <term> ] ] [;]      -- views: view_name
```

for `system_schema.columns`, `.tables`, `.views`, `.indexes` and
`system_virtual_schema.columns`, `.tables`; `<term>` is a string literal or a positional
`?` whose value is read from the request. The result is then taken to be *all* rows of the
scope the statement names: everything, one keyspace, or one table. That covers what the
four drivers send (unfiltered reads by Java, Python and gocql; `keyspace_name` +
`table_name` reads by Python and Node; gocql's column subsets).

**Which results.** The result metadata must name the same schema table for every column (so
a bare `SELECT * FROM columns` after `USE` works, and the same text in another keyspace
teaches nothing); the needed columns must be present once each with the expected types
(`keyspace_name`, `table_name`, `column_name`, `kind`, `position`, `type` for columns;
`clustering_order` and index `kind` / `options` are optional); every row must lie inside the
statement's scope. Otherwise the result is `Skipped` with a reason.

**Paging.** A page with `has_more_pages` is only collected. The next page is accepted only
as the continuation of a read this connection was seen to start: same statement, same
scope, and the exact paging state the server returned. Nothing is concluded until the last
page; an abandoned read teaches nothing. Only key columns are kept while collecting.

**Prepared reads** (gocql prepares its schema reads) are remembered per connection, with
their result columns, so `EXECUTE` rows without metadata can be read. A schema read
prepared on one connection and executed on another is not learned from; no driver does it.
Rows without metadata from a plain QUERY are skipped.

**Applying a complete read.** A full read replaces wholesale: whatever it covers and does
not return is gone. A filtered read only touches its keyspace or table. For each table the
`partition_key` rows must have positions exactly 0..n-1 and types that parse, or the table
gets no key. A table is `Known` with a key from `columns`; `tables` / `views` say which kind
it is; the three arrive in any order.

**Type strings** are parsed as Cassandra prints them: native names (`varchar` is `text`),
`frozen<>`, `list<>`, `set<>`, `map<,>`, `tuple<...>`, `vector<type, n>`, UDT names (quoted
when case-sensitive, optionally `keyspace.name`) and custom types as quoted class names.
`DESC` clustering order comes from the `clustering_order` column, not from the type.

## Learning from PREPARED results

With `pk_indexes` present (v4+, every key column bound to a marker) the bind specs give the
partition key's types and the table. The column *names* must come from the statement
analysis (`analyzer::partitionKeyFromPrepared`), because a spec carries the marker's name,
which is the column only for `?`. This is a partial source: no clustering columns, and no
way to tell a table from a view, unless the statement is a write (`PreparedKey::written`;
Cassandra refuses to prepare a write to a view — taken from Cassandra's source, not yet
confirmed on the test bed, which has no view). If a PREPARED result contradicts a key read
from the schema tables, a change was missed and the table becomes Unknown.

## Staleness and invalidation

| Signal | Effect |
|---|---|
| `CREATED TABLE` | that name: Unknown |
| `UPDATED TABLE` (ALTER, CREATE / DROP INDEX) | the table and the views built on it: Unknown |
| `DROPPED TABLE` | Absent |
| `CREATED KEYSPACE` / `DROPPED KEYSPACE` | everything in it: Unknown / Absent |
| `UPDATED KEYSPACE`, `TYPE`, `FUNCTION`, `AGGREGATE` | ignored: they cannot change which columns form a key (the cache stores type names, not definitions) |
| unknown target | the keyspace (or everything): Unknown |

Both carriers are used: the `Schema_change` RESULT (seen on the connection that ran the
DDL; the tracker tracks `CREATE` / `ALTER` / `DROP` sent as QUERY or prepared on the same
connection, and accepts any other RESULT frame the filter hands it) and the `SCHEMA_CHANGE`
EVENT (seen on every connection that sent REGISTER; all four drivers register on their
control connection). Views arrive with target `TABLE`.

**Ordering.** Every tracked read and every PREPARE takes a ticket from one counter when the
request is forwarded; every invalidation takes the next number when it is seen. Knowledge is
accepted only for a name not invalidated since its ticket, never replaces knowledge from a
later ticket, and cannot bring back a name that a later full read did not list. So an answer
computed before a DROP and delivered after the DROP's event is discarded
(`cache_drop_and_recreate_with_a_different_key`, `tracker_answers_overtaken_by_events`).

**Between invalidation and the next read the table is Unknown**, which the policy layer
treats as deny for constrained principals. Measured on the fixtures, from the first signal
of a CREATE / ALTER to the key being known again:

| Driver | What restores knowledge | Window |
|---|---|---|
| Python 3.30.1 | re-reads `tables` / `columns` / `indexes` / `views` for the one table | 0.7 – 1.1 s |
| Java 4.19.4 | re-reads the whole schema, debounced | 1.1 – 1.7 s |
| gocql 2.2.0 | re-reads the whole schema (prepared statements) | 0.8 – 3.0 s |
| Node 4.10.0 | does not re-read on schema events | until it prepares a statement on the table (v4), or first routes to it (v3) |

**Limits.**

- *Duplicate signals.* One change arrives once as a result and once per registered
  connection, at different times, and a repeat cannot be told from a second real change, so
  each one invalidates. A copy that arrives after some driver has already re-read the
  schema makes the table Unknown again until the next read (seen in the gocql captures:
  known, event 12 ms later, known again 1 s later). In a fleet where the last copy lands on
  a client that does not re-read (Node), the table stays Unknown.
- *No signal.* DDL sent around the proxy while no connection through it is registered is
  not seen. The key stays stale until any driver reads the schema or prepares a statement on
  the table (`CacheStats::key_changes` and `prepared_conflicts` then count it). There is no
  age limit on knowledge.
- *Schema disagreement between nodes.* A read answered by a node that has not applied a
  change yet returns the old schema after another node's event was seen. That node's own
  event follows when it catches up and invalidates again, if a connection to it is
  registered.
- `Absent` is derived from complete reads plus events; with a missed event it can be wrong.

## Trust

Rows come from Cassandra and a client cannot forge responses through the proxy, so any
connection's results may update the shared cache; what a client controls is the *request*
whose result the proxy then believes. The ways a request could make a true result say
something false are closed by accepting only the shape above and re-checking the result:

- rows missing (`LIMIT`, `PER PARTITION LIMIT`, `ALLOW FILTERING` on `kind` or `position`,
  extra or range relations, `IN`, `DISTINCT`): not the accepted shape;
- columns carrying another column's name (`AS` aliases, functions, casts): not the accepted
  shape, and a result with a needed name twice or with the wrong type is refused;
- `SELECT JSON`: not the accepted shape, and its single `[json]` column lacks every needed one;
- a table of the client's own called `columns` (queried bare, or in a keyspace named almost
  like `system_schema`): the result metadata names its real keyspace;
- paging used to start in the middle of a table, replay a page, or splice one read into
  another: a continuation must match a read seen from its first page on that connection;
- a filter value the tracker cannot see (named markers, values by name, null): not tracked.

`system_schema` itself is not writable by clients. What remains is denial, not deception:

- anyone allowed to `ALTER` a table can keep it Unknown by altering it repeatedly, and
  anyone allowed to create tables or keyspaces can exceed `max_tables_per_keyspace` (that
  keyspace becomes Unknown) or `max_keyspaces` (later keyspaces are not learned);
- per-connection state (pending requests, prepared statements, paged reads, bytes held) is
  bounded and only affects that connection's own contribution.

## Bounds (defaults)

| Limit | Default |
|---|---|
| `CacheLimits::max_keyspaces` | 1024 |
| `CacheLimits::max_tables_per_keyspace` (invalidation markers included) | 16384 |
| `CacheLimits::max_key_columns` / `max_indexes_per_table` | 128 / 128 |
| `CacheLimits::max_name_bytes` (a name or type string) | 1024 |
| `TrackerOptions::max_pending` / `max_prepared` / `max_scans` | 256 / 64 / 8 |
| `TrackerOptions::max_scan_bytes` (key rows held while paging) | 16 MiB |
| `TypeLimits` length / depth | 4096 bytes / 32 |

Reaching a cache bound forgets (Unknown); it never yields a partial key.

## Not handled

- Schema reads in other shapes (`IN` lists, `system_schema.keyspaces`, named markers), and
  reads prepared on one connection and executed on another.
- UDT definitions, functions, triggers, table options, static and regular columns.
- Indexes are informational: a query that uses one names the base table.
- Protocol versions above 5 are ignored.

## Not done, and next steps

1. **Safety gap: an instance that sees no schema events keeps what it learned.** Schema
   reads and events travel only on a driver's control connection. Behind a VIP with several
   Envoy instances, an instance can serve a client's pool connections while the control
   connection runs through another instance (or moves there on reconnect). It then gets no
   invalidation and would authorize against a stale key indefinitely. Designed, not built:
   count connections whose `REGISTER` for `SCHEMA_CHANGE` was acknowledged
   (`ConnectionTracker` sees `REGISTER` and its `READY`); hold knowledge only while the
   count is above zero, forget everything when it reaches zero, and start from nothing when
   the first one registers. Do not wire the cache into the filter without this or active
   mode. An instance with no control connection then knows nothing, which is the case for
   active mode below.
2. Connection close is not modelled in the fixture replay (needed to test item 1).
3. Confirm on the test bed that Cassandra 5 refuses to *prepare* a write to a materialized
   view (`PreparedKey::written` relies on it), and capture fixtures with a view, an ALTER
   that renames a key column, a paged schema read, and two clients at once.
4. No age limit on knowledge, and no use of `schema_version` to detect a read answered by
   a node that lags behind (see Limits).
5. gocql's name-only read of `system_schema.views` is skipped (no base table in it).
6. Not wired into the Envoy filter; no stats export of `CacheStats`; no fuzzing of the
   classifier, type parser or row decoder (the codec and analyzer have fuzz targets to
   copy from).
7. PLAN.md §4.3 should say: passive learning is per proxy instance and per control
   connection; Node over v4 reads no schema tables at all; the Unknown window after a
   schema change is 1 to 3 s with the other drivers; PREPARED results give the partition
   key but not whether the name is a table or a view. Active mode is therefore needed for
   multi-instance deployments and Node clients, not optional.

## Active mode (PLAN §4.3), not built

The cache needs nothing new for it: a refresher builds `Scan` objects (or runs its own
connection through a `ConnectionTracker`) and calls `SchemaCache::ticket()` before each
request and `apply()` after the last page. Missing pieces are outside this library: an
upstream connection with a low-privilege role, a hook from `onSchemaChange` (and from
"Unknown was looked up") to trigger a targeted re-read after schema agreement, and a
periodic full read to bound staleness when no event arrives. Given the limits above (Node
never re-reads; trailing duplicate events), active mode is what makes Unknown windows short
and bounded for every client mix.
