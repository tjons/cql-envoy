# cql_authz

Authorization policy engine for the Envoy CQL proxy (PLAN.md §5). It decides, per QUERY,
EXECUTE and BATCH, whether the proxy forwards the request, answers `Unauthorized`, or
answers `Unprepared`. It **adds** constraints on top of Cassandra's role grants and never
replaces them: an allowed request still has to pass Cassandra's own authorization.

C++20, standard library only, no Envoy and no protobuf dependency. Uses `../codec/src`
(typed messages) and `../analyzer/src` (statement analysis, typed key values).

## Build and test

Plain Makefile, as in `../codec` and `../analyzer`. Output goes to `build/` (git-ignored);
the codec and analyzer sources are compiled into it, their directories are not touched.

```sh
make                 # build/libcql_authz.a and build/authz_test
make test            # all tests, against ../fixtures
make test-asan       # same, with ASan + UBSan
make test-tsan       # the threading tests under ThreadSanitizer (clang++, libc++)
make bench           # micro-benchmark of the decision function
build/authz_test ../fixtures matrix_in        # one test (substring match)
CQL_AUTHZ_DUMP=1 build/authz_test ../fixtures fixture_tenant   # every denied fixture statement
```

## Layout

| File | What |
|---|---|
| `src/cql_authz/policy.{h,cc}` | The policy model as structs, load-time validation |
| `src/cql_authz/config.{h,cc}` | Loader from a YAML subset (tests, tools); Envoy will fill the structs from its proto |
| `proto/cql_authz.proto` | Proposed config messages, field for field the structs of `policy.h` |
| `src/cql_authz/rules.{h,cc}` | `PolicySnapshot` (immutable), `PrincipalRules` (constraints of one principal, by scope) |
| `src/cql_authz/schema.h` | `SchemaSource` interface for the schema cache; `MapSchema` for tests |
| `src/cql_authz/plan.{h,cc}` | `compile()` a statement into a `Plan` once, `evaluate()` it per request |
| `src/cql_authz/engine.{h,cc}` | `Engine` (per cluster) and `ConnectionState` (per connection): caches, swaps |
| `test/` | Model and loader tests, the policy matrix, the fixture replay, threading tests |
| `bench/bench.cc` | Micro-benchmark |

## Policy model

```yaml
authorization:
  default_action: ALLOW              # or DENY
  policies:
    orders-tenant-acme:              # a name, for logs
      principals:                    # alternatives
        - cql_role: { exact: "orders_svc" }
        - authenticated: { principal_name: { prefix: "spiffe://prod/ns/orders/" } }
      constraints:
        - keyspace: orders           # or "*"
          table: line_items          # or "" / "*": the whole keyspace
          operations: [SELECT, INSERT, UPDATE, DELETE]
          partition_key:
            tenant_id: { exact: "acme" }        # or { any_of: [acme, acme-eu] }
          require_partition_key: true
```

- **Principals.** A string matcher is `exact`, `prefix` or `any: true`. `cql_role` is the
  role the connection logged in as (set by the caller only after `AUTH_SUCCESS`);
  `authenticated.principal_name` is the peer identity Envoy authenticated (SPIFFE ID).
  Fields set in one entry must all match; entries are alternatives. `any: true` also
  matches a connection that has no such identity.
- **Operations.** `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `DDL` (every
  `CREATE` / `ALTER` / `DROP` of schema objects), `DCL` (`GRANT`, `REVOKE`, role and
  identity management, `LIST`), `DESCRIBE`, `ALL`, `NONE`. The list is never empty.
- **Values** are text, converted to the column's type when the partition key is known
  (`analyzer::parsePlainText`), and compared in canonical typed form. Text that is not a
  valid value of the column's type matches nothing.
- **Validation** (`validate()`, also run by `PolicySnapshot::create` and the loader)
  reports every problem with its path, for example
  `policies.p.constraints[0].operations: TRUNCATE does not address partitions by key ...`.
  Rejected: unknown fields and operations, empty `principals` / `constraints` /
  `operations`, `ALL` or `NONE` mixed with other operations, `NONE` with key conditions, a
  key condition on an explicit `TRUNCATE` / `DDL` / `DCL` / `DESCRIBE`, a table under
  keyspace `"*"`, empty or duplicate values, a matcher with not exactly one field.

The text loader accepts the YAML subset described in `config.h` (block and flow maps and
lists, quoted and plain scalars, comments; a JSON document loads too). It was chosen over
a builder API so that the tests read like the configuration.

## Policy semantics

This section is the contract. Tests: `test/matrix_test.cc`.

### Which constraints apply

1. **Principal.** The constraints of *all* policies that match the connection are pooled.
2. **Scope: the most specific wins.** For a statement on table `ks.t`, the constraints
   that decide are those written for `ks.t`; if there are none, those for keyspace `ks`
   (table `""` / `"*"`); if none, those for `"*"`. Less specific constraints are then
   ignored. A keyspace-level statement (`CREATE TYPE`, `DROP KEYSPACE`, `DROP INDEX`,
   `GRANT ... ON KEYSPACE`, ...) starts at the keyspace; a statement with no keyspace
   (roles, `LIST`, `DESCRIBE`) is decided by `"*"` constraints only.
3. **No constraint applies: `default_action`.** `ALLOW`: forwarded, Cassandra decides.
   `DENY`: refused.
4. **Within the deciding scope the constraints are alternatives.** The statement is
   allowed if at least one of them lists its operation and has its key condition met.
   Otherwise it is denied.

Consequences:

- Once a principal has any constraint for a table, those constraints are the complete
  statement of what it may do there. Nothing they do not grant is allowed, whatever
  `default_action` is, and a broader grant elsewhere (keyspace, `"*"`, another policy at a
  wider scope) does not widen it.
- Two policies that constrain the same principal on the same table add up (tenant `acme`
  from one, `globex` from the other: both). One statement must still fit one constraint:
  `IN ('acme', 'globex')` is denied unless a single constraint allows both values.
- A principal no policy mentions is unconstrained under `ALLOW` and can do nothing under
  `DENY`.
- `operations: [NONE]` closes a scope for the principal. There is **no deny that overrides
  grants**: another constraint for the same principal at the same scope still grants.
- Under `DENY`, drivers need grants for what they do on their own (`SELECT` on `system`,
  `system_schema`, ...). Such an "everyone" grant on a keyspace is also the most specific
  scope for an administrator there: scope selection knows no principal priority.
- `USE` is always allowed. It grants nothing, and names are resolved with the keyspace the
  server confirmed (below), not the one requested.
- With the default `ALLOW`, the proxy only ever removes access compared with a direct
  connection.

### Key conditions

A constraint with `partition_key` and / or `require_partition_key` can only be used by
`SELECT`, `INSERT`, `UPDATE` and `DELETE` on a table (with `ALL` it grants those four).

- **`partition_key: { col: values }`**: the statement must restrict `col` with `=` or `IN`
  over literals and bind markers, and **every** value must be allowed: every element of an
  `IN (...)` list, every element of a list bound to `IN ?`, and every value of every
  relation if the column is restricted more than once. `col` must be a partition-key
  column of the table; otherwise the constraint can never be met
  (`policy_column_not_in_key`). This holds **with or without `require_partition_key`**.
- **`require_partition_key: true`**: in addition, every partition-key column must be
  restricted that way: no scan, no `ALLOW FILTERING` or index query across partitions, no
  `token()` range.
- **Without `require_partition_key`**, the columns named in `partition_key` must still be
  pinned to allowed values, but other key columns may be left open. With key
  `(tenant_id, bucket)` and a constraint on `tenant_id`,
  `WHERE tenant_id = 'acme' ALLOW FILTERING` is allowed: a filtering scan confined to the
  tenant. A constraint with neither field is a plain operation grant.
- **Positions come from the parsed statement**, never from the server's `pk_indexes`
  (which names only the last marker of each key column).
- A key value written as an **expression** (function call, cast, type hint, arithmetic,
  `null`) is not a restriction. Neither are ranges, `token()`, multi-column relations.
- A bound key value that is missing, null, unset or not a valid value of the column's type
  denies (`key_value_unreadable`). Unconstrained key columns are not decoded.
- An empty `IN ()` / empty bound list addresses nothing and is allowed.
- **Named values** are matched the way Cassandra matches them (by marker name; `?` takes
  its column's name), for QUERY and for EXECUTE.
- What stays inside the partition is not looked at: `USING TIMESTAMP` / `TTL`,
  `writetime()`, `SELECT JSON`, `DISTINCT`, clustering restrictions, `ALLOW FILTERING` on
  top of a pinned key.
- **`INSERT ... JSON`**: decided from what the analyzer reports. If it extracts the key
  from the document the values are checked like any others; if it reports the key as not
  restricted, the statement is denied wherever a key condition applies.

### Conditional writes (LWT): allowed with write access alone

**Intentional, decided by the owner on 2026-12-17 (PLAN.md §5.3).** `IF NOT EXISTS`,
`IF EXISTS` and `IF <conditions>` need only the write operation (`INSERT`, `UPDATE`,
`DELETE`), not `SELECT`. A failed condition returns the current row, so a write-only
principal can read rows this way; this is accepted as a limited read confined to the
partitions it may write, because the key condition applies to conditional statements in
full. A policy that must not reveal existing data to writers must not grant them write
access to those partitions. Pinned by `matrix_lwt_by_write_only_principal_is_allowed`.

### Statements that cannot be fully understood

- **Unparseable, target read before the error:** denied if any constraint in the deciding
  scope has a key condition (`unparseable`). Otherwise the operation is still known and is
  checked like any other; with no constraint in scope, `default_action`.
- **Unparseable, target unknown** (or a batch string that cannot be read to its end, so
  its tables are incomplete): denied for every principal that is not *unrestricted*.
  Unrestricted means: no constraint at all under `ALLOW`, or only `"*"` constraints of
  which one is an unconditional `ALL`. *This is stricter than PLAN.md §5.3, which denies
  only principals with a partition-key constraint: a principal with operation-only
  constraints could otherwise escape them with any statement the analyzer refuses.*
- **Unqualified table name and no keyspace** on the connection: unknown target, as above
  (`unknown_target`).
- **Unknown prepared id:** `Unprepared` for every principal that is not unrestricted (the
  table cannot be known without the statement), so the driver prepares again through the
  proxy. For an unrestricted principal the request is forwarded.

### Current keyspace

Supplied by the caller: `ConnectionState::setKeyspace()` from the server's `Set_keyspace`
result. The engine itself applies the v5 per-request keyspace of QUERY and BATCH. A
**prepared statement** resolves names in the keyspace it was prepared under
(`onPrepared(query, keyspace, prepared)`), whatever connection executes it. Where the
PREPARED result names the table (bind or result metadata), that is cross-checked: if the
caller gave no keyspace the server's is used, and a disagreement makes the target unknown.

### Materialized views and indexes

- An **index query** names the base table and leaves the partition key open; it is a scan
  for the rules above.
- A **materialized view** known to the schema source: a `SELECT` on it must be allowed
  twice, as a statement on the view's own name (its own constraints or broader ones, with
  the view's partition key) **and** as a `SELECT` on the base table, judged by the base
  table's partition-key columns, which the query must pin by name in its `WHERE` clause.
- A `SELECT` on a **name the schema source does not know**, in a keyspace where the
  principal has a table constraint on *another* table, is denied (`schema_unknown`): it
  could be a view of that table. A name the principal has its own table constraint for is
  judged by that constraint. `EngineConfig::deny_select_on_unknown_table = false` turns
  this off (then an unknown view leaks its base table).
- Writes to a view are rejected by Cassandra; `CREATE MATERIALIZED VIEW` is `DDL` on the
  base table.

### Where the partition key comes from

For a statement prepared on its own, the key columns the PREPARED result reveals
(`pk_indexes`, when every key column has a marker); otherwise `SchemaSource::table()`.
For unprepared statements and batch strings, the schema source only. If a key condition
applies and the key is not known, the statement is denied (`schema_unknown`).

### Batches

Every entry of a BATCH message, and every statement of a batch sent or prepared as one
string, is checked on its own table. The first entry that is not allowed decides for the
whole batch: `Deny` (with `batch_index` / `statement_index`) or `Unprepared`.

### Not decided here

`PREPARE` is never refused (the decision is made at `EXECUTE`); its result reveals column
names and types of the table. `REGISTER`, `OPTIONS` and the handshake are not requests on
data.

## API

```cpp
using namespace cql::authz;

// Configuration (control plane thread).
LoadResult loaded = loadAuthorization(yaml);              // or fill Authorization from the proto
std::vector<std::string> errors;
auto snapshot = PolicySnapshot::create(loaded.authorization, &errors);   // nullptr + errors
Engine engine(snapshot, schema_source /* may be null */); // one per upstream cluster
engine.setPolicy(new_snapshot);                           // any time, any thread

// Per downstream connection (its worker thread).
ConnectionState conn;
conn.setPeerPrincipal(spiffe_id);
conn.setCqlRole(role);                 // after AUTH_SUCCESS
conn.setKeyspace(result.keyspace);     // on every RESULT Set_keyspace

engine.onPrepared(prepare.query, keyspace_of_the_prepare, result.prepared);  // every PREPARED result

Decision d = engine.authorize(conn, query);     // or Execute, or Batch (codec/messages.h)
switch (d.verdict) {
case Verdict::Allow:      /* forward */ break;
case Verdict::Deny:       /* ERROR 0x2100 Unauthorized with d.message; stats: reasonName(d.reason) */ break;
case Verdict::Unprepared: /* ERROR 0x2500 Unprepared with d.unprepared_id */ break;
}
```

- `Decision::message` names the operation, the table and at most one column. It never
  contains a bound value, a literal or statement text. `Decision::reason` is the
  machine-readable cause: `no_matching_constraint`, `operation_not_allowed`,
  `key_not_restricted`, `key_value_not_allowed`, `key_value_unreadable`,
  `policy_column_not_in_key`, `unsupported_key_type`, `unparseable`, `unknown_target`,
  `schema_unknown`, `unknown_prepared_id`.
- `Decision::unprepared_id` points into the request.
- Lower level, without caches: `compile(analysis, CompileContext)` gives a `Plan`,
  `evaluate(plan, bound_values)` a `Decision` (`plan.h`).
- `SchemaSource` (`schema.h`): `table(keyspace, name)` returns the partition-key columns
  with types and, for a view, its base table, or nullptr when unknown; `version()` changes
  with every schema change and must move *after* the change is visible through `table()`.

## Cost model

A `Plan` is built once per (statement, `PrincipalRules`, keyspace): everything that does
not depend on bound values is settled then, including statements whose key is written as
literals. Per request:

| Request | Work |
|---|---|
| Any, unrestricted principal | one atomic load |
| EXECUTE, table without key condition | lookup in the connection's own table of recent plans (first use on a connection: one sharded hash lookup) |
| EXECUTE, table with key condition | the same, then decode the bound values of the constrained columns only |
| QUERY | one sharded hash lookup by statement text, then as above |
| BATCH | per entry as above |

`make bench` on the development machine (aarch64, g++ 16, `-O2`), single thread, ns per
request:

| Case | ns |
|---|---|
| reference: `analyzer::PreparedCache::get` (one sharded hash lookup) | 39 |
| reference: `analyzer::evaluatePartitionKey`, whole key (text + uuid) | 94 |
| EXECUTE, principal no policy mentions | 4 |
| EXECUTE, constrained principal, table with no partition-key policy | 15 |
| EXECUTE, constrained table, `tenant_id = ? AND order_id = ?` | 117 |
| EXECUTE, constrained table, `tenant_id IN (?, ?, ?)` | 215 |
| EXECUTE, denied (builds the message) | 255 |
| EXECUTE, unknown id | 51 |
| QUERY, table with no partition-key policy | 74 |
| QUERY, constrained table, key as literals | 83 |
| QUERY, constrained table, key as bound values | 172 |
| BATCH, 10 prepared INSERTs on the constrained table | 1229 |
| first use: `analyzer::analyze` + `authz::compile` of a SELECT | 695 + 692 |
| 4 threads, same prepared statement, constrained table | 117 per thread |

Decoding one constrained text column costs about 100 ns, nearly all of it in the
allocations of `analyzer::evaluatePartitionKey`'s result.

## Threading model

- **`PolicySnapshot` is immutable.** `Engine::setPolicy()` swaps the snapshot under a
  mutex and bumps an atomic generation; it may be called from any thread at any time.
- **`ConnectionState` belongs to one thread** (the connection's worker) and is not
  synchronized. At each request it compares its generation with the engine's (one atomic
  load). If it moved, it fetches the `PrincipalRules` of the new snapshot. A request
  already being decided finishes under the rules it started with; the next one on every
  connection uses the new snapshot.
- **`PrincipalRules` is immutable and shared** by all connections matched by the same set
  of policies. Its `id()` is unique for the life of the process.
- **Plans are immutable** and own their data. The engine keeps them next to each prepared
  statement and each cached QUERY string, keyed by (`PrincipalRules::id()`, keyspace), at
  most 8 per statement, under a small per-statement mutex. They are invalidated by
  construction:
  - *policy change*: new snapshot, new rules, new ids; old plans are never found again and
    age out;
  - *schema change*: a plan that consulted the schema carries the `SchemaSource::version()`
    read before its lookups and is rebuilt when the version differs;
  - *statement prepared again*: `onPrepared()` replaces the entry and its plans (the same
    id returns with new metadata after a table is dropped and recreated).
- **Per-connection plan memory.** Each `ConnectionState` remembers the plans of up to 64
  prepared statements it used, so repeated EXECUTEs take no lock and touch no shared
  reference count. It is dropped when the connection's rules change or when any statement
  is prepared or forgotten (an atomic epoch), and each remembered plan is still checked
  against the schema version.
- The prepared-statement map and the statement map are the analyzer's sharded LRU
  (`SharedLruCache`): bounded in entries and bytes, one mutex per shard held for a lookup.
  An id that fell out is answered with `Unprepared`.
- `SchemaSource` implementations must be callable from any thread.

Tested by `test/thread_test.cc` under ThreadSanitizer: six workers decide while other
threads swap between two snapshots, add and remove a table in the schema and re-prepare
the statements; a value allowed by neither snapshot is never allowed.

## Limits of what this engine can see

- It trusts the analyzer's contract: a parseable result describes what Cassandra 5.0 will
  run. A statement Cassandra reads differently is a hole here.
- Only the statement's own target is checked. Server-side code that reads other tables
  (user-defined functions and aggregates, triggers) is invisible.
- Views are caught only if the schema source knows them (or by `schema_unknown`).
- Value comparison is exact on the canonical typed form. Types the analyzer does not
  support as key components (float, double, decimal, time, duration, collections, tuples,
  UDTs, custom types) cannot carry a `partition_key` constraint (`unsupported_key_type`).
- Existing data is not re-checked: a partition-key policy says nothing about rows a
  different principal wrote, nor about `system_views` / `system_traces` contents.
