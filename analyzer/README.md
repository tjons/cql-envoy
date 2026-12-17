# cql_analyzer

CQL statement analyzer for the Envoy CQL proxy (PLAN.md §4.2, §5). C++20, standard library
only, no Envoy dependencies; uses the codec's headers (`../codec/src`). Targets the grammar
of Apache Cassandra 5.0 (`src/antlr/Lexer.g`, `Parser.g`); older syntax and other databases
are out of scope.

## Build and test

Plain Makefile, as in `../codec`. Output goes to `build/` (git-ignored). The codec sources
are compiled into `build/codec/`; `../codec` is not touched.

```sh
make                 # build/libcql_analyzer.a and build/analyzer_test
make test            # all tests, against ../fixtures
make test-asan       # same, with ASan + UBSan
make test-tsan       # the cache tests under ThreadSanitizer (clang++)
make corpus          # every distinct fixture statement with its analysis
build/analyzer_test ../fixtures parser_hiding    # one test (substring match)

make fuzz            # build/parser_fuzz (libFuzzer + ASan + UBSan, clang++ with libc++)
make fuzz-run FUZZ_SECONDS=300
```

## Layout

| File | What |
|---|---|
| `src/cql_analyzer/lexer.{h,cc}` | Tokens exactly as Cassandra splits them, or an error |
| `src/cql_analyzer/analysis.h`, `parser.cc`, `describe.cc` | `analyze()`, the result types, one-line rendering |
| `src/cql_analyzer/values.{h,cc}` | Canonical typed values: bound bytes, literals, policy text |
| `src/cql_analyzer/partition_key.{h,cc}` | "Is the partition key fully restricted, and to what" |
| `src/cql_analyzer/json.{h,cc}` | The document of `INSERT ... JSON`: parser, Cassandra's member-name rules, JSON value to CQL literal |
| `src/cql_analyzer/cache.{h,cc}` | Statement LRU and prepared-statement map |
| `test/` | Table-driven corpus, value tests, cache tests, fixture corpus and cross-checks |
| `fuzz/` | libFuzzer harness (statements, typed values, JSON documents), seeds, dictionary |

## API

```cpp
using namespace cql::analyzer;

Analysis a = analyze("SELECT * FROM orders.line_items WHERE tenant_id = ? AND order_id IN (?, ?)");
// a.parseable, a.error, a.statement.{kind, keyspace, table, restrictions, flags},
// a.children (batch), a.marker_count, a.conditional; describe(a) for logs.

// Unprepared QUERY: key columns come from the schema cache.
std::vector<KeyColumn> pk = {{"tenant_id", ValueType::Text}, {"order_id", ValueType::Uuid}};
KeyRestriction r = restrictPartitionKey(a.statement, pk);       // once per statement
KeyValues v = evaluatePartitionKey(r, BoundValues{values, names}); // once per request
// v.ok, v.columns[i] = every value key column i can take; compare with
// parsePlainText(type, "acme") from the policy.

// Prepared: build at PREPARED time, look up at EXECUTE time.
prepared_cache.put(prepared.id, makePreparedStatement(statement_cache.analyze(text), prepared));
auto ps = prepared_cache.get(execute.id);   // nullptr -> answer UNPREPARED
KeyValues v2 = evaluatePartitionKey(ps->key, BoundValues{execute.params.values, {}});
```

- `Statement::keyspace` is `nullopt` when the statement names no keyspace. The caller
  supplies the connection's keyspace (`USE`, or the keyspace parameter of a v5
  QUERY / PREPARE / BATCH).
- Each WHERE relation and each INSERT column gives one `Restriction`: `Eq` (one literal or
  marker), `In` (literals and/or markers), `InMarker` (one marker for the whole list) or
  `Other` with a reason (range, `token()`, multi-column, `CONTAINS`, `LIKE`, `IS NOT NULL`,
  element access, or an expression: function call, cast, type hint, arithmetic, collection,
  `null`).
- `Operand::marker_index` counts every `?` and `:name` in the whole statement text in order
  of appearance (select list, `USING`, `SET`, `WHERE`, `IF`, `LIMIT`; across all statements
  of a batch sent as one string). It indexes the bound values and the PREPARED bind specs.
- `restrictPartitionKey()` says "restricted" only if every key column has nothing but
  `=` / `IN` over literals and markers. A column restricted more than once yields the union
  of all values mentioned. For `INSERT ... JSON` the key is read from the document; see
  [INSERT ... JSON](#insert--json).
- `evaluatePartitionKey()` fails on a missing, null or unset bound value, on a value of the
  wrong length for the type, and on a literal Cassandra would not assign to the type.
- Code that reads `KeyComponent::operands` itself, instead of calling
  `evaluatePartitionKey()`, must check `KeyRestriction::json_document` first: for
  `INSERT ... JSON ?` the operand of every component is the marker of the whole document.

### Fail-closed contract

- A statement is fully understood or `parseable == false`. An unparseable result has no
  restrictions and no flags. `kind`, `keyspace`, `table` remain only if they had been read
  before the error (`Statement::target_known`). For a batch, `children` lists the statements
  read so far and `batch_targets_complete` is false.
- For every statement Cassandra 5.0 accepts, a parseable result describes what Cassandra
  will run. For text Cassandra rejects, the result is unspecified but harmless. This is why
  the select list, `GROUP BY` and the tail of DDL statements are only passed over, not
  validated.
- Anything after the statement other than `;` makes it unparseable. So does any character
  outside strings, quoted names and comments that Cassandra's lexer has no token for.
- No exceptions. Recursion is bounded by `Limits::max_depth`. Time and memory are linear in
  the statement length (`parser_linear_time` test).

### Limits (defaults)

| Limit | Default |
|---|---|
| `Limits::max_statement_bytes` | 1 MiB |
| `Limits::max_depth` (brackets, expressions, type parameters, relations) | 64 |
| `Limits::max_batch_statements` | 10000 |
| bind markers per statement | 65535 (Cassandra's own limit) |
| digits in a `varint` literal used as a key value | 1024 |
| `JsonLimits::max_document_bytes` (`INSERT ... JSON` document, literal or bound) | 1 MiB |
| `JsonLimits::max_depth` (arrays and objects inside the document; at most 256) | 32 |
| `JsonLimits::max_members` (columns in the document) | 4096 |
| `StatementCache` | 4096 entries, 8 MiB, statements over 16 KiB not cached |
| `PreparedCache` | 16384 entries, 32 MiB |

## Supported grammar

Parsed completely: `SELECT` (`JSON`, `DISTINCT`, `WHERE`, `GROUP BY`, `ORDER BY` including
`ANN OF`, `PER PARTITION LIMIT`, `LIMIT`, `ALLOW FILTERING`), `INSERT` (column list and
`JSON`, `DEFAULT NULL|UNSET`, `IF NOT EXISTS`, `USING`), `UPDATE` and `DELETE` (all
assignment and deletion forms, `USING`, `IF EXISTS`, `IF` conditions), `BEGIN [UNLOGGED |
COUNTER] BATCH`, `USE`, `TRUNCATE`. Terms: all literals, `?` and `:name`, list / set / map /
tuple / UDT literals, function calls, `CAST`, type hints including `vector<>`, arithmetic.

Operation and target only: `CREATE` / `ALTER` / `DROP` of keyspace, table, index,
materialized view (`table` is the base table, `object` the view), type, function, aggregate,
trigger, role / user; `GRANT` / `REVOKE` (table or keyspace reported for the plain table and
keyspace resource forms only); `LIST`; `DESCRIBE`; `ADD` / `DROP IDENTITY`.

Deliberately refused although Cassandra accepts them:

- a literal glued to a word (`LIMIT 1ALLOW FILTERING`, `k=1AND c=2`)
- a quoted name starting with an escaped quote (`"""x"`)
- `('x') :y` and, in a select list, `(x) :y`, where `:` could be a named marker or a map
  separator
- ISO-8601 durations (`P1Y2M`) as values

A `--` or `//` comment that runs to the end of the text without a newline is refused, as in
Cassandra's lexer rule.

Not supported: key values written as function calls, casts or
type hints (`tenant_id = (text)'acme'` is reported as an expression), syntax newer than 5.0
(`BETWEEN`, `NOT IN`, `OR`).

## Typed values

`decodeBound()`, `parseLiteral()` and `parsePlainText()` give a `CanonicalValue`; equal
values of one column have equal canonical forms.

| Type | Literal accepted | Canonical form |
|---|---|---|
| ascii, text, varchar | string | the bytes (no Unicode normalization, as in Cassandra) |
| tinyint, smallint, int, bigint, varint | integer, range-checked | shortest two's complement |
| uuid, timeuuid | uuid in any case | 16 bytes |
| boolean | `true` / `false` in any case | one byte, 0 or 1 |
| date | `'yyyy-mm-dd'` or the raw day number | 4 bytes |
| timestamp | milliseconds, or date and time with an explicit UTC offset | 8 bytes |
| inet | IPv4 or IPv6 text; `::ffff:a.b.c.d` becomes 4 bytes, as in Java | 4 or 16 bytes |
| blob | `0x...` | the bytes |

Refused: a timestamp literal without a zone (it means the server's zone), `'now'`, invalid
calendar dates, host names. Not supported: float, double, decimal, counter, time, duration,
collections, tuples, UDTs, custom types.

## INSERT ... JSON

```cpp
// Literal document: nothing new for the caller. The result is the one the same row gives
// when written as INSERT ... (columns) VALUES (literals).
KeyRestriction r = restrictPartitionKey(analyze("INSERT INTO t JSON '{\"tenant_id\": \"acme\"}'").statement, pk);

// Bound document (INSERT ... JSON ? / :doc): r.restricted and r.json_document are set, and
// each component holds the document's marker. evaluatePartitionKey() reads the key out of
// the bound text at EXECUTE / QUERY / BATCH time.
KeyValues v = evaluatePartitionKey(r, BoundValues{values, names});

// The same, given the document text directly.
KeyValues v2 = evaluateJsonPartitionKey(document, pk);
```

The rules are Cassandra 5.0's (`cql3/Json.java` `parseJson`, `utils/JsonUtils.java`
`handleCaseSensitivity`, and `fromJSONObject` of each type in `db/marshal/`):

- **Member names.** A name that starts and ends with a double quote loses that pair and
  keeps its case: `"\"MyCol\""` is column `MyCol`. Every other name is lower-cased: `"MyCol"`
  is column `mycol`. The resulting name must equal the key column's name exactly.
- **Duplicate names fail closed.** Cassandra does not reject them. Jackson keeps the last
  of two equal names, and names that become equal after the rewriting overwrite each other
  in an order that depends on which needed rewriting (`{"K": 1, "k": 2}` writes 1,
  `{"k": 1, "K": 2}` writes 2; `{"\"K\"": 1, "K": 2}` writes 1 to `k`; worked out from the
  source, not run against a server). None of this is reproduced: a document is refused when two members have the same name after removing
  every surrounding pair of quotes and lower-casing. This also refuses the rare legitimate
  document that writes two columns differing only in case.
- **Non-ASCII names** are accepted only in the quoted form. Cassandra lower-cases with
  Java's Unicode rules (`"p\u212A"`, with the Kelvin sign, is column `pk`), which are not
  implemented here.
- **`DEFAULT NULL` / `DEFAULT UNSET`** change nothing: they decide what a missing column
  becomes, and a missing partition-key column is an error under both.
- **Values** become the CQL literal with the same meaning, so they compare equal to the
  same key written in a normal INSERT, bound, or given in the policy:

  | Column type | JSON value taken |
  |---|---|
  | text, ascii | string |
  | tinyint, smallint, int, bigint, varint | number without fraction or exponent, or a string of `-?[0-9]+` |
  | boolean | `true` / `false`, or those words as a string in any case |
  | uuid, timeuuid, inet, date | string |
  | timestamp | string, or a number of milliseconds that does not fit an `int` (Cassandra takes only those: Jackson reads smaller numbers as `Integer`, which `TimestampType` rejects) |
  | blob | string starting with `0x` |

- **Not restricted** (so denied under `require_partition_key`): a key column that is
  missing or `null`; an array, object, or number with fraction or exponent as a key; a JSON
  type the column does not take (a number for text, a string that is not a number for
  int); a document that is not strict RFC 8259 JSON holding exactly one object (trailing
  text, comments, single quotes, leading zeros, raw control characters, lone surrogates,
  invalid UTF-8); a document over a limit. Also refused although Cassandra accepts them: an
  empty string for a non-text key (Cassandra: `false` for boolean, the legacy empty value
  elsewhere) and integer strings with `+` or non-ASCII digits.
- Strict JSON is narrower than what Jackson accepts in one known respect (Jackson ignores
  text after the object). A document refused here but run by Cassandra is denied, never
  misread.

The fixtures contain `INSERT INTO users JSON ?` from the Python and gocql workloads; the
`fixture_execute` test reads the key of every execution from the bound document and checks
it is a key the same capture addresses with ordinary statements. `fixture_prepared` checks
that the server names the marker `[json]`, types it as text, and sends no `pk_indexes`.

## pk_indexes

`pk_indexes` of a PREPARED result is not "the bind positions of the partition key".
Cassandra sends it when every key column receives at least one marker, and each entry is the
last marker of that column. For `WHERE tenant_id IN (?, ?)` it is `[1]`. The fixtures show
this for `order_id IN (?, ?)`. `partitionKeyFromPrepared()` therefore uses it only to learn
which columns form the key and their types; positions always come from the analysis.

## Caches and threading

One `StatementCache` and one `PreparedCache` per upstream cluster, shared by all worker
threads (a statement is prepared on one connection and executed on others). Values are
immutable `shared_ptr<const T>`. The map is sharded, one mutex per shard, held for a hash
lookup and a list splice only; parsing happens outside the lock. Entry count and bytes are
bounded per shard. `PreparedCache::put` must be called for every PREPARED result, since the
same id returns with new metadata after a schema change.
