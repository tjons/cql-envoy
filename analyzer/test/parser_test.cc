// Table-driven tests of the statement analyzer: each case is a statement and the expected
// describe() output. For unparseable statements the expectation is "UNPARSEABLE <kind>
// <target>" and the error text is not compared.
#include <chrono>
#include <string>

#include "cql_analyzer/analysis.h"
#include "cql_analyzer/lexer.h"
#include "test.h"

using namespace cql::analyzer;

namespace {

struct Case {
  const char* cql;
  const char* expected;
};

std::string outcome(const Analysis& a) {
  std::string d = describe(a);
  if (!a.parseable) {
    d = d.substr(0, d.rfind(" ("));
  }
  return d;
}

void run(const Case* cases, size_t n) {
  for (size_t i = 0; i < n; i++) {
    const Analysis a = analyze(cases[i].cql);
    const std::string got = outcome(a);
    CHECK_MSG(got == cases[i].expected,
              "\n      statement: " << cases[i].cql << "\n      expected:  " << cases[i].expected
                                    << "\n      got:       " << describe(a));
    if (!a.parseable) {
      // Fail closed: nothing but the target survives.
      CHECK(!a.error.empty());
      CHECK(a.marker_count == 0 && !a.conditional && !a.batch_targets_complete);
      for (const Statement& s : a) {
        CHECK(s.restrictions.empty() && !s.json_value && !s.allow_filtering && !s.uses_token &&
              !s.conditional && !s.json && !s.distinct && !s.custom_index_expression);
      }
    }
  }
}
#define RUN(cases) run(cases, sizeof(cases) / sizeof(cases[0]))

} // namespace

TEST(parser_select_basics) {
  const Case cases[] = {
      {"SELECT * FROM t", "SELECT t"},
      {"select * from t;", "SELECT t"},
      {"SELECT * FROM t;;;", "SELECT t"},
      {"SELECT a, b FROM ks.t WHERE k = 'acme'", "SELECT ks.t {k='acme'}"},
      {"SELECT * FROM t WHERE k = ?", "SELECT t {k=?0} markers=1"},
      {"SELECT * FROM t WHERE k = :tenant", "SELECT t {k=:tenant@0} markers=1"},
      {"SELECT * FROM t WHERE k = 42 AND c = -7", "SELECT t {k=42, c=-7}"},
      {"SELECT * FROM t WHERE k = 11111111-2222-3333-4444-555555555555",
       "SELECT t {k=11111111-2222-3333-4444-555555555555}"},
      {"SELECT * FROM t WHERE k = ABCDEF01-2222-3333-4444-555555555555",
       "SELECT t {k=ABCDEF01-2222-3333-4444-555555555555}"},
      {"SELECT * FROM t WHERE k = true AND b = 0xCAFE AND f = 1.5 AND d = 1h30m",
       "SELECT t {k=true, b=0xCAFE, f=1.5, d=1h30m}"},
      {"SELECT JSON * FROM t WHERE k = 1", "SELECT t {k=1} +json"},
      {"SELECT DISTINCT k FROM t", "SELECT t +distinct"},
      {"SELECT JSON DISTINCT k FROM t", "SELECT t +json +distinct"},
      // json / distinct as column names
      {"SELECT json FROM t", "SELECT t"},
      {"SELECT json, distinct FROM t", "SELECT t"},
      {"SELECT count(*) FROM t WHERE k = 1 LIMIT 10", "SELECT t {k=1}"},
      {"SELECT * FROM t WHERE k = 1 ORDER BY c DESC, d ASC LIMIT ?", "SELECT t {k=1} markers=1"},
      {"SELECT * FROM t WHERE k = 1 PER PARTITION LIMIT 2 LIMIT 10 ALLOW FILTERING",
       "SELECT t {k=1} +filtering"},
      {"SELECT * FROM t PER PARTITION LIMIT :pp LIMIT :l", "SELECT t markers=2"},
      {"SELECT k, max(v) FROM t WHERE k = 1 GROUP BY k, c ORDER BY c LIMIT 3", "SELECT t {k=1}"},
      {"SELECT k FROM t GROUP BY k", "SELECT t"},
      {"SELECT a AS x, writetime(b), ttl(c), CAST(d AS text), e.f, g[1], h[1..2] FROM t", "SELECT t"},
      {"SELECT a + b * 2, -c, (int) 3, [1, 2], {1: 'a'}, {x: 1}, (a, b) FROM t", "SELECT t"},
      {"SELECT toJson(v), token(k), system.now() FROM t", "SELECT t"},
      // vector search
      {"SELECT * FROM t ORDER BY v ANN OF [0.1, 0.2, 0.3] LIMIT 5", "SELECT t"},
      {"SELECT * FROM t WHERE k = 1 ORDER BY v ANN OF ? LIMIT 5", "SELECT t {k=1} markers=1"},
      {"SELECT similarity_cosine(v, [1.0, 2.0]) FROM t", "SELECT t"},
  };
  RUN(cases);
}

TEST(parser_in_lists) {
  const Case cases[] = {
      {"SELECT * FROM t WHERE k IN ('a', 'b')", "SELECT t {k IN ('a','b')}"},
      {"SELECT * FROM t WHERE k IN (?, ?)", "SELECT t {k IN (?0,?1)} markers=2"},
      {"SELECT * FROM t WHERE k IN ('a', ?, :n)", "SELECT t {k IN ('a',?0,:n@1)} markers=2"},
      {"SELECT * FROM t WHERE k IN ?", "SELECT t {k IN ?0} markers=1"},
      {"SELECT * FROM t WHERE k IN :keys", "SELECT t {k IN :keys@0} markers=1"},
      {"SELECT * FROM t WHERE k IN ()", "SELECT t {k IN ()}"},
      {"SELECT * FROM t WHERE k IN ('a')", "SELECT t {k IN ('a')}"},
      // a list with anything that is not a literal or marker is not a list of values
      {"SELECT * FROM t WHERE k IN ('a', lower('B'))", "SELECT t {k:expr}"},
      {"SELECT * FROM t WHERE k IN ('a', null)", "SELECT t {k:expr}"},
      {"SELECT * FROM t WHERE k1 = 'a' AND k2 IN (1, 2) AND c IN ?",
       "SELECT t {k1='a', k2 IN (1,2), c IN ?0} markers=1"},
      {"DELETE FROM t WHERE k IN ('a', 'b')", "DELETE t {k IN ('a','b')}"},
      {"UPDATE t SET v = 1 WHERE k IN (?, ?)", "UPDATE t {k IN (?0,?1)} markers=2"},
      // multi-column forms never count as a key restriction
      {"SELECT * FROM t WHERE (a, b) IN ((1, 2), (3, 4))", "SELECT t {a:multi, b:multi}"},
      {"SELECT * FROM t WHERE (a, b) IN ?", "SELECT t {a:multi, b:multi} markers=1"},
      {"SELECT * FROM t WHERE (a, b) IN (?, ?)", "SELECT t {a:multi, b:multi} markers=2"},
      {"SELECT * FROM t WHERE (a, b) IN ()", "SELECT t {a:multi, b:multi}"},
      {"SELECT * FROM t WHERE (a, b) = (1, 2)", "SELECT t {a:multi, b:multi}"},
      {"SELECT * FROM t WHERE (a, b) >= ?", "SELECT t {a:multi, b:multi} markers=1"},
      {"SELECT * FROM t WHERE (a) IN ((1))", "SELECT t {a:multi}"},
      // the same column twice: both are reported
      {"SELECT * FROM t WHERE k = 'a' AND k = 'b'", "SELECT t {k='a', k='b'}"},
      {"SELECT * FROM t WHERE k = 'a' AND k IN ('a', 'evil')", "SELECT t {k='a', k IN ('a','evil')}"},
  };
  RUN(cases);
}

TEST(parser_unrestricted_and_other_relations) {
  const Case cases[] = {
      {"SELECT * FROM t WHERE v > 5 ALLOW FILTERING", "SELECT t {v:range} +filtering"},
      {"SELECT * FROM t WHERE k >= 'a' AND k < 'b'", "SELECT t {k:range, k:range}"},
      {"SELECT * FROM t WHERE k != 'a'", "SELECT t {k:range}"},
      {"SELECT * FROM t WHERE token(k) > token('acme')", "SELECT t {k:token} +token"},
      {"SELECT * FROM t WHERE token(k1, k2) >= ? AND token(k1, k2) < ?",
       "SELECT t {k1:token, k2:token, k1:token, k2:token} +token markers=2"},
      {"SELECT * FROM t WHERE token(k) = token('acme')", "SELECT t {k:token} +token"},
      {"SELECT * FROM t WHERE TOKEN(k) > -9223372036854775808 LIMIT 100", "SELECT t {k:token} +token"},
      // token() on the right-hand side only: an expression, not a value
      {"SELECT * FROM t WHERE k = token('x')", "SELECT t {k:expr}"},
      // secondary index / SAI style: no partition key at all
      {"SELECT * FROM users WHERE email = ?", "SELECT users {email=?0} markers=1"},
      {"SELECT * FROM t WHERE tags CONTAINS 'x'", "SELECT t {tags:contains}"},
      {"SELECT * FROM t WHERE m CONTAINS KEY ?", "SELECT t {m:contains} markers=1"},
      {"SELECT * FROM t WHERE m['k'] = 'v'", "SELECT t {m:element}"},
      {"SELECT * FROM t WHERE name LIKE 'a%'", "SELECT t {name:like}"},
      {"SELECT * FROM t WHERE expr(my_idx, 'query')", "SELECT t +expr"},
      {"SELECT * FROM t WHERE k = 'a' AND expr(my_idx, ?)", "SELECT t {k='a'} +expr markers=1"},
      {"SELECT * FROM t WHERE v IS NOT NULL", "SELECT t {v:notnull}"},
      // values the analyzer does not evaluate
      {"SELECT * FROM t WHERE k = now()", "SELECT t {k:expr}"},
      {"SELECT * FROM t WHERE k = 1 + 1", "SELECT t {k:expr}"},
      {"SELECT * FROM t WHERE k = - 1", "SELECT t {k:expr}"},
      {"SELECT * FROM t WHERE k = (text) 'acme'", "SELECT t {k:expr}"},
      {"SELECT * FROM t WHERE k = (int) ?", "SELECT t {k:expr} markers=1"},
      {"SELECT * FROM t WHERE k = CAST(1 AS bigint)", "SELECT t {k:expr}"},
      {"SELECT * FROM t WHERE k = null", "SELECT t {k:expr}"},
      {"SELECT * FROM t WHERE k = (1, 'a')", "SELECT t {k:expr}"},
      {"SELECT * FROM t WHERE k = {'a': 1}", "SELECT t {k:expr}"},
      {"SELECT * FROM t WHERE k = [1, 2]", "SELECT t {k:expr}"},
      {"SELECT * FROM t WHERE k = {a: 1, b: 'x'}", "SELECT t {k:expr}"},
      {"SELECT * FROM t WHERE k = ks.fn(1, ?, 'x')", "SELECT t {k:expr} markers=1"},
      {"SELECT * FROM t WHERE k = NaN AND j = -Infinity", "SELECT t {k=NaN, j=-Infinity}"},
      // parenthesized relations
      {"SELECT * FROM t WHERE (k = 'a') AND ((c > 1))", "SELECT t {k='a', c:range}"},
  };
  RUN(cases);
}

TEST(parser_modifications) {
  const Case cases[] = {
      {"INSERT INTO t (k, v) VALUES ('acme', 1)", "INSERT t {k='acme', v=1}"},
      {"INSERT INTO ks.t (k, v) VALUES (?, ?)", "INSERT ks.t {k=?0, v=?1} markers=2"},
      {"INSERT INTO t (k, v) VALUES (:k, :v) USING TTL :ttl AND TIMESTAMP ?",
       "INSERT t {k=:k@0, v=:v@1} markers=4"},
      {"INSERT INTO t (k, v) VALUES (uuid(), {'a': ?})", "INSERT t {k:expr, v:expr} markers=1"},
      {"INSERT INTO t (k, v) VALUES (?, [?, ?]) USING TTL 60", "INSERT t {k=?0, v:expr} markers=3"},
      {"UPDATE t SET v = 1 WHERE k = 'a'", "UPDATE t {k='a'}"},
      {"UPDATE t USING TTL ? SET v = ? WHERE k = ?", "UPDATE t {k=?2} markers=3"},
      {"UPDATE t USING TIMESTAMP 1 AND TTL 2 SET a = 1, b = b + 1, c = c - ?, d = d -1 WHERE k = ?",
       "UPDATE t {k=?1} markers=2"},
      {"UPDATE t SET l = [?] + l, s = s + {?}, m[?] = ?, u.f = ?, n += ?, o -= 1 WHERE k = ?",
       "UPDATE t {k=?6} markers=7"},
      {"UPDATE t SET v = f(?) + 1, w = (int) ? WHERE k = :k", "UPDATE t {k=:k@2} markers=3"},
      {"DELETE FROM t WHERE k = 'a'", "DELETE t {k='a'}"},
      {"DELETE v, m['x'], u.f, l[?] FROM t USING TIMESTAMP ? WHERE k = ? AND c = ?",
       "DELETE t {k=?2, c=?3} markers=4"},
      {"TRUNCATE t", "TRUNCATE t"},
      {"TRUNCATE TABLE ks.t;", "TRUNCATE ks.t"},
      {"USE ks", "USE ks"},
      {"USE \"MixedCase\";", "USE MixedCase"},
      // an UPDATE or DELETE needs a WHERE; without one the statement is not accepted
      {"UPDATE t SET v = 1", "UNPARSEABLE UPDATE t"},
      {"DELETE FROM t", "UNPARSEABLE DELETE t"},
      {"INSERT INTO t (a, b) VALUES (1)", "UNPARSEABLE INSERT t"},
      {"INSERT INTO t (a) VALUES (1, 2)", "UNPARSEABLE INSERT t"},
  };
  RUN(cases);
}

TEST(parser_lwt) {
  const Case cases[] = {
      {"INSERT INTO t (k, v) VALUES (?, ?) IF NOT EXISTS", "INSERT t {k=?0, v=?1} +lwt markers=2"},
      {"INSERT INTO t (k) VALUES (1) IF NOT EXISTS USING TTL 10", "INSERT t {k=1} +lwt"},
      {"UPDATE t SET v = ? WHERE k = ? IF EXISTS", "UPDATE t {k=?1} +lwt markers=2"},
      {"UPDATE t SET v = ? WHERE k = ? IF v = ?", "UPDATE t {k=?1} +lwt markers=3"},
      {"UPDATE t SET v = 1 WHERE k = 'a' IF v = 2 AND w != 3 AND x IN (1, 2) AND y IN ? AND z > ?",
       "UPDATE t {k='a'} +lwt markers=2"},
      {"UPDATE t SET v = 1 WHERE k = 'a' IF m['x'] = 1 AND u.f IN (1, ?) AND l CONTAINS 3 AND m CONTAINS KEY 'q'",
       "UPDATE t {k='a'} +lwt markers=1"},
      // "exists" is also a legal column name
      {"UPDATE t SET v = 1 WHERE k = 'a' IF exists = 1", "UPDATE t {k='a'} +lwt"},
      {"DELETE FROM t WHERE k = ? IF EXISTS", "DELETE t {k=?0} +lwt markers=1"},
      {"DELETE v FROM t WHERE k = ? IF v = 'x'", "DELETE t {k=?0} +lwt markers=1"},
      // conditions never count as restrictions: only k is restricted here
      {"UPDATE t SET v = 1 WHERE c = 1 IF k = 'acme'", "UPDATE t {c=1} +lwt"},
      {"BEGIN BATCH UPDATE t SET v = 1 WHERE k = 1 IF v = 0; INSERT INTO t (k) VALUES (2) APPLY BATCH",
       "BATCH[UPDATE t {k=1} +lwt; INSERT t {k=2}]"},
      {"SELECT * FROM t WHERE k = 1 IF EXISTS", "UNPARSEABLE SELECT t"},
      {"INSERT INTO t (k) VALUES (1) IF EXISTS", "UNPARSEABLE INSERT t"},
  };
  RUN(cases);
  CHECK(analyze("UPDATE t SET v = 1 WHERE k = 1 IF EXISTS").conditional);
  CHECK(analyze("BEGIN BATCH UPDATE t SET v = 1 WHERE k = 1 IF v = 0 APPLY BATCH").conditional);
  CHECK(!analyze("UPDATE t SET v = 1 WHERE k = 1").conditional);
}

TEST(parser_batches) {
  const Case cases[] = {
      {"BEGIN BATCH APPLY BATCH", "BATCH[]"},
      {"BEGIN BATCH INSERT INTO a (k) VALUES ('x') APPLY BATCH;", "BATCH[INSERT a {k='x'}]"},
      {"BEGIN UNLOGGED BATCH INSERT INTO a (k) VALUES (?); UPDATE ks.b SET v = ? WHERE k = ?; "
       "DELETE FROM \"C\" WHERE k = ? APPLY BATCH",
       "BATCH(unlogged)[INSERT a {k=?0}; UPDATE ks.b {k=?2}; DELETE C {k=?3}] markers=4"},
      {"BEGIN COUNTER BATCH UPDATE c SET n = n + 1 WHERE k = 'a' UPDATE c SET n = n + ? WHERE k = 'b' APPLY BATCH",
       "BATCH(counter)[UPDATE c {k='a'}; UPDATE c {k='b'}] markers=1"},
      {"BEGIN BATCH USING TIMESTAMP ? INSERT INTO a (k) VALUES (?) USING TTL ? APPLY BATCH",
       "BATCH[INSERT a {k=?1}] markers=3"},
      {"begin batch insert into a (k) values (1); insert into b (k) values (2); apply batch",
       "BATCH[INSERT a {k=1}; INSERT b {k=2}]"},
      // only INSERT / UPDATE / DELETE may be nested
      {"BEGIN BATCH SELECT * FROM t APPLY BATCH", "UNPARSEABLE BATCH[...]"},
      {"BEGIN BATCH INSERT INTO a (k) VALUES (1); TRUNCATE b; APPLY BATCH", "UNPARSEABLE BATCH[INSERT a...]"},
      {"BEGIN BATCH BEGIN BATCH APPLY BATCH APPLY BATCH", "UNPARSEABLE BATCH[...]"},
      {"BEGIN BATCH INSERT INTO a (k) VALUES (1)", "UNPARSEABLE BATCH[INSERT a...]"},
      {"BEGIN BATCH INSERT INTO a (k) VALUES (1);; APPLY BATCH", "UNPARSEABLE BATCH[INSERT a...]"},
      {"BEGIN BATCH INSERT INTO a (k) VALUES (1) APPLY BATCH; DROP TABLE a", "UNPARSEABLE BATCH[INSERT a...]"},
      {"BEGIN BATCH INSERT INTO a (k) VALUES (1); UPDATE b SET WHERE APPLY BATCH",
       "UNPARSEABLE BATCH[INSERT a; UPDATE b...]"},
  };
  RUN(cases);

  const Analysis a = analyze("BEGIN BATCH INSERT INTO a (k) VALUES (1); DELETE FROM b WHERE k = 2 APPLY BATCH");
  CHECK(a.parseable && a.isBatch() && a.statement_count == 2 && a.batch_targets_complete);
  CHECK(a.end() - a.begin() == 2);
  const Analysis bad = analyze("BEGIN BATCH INSERT INTO a (k) VALUES (1); DELETE FROM b APPLY BATCH");
  CHECK(!bad.parseable && bad.statement_count == 2 && !bad.batch_targets_complete);

  Limits limits;
  limits.max_batch_statements = 2;
  CHECK(analyze("BEGIN BATCH INSERT INTO a (k) VALUES (1) INSERT INTO a (k) VALUES (2) APPLY BATCH", limits).parseable);
  CHECK(!analyze("BEGIN BATCH INSERT INTO a (k) VALUES (1) INSERT INTO a (k) VALUES (2) "
                 "INSERT INTO a (k) VALUES (3) APPLY BATCH",
                 limits)
             .parseable);
}

TEST(parser_insert_json) {
  const Case cases[] = {
      {"INSERT INTO t JSON '{\"k\": \"acme\", \"v\": 1}'", "INSERT t json='{\"k\": \"acme\", \"v\": 1}' +json"},
      {"INSERT INTO t JSON ?", "INSERT t json=?0 +json markers=1"},
      {"INSERT INTO t JSON :doc DEFAULT UNSET IF NOT EXISTS USING TTL ?", "INSERT t json=:doc@0 +lwt +json markers=2"},
      {"INSERT INTO t JSON '{}' DEFAULT NULL", "INSERT t json='{}' +json"},
      {"INSERT INTO t JSON $${\"k\": \"it's\"}$$", "INSERT t json='{\"k\": \"it's\"}' +json"},
      // a table that is called json
      {"INSERT INTO json (k) VALUES (1)", "INSERT json {k=1}"},
      {"INSERT INTO json JSON ?", "INSERT json json=?0 +json markers=1"},
      {"INSERT INTO t JSON 1", "UNPARSEABLE INSERT t"},
      {"INSERT INTO t JSON '{}' DEFAULT 1", "UNPARSEABLE INSERT t"},
  };
  RUN(cases);
}

TEST(parser_identifiers) {
  const Case cases[] = {
      // unquoted names fold to lower case, quoted names keep theirs
      {"SELECT * FROM KS.Tbl WHERE Key = 1", "SELECT ks.tbl {key=1}"},
      {"SELECT * FROM \"KS\".\"Tbl\" WHERE \"Key\" = 1", "SELECT KS.Tbl {Key=1}"},
      {"SELECT * FROM \"ks\".tBL WHERE \"key\" = 1 AND KEY = 2", "SELECT ks.tbl {key=1, key=2}"},
      {"SELECT * FROM \"we\"\"ird\" WHERE \"a\"\"b\" = 1", "SELECT we\"ird {a\"b=1}"},
      {"SELECT * FROM \"select\" WHERE \"from\" = 1 AND \"where\" = 2", "SELECT select {from=1, where=2}"},
      {"SELECT * FROM \"my table\" WHERE \"col;umn\" = 'x'", "SELECT my table {col;umn='x'}"},
      {"SELECT * FROM t WHERE \"\" = 1", "SELECT t {=1}"},
      // unreserved keywords are ordinary names
      {"SELECT key, type, user, values, list, map FROM filtering.partition WHERE timestamp = 1 AND json = 2 AND ttl = 3",
       "SELECT filtering.partition {timestamp=1, json=2, ttl=3}"},
      {"INSERT INTO users (role, password, exists) VALUES ('a', 'b', true)",
       "INSERT users {role='a', password='b', exists=true}"},
      {"SELECT * FROM t WHERE group = 1 GROUP BY group", "SELECT t {group=1}"},
      // reserved words are not
      {"SELECT * FROM table", "UNPARSEABLE SELECT"},
      {"SELECT * FROM t WHERE token = 1", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM ks.", "UNPARSEABLE SELECT"},
      {"SELECT * FROM .t", "UNPARSEABLE SELECT"},
      {"SELECT * FROM ks.t.u", "UNPARSEABLE SELECT ks.t"},
      {"SELECT * FROM \"\"", "UNPARSEABLE SELECT"},
      {"SELECT * FROM ?", "UNPARSEABLE SELECT"},
      // names that only differ by quoting are different targets
      {"SELECT * FROM \"T\"", "SELECT T"},
      {"SELECT * FROM T", "SELECT t"},
  };
  RUN(cases);
  // No keyspace written: the connection's current keyspace applies.
  CHECK(!analyze("SELECT * FROM t").statement.keyspace.has_value());
  CHECK(analyze("SELECT * FROM ks.t").statement.keyspace == std::optional<std::string>("ks"));
}

TEST(parser_comments_and_whitespace) {
  const Case cases[] = {
      {"  \t\r\n SELECT\n*\n\tFROM\r\n t \n WHERE\n k\n=\n'a'\n ; \n", "SELECT t {k='a'}"},
      {"SELECT/**/*/**/FROM/**/t/**/WHERE/**/k/**/=/**/1", "SELECT t {k=1}"},
      {"SELECT * FROM t -- trailing\n WHERE k = 1", "SELECT t {k=1}"},
      {"SELECT * FROM t // trailing\r WHERE k = 1", "SELECT t {k=1}"},
      {"-- leading\nSELECT * FROM t", "SELECT t"},
      {"/* multi\n line */ SELECT * FROM t /* x */;", "SELECT t"},
      {"SELECT * FROM t WHERE k=1AND c=2", "UNPARSEABLE SELECT t"}, // Cassandra accepts; refused here
      {"SELECT*FROM t WHERE k='a'AND c=2", "SELECT t {k='a', c=2}"},
      {"SELECT * FROM t WHERE k = 1 -- no newline", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t /* open", "UNPARSEABLE SELECT t"},
      // form feed, vertical tab, NUL and non-breaking space are not CQL whitespace
      {"SELECT * FROM t\f WHERE k = 1", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t\v", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t\xC2\xA0WHERE k = 1", "UNPARSEABLE SELECT"},
  };
  RUN(cases);
  CHECK(!analyze(std::string_view("SELECT * FROM t\0 WHERE k = 1", 28)).parseable);
}

// Attempts to make the analyzer see a different statement than Cassandra will run.
TEST(parser_hiding) {
  const Case cases[] = {
      // a second statement
      {"SELECT * FROM t WHERE k = 'a'; DROP TABLE t", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = 'a'; SELECT * FROM secret", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t;;SELECT * FROM u", "UNPARSEABLE SELECT t"},
      {"USE ks; SELECT * FROM t", "UNPARSEABLE USE ks"},
      {"DROP TABLE a; DROP TABLE b", "UNPARSEABLE DROP_TABLE a"},
      {"CREATE TABLE a (k int PRIMARY KEY); DROP KEYSPACE prod", "UNPARSEABLE CREATE_TABLE a"},
      {"TRUNCATE a b", "UNPARSEABLE TRUNCATE a"},
      // table names and keywords inside literals, comments and quoted names are inert
      {"SELECT * FROM t WHERE k = 'x'' FROM secret WHERE k = ''y'", "SELECT t {k='x' FROM secret WHERE k = 'y'}"},
      {"SELECT * FROM t WHERE k = $$a' FROM secret; --$$", "SELECT t {k='a' FROM secret; --'}"},
      {"SELECT 'FROM secret' FROM t", "SELECT t"},
      {"SELECT \"FROM secret\" FROM t", "SELECT t"},
      {"SELECT /* FROM secret */ * FROM t", "SELECT t"},
      {"SELECT * -- FROM secret\n FROM t", "SELECT t"},
      {"SELECT * FROM t /* WHERE k = 'acme' */", "SELECT t"},
      {"SELECT * FROM t -- WHERE k = 'acme'\n", "SELECT t"},
      {"SELECT * FROM t WHERE k = 'acme' /* ' OR k = 'evil */", "SELECT t {k='acme'}"},
      {"SELECT * FROM t WHERE k = '/*' AND c = '*/'", "SELECT t {k='/*', c='*/'}"},
      {"SELECT * FROM t WHERE k = '--' AND c = 1", "SELECT t {k='--', c=1}"},
      {"SELECT * FROM t WHERE k = 'a' /* /* nested */ AND c = 1 */", "UNPARSEABLE SELECT t"},
      // comment markers inside a comment or string do not open anything
      {"SELECT * FROM t -- /* \n WHERE k = 1 -- */\n", "SELECT t {k=1}"},
      {"SELECT * FROM t WHERE k = $$ $ $$ AND c = 1", "SELECT t {k=' $ ', c=1}"},
      {"SELECT * FROM t WHERE k = $$a$$$$b$$", "UNPARSEABLE SELECT t"},
      // quotes that do not close
      {"SELECT * FROM t WHERE k = 'acme", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = $$acme$", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM \"t", "UNPARSEABLE SELECT"},
      {"SELECT * FROM t WHERE k = 'a' AND \"c = 1", "UNPARSEABLE SELECT t"},
      // a backslash does not escape a quote in CQL
      {"SELECT * FROM t WHERE k = 'a\\' AND c = 'b'", "SELECT t {k='a\\', c='b'}"},
      {"SELECT * FROM t WHERE k = 'a\\'' OR k = ''b'", "SELECT t {k='a\\' OR k = 'b'}"},
      // FROM inside brackets of the select list is not the FROM
      {"SELECT f(a, 'FROM x') FROM t", "SELECT t"},
      {"SELECT (FROM secret) FROM t", "SELECT t"}, // Cassandra rejects this one anyway
      // a restriction must not be made to look like the key by a keyword trick
      {"SELECT * FROM t WHERE k = 'acme' OR k = 'evil'", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = 'acme' AND NOT k = 'acme'", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = 'acme' UNION SELECT * FROM secret", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t, secret WHERE k = 'acme'", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t JOIN secret", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t AS x WHERE k = 1", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM (SELECT * FROM secret)", "UNPARSEABLE SELECT"},
      {"SELECT * FROM t WHERE k IN (SELECT k FROM secret)", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = 'acme' AND", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k BETWEEN 'a' AND 'z'", "UNPARSEABLE SELECT t"}, // not in 5.0
      {"SELECT * FROM t WHERE k NOT IN ('a')", "UNPARSEABLE SELECT t"},        // not in 5.0
      // bind markers hidden in places that shift the positions of the real ones
      {"SELECT ?, :a, f(?), {?: ?}, [?], (int) ? FROM t WHERE k = ?", "SELECT t {k=?7} markers=8"},
      {"SELECT {'a': ?}, {x: :y} FROM t WHERE k = ?", "SELECT t {k=?2} markers=3"},
      {"SELECT * FROM t WHERE c IN (?, ?) AND m[?] = ? AND k = ? LIMIT ?", "SELECT t {c IN (?0,?1), m:element, k=?4} markers=6"},
      {"SELECT * FROM t WHERE k = '?' AND c = ':x' AND d = ?", "SELECT t {k='?', c=':x', d=?0} markers=1"},
      {"SELECT * FROM t /* ? */ WHERE k = ? -- ?\n", "SELECT t {k=?0} markers=1"},
      // a ':' after ')' in the select list could be a marker or a map entry: refused
      {"SELECT {(a) : b} FROM t WHERE k = ?", "UNPARSEABLE SELECT"},
      {"SELECT * FROM t WHERE k = {('x') : y()}", "UNPARSEABLE SELECT t"},
      // "expr(" is one token wherever it appears
      {"SELECT expr(a) FROM t", "UNPARSEABLE SELECT"},
  };
  RUN(cases);
}

TEST(parser_malformed) {
  const Case cases[] = {
      {"", "UNPARSEABLE UNKNOWN"},
      {" ", "UNPARSEABLE UNKNOWN"},
      {";", "UNPARSEABLE UNKNOWN"},
      {"-- only a comment\n", "UNPARSEABLE UNKNOWN"},
      {"SELEC * FROM users", "UNPARSEABLE UNKNOWN"},
      {"EXPLAIN SELECT * FROM t", "UNPARSEABLE UNKNOWN"},
      {"'SELECT * FROM t'", "UNPARSEABLE UNKNOWN"},
      {"(SELECT * FROM t)", "UNPARSEABLE UNKNOWN"},
      {"SELECT", "UNPARSEABLE SELECT"},
      {"SELECT *", "UNPARSEABLE SELECT"},
      {"SELECT * FROM", "UNPARSEABLE SELECT"},
      {"SELECT FROM t", "SELECT t"}, // Cassandra rejects; the analyzer only passes over selectors
      {"SELECT * FROM t WHERE", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k =", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = = 1", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = 1 2", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = abc", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k IN (1, 2", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k IN 1", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE (k = 1", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = 1)", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = f(", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = {1: 2, 3}", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = [1, 2}", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t LIMIT", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t LIMIT 'x'", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t ALLOW", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t ALLOW FILTERING LIMIT 1", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = 1 WHERE c = 2", "UNPARSEABLE SELECT t"},
      {"SELECT (a FROM t", "UNPARSEABLE SELECT"},
      {"SELECT a) FROM t", "UNPARSEABLE SELECT"},
      {"SELECT [a) FROM t", "UNPARSEABLE SELECT"},
      {"SELECT a = 1 FROM t", "UNPARSEABLE SELECT"},
      {"INSERT t (k) VALUES (1)", "UNPARSEABLE INSERT"},
      {"INSERT INTO t VALUES (1)", "UNPARSEABLE INSERT t"},
      {"INSERT INTO t (k) VALUES", "UNPARSEABLE INSERT t"},
      {"INSERT INTO t () VALUES ()", "UNPARSEABLE INSERT t"},
      {"UPDATE", "UNPARSEABLE UPDATE"},
      {"UPDATE t WHERE k = 1", "UNPARSEABLE UPDATE t"},
      {"UPDATE t SET WHERE k = 1", "UNPARSEABLE UPDATE t"},
      {"UPDATE t SET v = WHERE k = 1", "UNPARSEABLE UPDATE t"},
      {"UPDATE t SET v = w WHERE k = 1", "UNPARSEABLE UPDATE t"},
      {"DELETE t WHERE k = 1", "UNPARSEABLE DELETE"},
      {"DELETE FROM WHERE k = 1", "UNPARSEABLE DELETE"},
      {"BEGIN", "UNPARSEABLE BATCH[...]"},
      {"BEGIN BATCH", "UNPARSEABLE BATCH[...]"},
      {"APPLY BATCH", "UNPARSEABLE UNKNOWN"},
      {"USE", "UNPARSEABLE USE"},
      {"USE ks.t", "UNPARSEABLE USE ks"},
      {"USE 'ks'", "UNPARSEABLE USE"},
      {"CREATE", "UNPARSEABLE UNKNOWN"},
      {"CREATE TABLE", "UNPARSEABLE CREATE_TABLE"},
      {"DROP", "UNPARSEABLE UNKNOWN"},
      {"DROP TABLE IF t", "UNPARSEABLE DROP_TABLE"},
      {"SELECT * FROM t WHERE k = 1 @", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = 1 #comment", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = `a`", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = 1 & 2", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = 1abc", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = 0xZZ", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = 11111111-2222-3333-4444-5555555555556", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM t WHERE k = \xE2\x80\x98" "acme" "\xE2\x80\x99", "UNPARSEABLE SELECT t"}, // curly quotes
      {"SELECT * FROM t WHERE k\xC3\xA9 = 1", "UNPARSEABLE SELECT t"},
      {"SELECT * FROM \"\"\"t\"", "UNPARSEABLE SELECT"},
  };
  RUN(cases);
}

TEST(parser_ddl_and_dcl) {
  const Case cases[] = {
      {"CREATE KEYSPACE ks WITH replication = {'class': 'SimpleStrategy', 'replication_factor': 1}",
       "CREATE_KEYSPACE ks"},
      {"CREATE KEYSPACE IF NOT EXISTS \"Ks\" WITH replication = {'class': 'NetworkTopologyStrategy'} AND durable_writes = false;",
       "CREATE_KEYSPACE Ks"},
      {"ALTER KEYSPACE ks WITH durable_writes = true", "ALTER_KEYSPACE ks"},
      {"DROP KEYSPACE IF EXISTS ks", "DROP_KEYSPACE ks"},
      {"CREATE TABLE ks.t (k text, c int, v vector<float, 3>, m map<text, frozen<list<int>>>, PRIMARY KEY ((k), c)) "
       "WITH CLUSTERING ORDER BY (c DESC) AND comment = 'x; DROP TABLE y'",
       "CREATE_TABLE ks.t"},
      {"CREATE TABLE IF NOT EXISTS t (k int PRIMARY KEY)", "CREATE_TABLE t"},
      {"CREATE COLUMNFAMILY t (k int PRIMARY KEY)", "CREATE_TABLE t"},
      {"ALTER TABLE ks.t ADD v2 text", "ALTER_TABLE ks.t"},
      {"ALTER TABLE IF EXISTS t DROP v", "ALTER_TABLE t"},
      {"ALTER TABLE t WITH gc_grace_seconds = 0", "ALTER_TABLE t"},
      {"DROP TABLE ks.t;", "DROP_TABLE ks.t"},
      {"DROP COLUMNFAMILY IF EXISTS t", "DROP_TABLE t"},
      {"CREATE INDEX idx ON ks.t (v)", "CREATE_INDEX ks.t object=idx"},
      {"CREATE INDEX ON t (v)", "CREATE_INDEX t"},
      {"CREATE INDEX IF NOT EXISTS ON t (keys(m))", "CREATE_INDEX t"},
      {"CREATE CUSTOM INDEX idx ON t (v) USING 'StorageAttachedIndex' WITH OPTIONS = {'similarity_function': 'cosine'}",
       "CREATE_INDEX t object=idx"},
      {"DROP INDEX ks.idx", "DROP_INDEX ks object=idx"},
      {"DROP INDEX IF EXISTS idx", "DROP_INDEX object=idx"},
      {"CREATE MATERIALIZED VIEW ks.v AS SELECT * FROM ks.t WHERE k IS NOT NULL AND c IS NOT NULL PRIMARY KEY (c, k)",
       "CREATE_VIEW ks.t object=v"},
      {"CREATE MATERIALIZED VIEW IF NOT EXISTS v AS SELECT a, b FROM t WHERE a IS NOT NULL PRIMARY KEY (a) WITH comment = 'x'",
       "CREATE_VIEW t object=v"},
      {"ALTER MATERIALIZED VIEW ks.v WITH comment = 'y'", "ALTER_VIEW ks.v"},
      {"DROP MATERIALIZED VIEW IF EXISTS v", "DROP_VIEW v"},
      {"CREATE TYPE ks.addr (street text, zip int)", "CREATE_TYPE ks object=addr"},
      {"ALTER TYPE addr ADD country text", "ALTER_TYPE object=addr"},
      {"DROP TYPE IF EXISTS ks.addr", "DROP_TYPE ks object=addr"},
      {"CREATE OR REPLACE FUNCTION ks.f (a int) RETURNS NULL ON NULL INPUT RETURNS int LANGUAGE java AS $$return a; // ; DROP$$",
       "CREATE_FUNCTION ks object=f"},
      {"CREATE FUNCTION IF NOT EXISTS f (a int) CALLED ON NULL INPUT RETURNS int LANGUAGE java AS 'return a;'",
       "CREATE_FUNCTION object=f"},
      {"DROP FUNCTION ks.f (int)", "DROP_FUNCTION ks object=f"},
      {"CREATE AGGREGATE ks.agg (int) SFUNC f STYPE int INITCOND 0", "CREATE_AGGREGATE ks object=agg"},
      {"DROP AGGREGATE IF EXISTS agg", "DROP_AGGREGATE object=agg"},
      {"CREATE TRIGGER trg ON ks.t USING 'org.example.Trigger'", "CREATE_TRIGGER ks.t object=trg"},
      {"DROP TRIGGER IF EXISTS trg ON t", "DROP_TRIGGER t object=trg"},
      {"CREATE ROLE bob WITH PASSWORD = 'x' AND LOGIN = true", "CREATE_ROLE object=bob"},
      {"CREATE ROLE IF NOT EXISTS 'bob@example.com' WITH SUPERUSER = true", "CREATE_ROLE object=bob@example.com"},
      {"CREATE USER alice WITH PASSWORD 'x' SUPERUSER", "CREATE_ROLE object=alice"},
      {"ALTER ROLE bob WITH PASSWORD = 'y'", "ALTER_ROLE object=bob"},
      {"ALTER USER alice WITH PASSWORD 'y'", "ALTER_ROLE object=alice"},
      {"DROP ROLE IF EXISTS bob", "DROP_ROLE object=bob"},
      {"DROP USER alice", "DROP_ROLE object=alice"},
      {"GRANT SELECT ON ks.t TO bob", "GRANT ks.t"},
      {"GRANT SELECT, MODIFY ON TABLE t TO bob", "GRANT t"},
      {"GRANT ALL PERMISSIONS ON KEYSPACE ks TO bob", "GRANT ks"},
      {"GRANT ALL ON ALL KEYSPACES TO bob", "GRANT"},
      {"GRANT EXECUTE ON FUNCTION ks.f(int) TO bob", "GRANT"},
      {"GRANT admin TO bob", "GRANT"},
      {"REVOKE MODIFY ON ks.t FROM bob", "REVOKE ks.t"},
      {"REVOKE admin FROM bob", "REVOKE"},
      {"LIST ROLES", "LIST"},
      {"LIST ALL PERMISSIONS OF bob", "LIST"},
      {"LIST USERS;", "LIST"},
      {"DESCRIBE KEYSPACES", "DESCRIBE"},
      {"DESC TABLE ks.t", "DESCRIBE"},
      {"ADD IDENTITY 'spiffe://x' TO ROLE bob", "ADD_IDENTITY"},
      {"DROP IDENTITY 'spiffe://x'", "DROP_IDENTITY"},
      {"CREATE SOMETHING x", "UNPARSEABLE UNKNOWN"},
      {"ALTER SOMETHING x", "UNPARSEABLE UNKNOWN"},
      {"CREATE TABLE ks.t (k int PRIMARY KEY) WITH comment = 'unterminated", "UNPARSEABLE CREATE_TABLE ks.t"},
      {"CREATE MATERIALIZED VIEW v AS SELECT * WHERE k = 1", "UNPARSEABLE CREATE_VIEW"},
  };
  RUN(cases);
}

TEST(parser_limits) {
  // Statement length.
  Limits small;
  small.max_statement_bytes = 32;
  CHECK(analyze("SELECT * FROM t WHERE k = 1", small).parseable);
  const Analysis too_long = analyze("SELECT * FROM t WHERE k = 1 AND c = 2", small);
  CHECK(!too_long.parseable && too_long.statement.kind == StatementKind::Unknown);

  // Nesting depth, in every recursive construct.
  auto nested = [](const std::string& head, const std::string& open, const std::string& mid,
                   const std::string& close, int n, const std::string& tail) {
    std::string s = head;
    for (int i = 0; i < n; i++) {
      s += open;
    }
    s += mid;
    for (int i = 0; i < n; i++) {
      s += close;
    }
    return s + tail;
  };
  struct {
    const char *head, *open, *mid, *close, *tail;
  } shapes[] = {
      {"SELECT * FROM t WHERE k = ", "(", "1", ")", ""},                // tuples
      {"SELECT * FROM t WHERE k = ", "[", "1", "]", ""},                // lists
      {"SELECT * FROM t WHERE k = ", "{", "1", "}", ""},                // sets
      {"SELECT * FROM t WHERE k = ", "f(", "1", ")", ""},               // calls
      {"SELECT * FROM t WHERE k = ", "(int)", "1", "", ""},             // type hints
      {"SELECT * FROM t WHERE k = (", "map<int,", "int", ">", ") 1"},   // types
      {"SELECT * FROM t WHERE ", "(", "k = 1", ")", ""},                // relations
      {"SELECT ", "(", "a", ")", " FROM t"},                            // selectors
      {"SELECT ", "[", "a", "]", " FROM t"},
      {"UPDATE t SET v = ", "[", "1", "]", " WHERE k = 1"},
      {"INSERT INTO t (k) VALUES (", "{", "1", "}", ")"},
  };
  for (const auto& sh : shapes) {
    CHECK_MSG(analyze(nested(sh.head, sh.open, sh.mid, sh.close, 5, sh.tail)).parseable,
              sh.head << sh.open << " x5");
    for (int n : {100, 1000, 100000}) {
      const Analysis a = analyze(nested(sh.head, sh.open, sh.mid, sh.close, n, sh.tail));
      CHECK_MSG(!a.parseable, sh.head << sh.open << " x" << n);
    }
  }
  // Depth that is only opened, never closed.
  for (const char* open : {"(", "[", "{", "f(", "(int)", "-", "((((a,"}) {
    std::string s = "SELECT * FROM t WHERE k = ";
    for (int i = 0; i < 200000; i++) {
      s += open;
    }
    CHECK(!analyze(s).parseable);
  }

  // Too many bind markers.
  std::string many = "SELECT * FROM t WHERE k IN (?";
  for (int i = 1; i < 65535; i++) {
    many += ",?";
  }
  CHECK(analyze(many + ")").parseable);
  CHECK(analyze(many + ")").marker_count == 65535);
  CHECK(!analyze(many + ",?)").parseable);
}

// Parsing time must grow linearly with the input. Each shape is timed at two sizes a factor
// of eight apart; the ratio would be about 64 for quadratic behaviour.
TEST(parser_linear_time) {
  auto build = [](const char* head, const char* unit, size_t n, const char* tail) {
    std::string s = head;
    for (size_t i = 0; i < n; i++) {
      s += unit;
    }
    return s + tail;
  };
  struct {
    const char *name, *head, *unit, *tail;
  } shapes[] = {
      {"IN list", "SELECT * FROM t WHERE k IN (1", ",'abc'", ")"},
      {"AND chain", "SELECT * FROM t WHERE k = 1", " AND c = ?", ""},
      {"select list", "SELECT a", ", f(b, ?)", " FROM t"},
      {"batch", "BEGIN BATCH ", "INSERT INTO t (k) VALUES (1);", " APPLY BATCH"},
      {"arithmetic", "SELECT * FROM t WHERE k = 1", " + 1", ""},
      {"comments", "SELECT * FROM t", " /* x */ -- y\n", ""},
      {"open parens", "SELECT * FROM t WHERE k = ", "(", ""},
      {"type hints", "SELECT * FROM t WHERE k = ", "('x')", ""},
      {"quotes", "SELECT * FROM t WHERE k = '", "''", "'"},
      {"bad tail", "SELECT * FROM t WHERE k = 1", " ;", " x"},
      {"type soup", "SELECT * FROM t WHERE k = (a<", "b<c,", ""},
      {"dollar", "SELECT * FROM t WHERE k = $$", "$ ", ""},
      {"updates", "UPDATE t SET a = 1", ", b = b + 1", " WHERE k = 1"},
  };
  Limits limits;
  limits.max_statement_bytes = 64 << 20;
  limits.max_batch_statements = 1 << 30;
  for (const auto& sh : shapes) {
    auto time = [&](size_t n) {
      const std::string s = build(sh.head, sh.unit, n, sh.tail);
      double best = 1e9;
      for (int rep = 0; rep < 3; rep++) {
        const auto t0 = std::chrono::steady_clock::now();
        const Analysis a = analyze(s, limits);
        const auto t1 = std::chrono::steady_clock::now();
        (void)a;
        best = std::min(best, std::chrono::duration<double>(t1 - t0).count());
      }
      return best;
    };
    const double small = time(20000), large = time(160000);
    // Generous bound: 8x input, allow up to 24x time (noise, cache effects).
    CHECK_MSG(large < small * 24 + 0.01,
              sh.name << ": " << small * 1e3 << " ms for 20k units, " << large * 1e3 << " ms for 160k");
  }
}

TEST(lexer_tokens) {
  auto kinds = [](std::string_view src) {
    std::vector<Token> toks;
    tokenize(src, toks);
    std::string out;
    for (const Token& t : toks) {
      static const char* const names[] = {
          "End", "Error", "Word", "QName", "EmptyQName", "String", "Int", "Float", "Bool",
          "Duration", "Uuid", "Hex", "?", "(", ")", "[", "]", "{", "}", ",", ";", ".", "..", ":",
          "=", "<", "<=", ">", ">=", "!=", "+", "-", "*", "/", "%", "+=", "-=", "expr("};
      if (!out.empty()) {
        out += ' ';
      }
      out += names[static_cast<size_t>(t.kind)];
    }
    return out;
  };
  CHECK_EQ(kinds(""), "End");
  CHECK_EQ(kinds("a 1 -1 1.5 1. 1e5 1.5E-3 -2.5"), "Word Int Int Float Float Float Float Float End");
  CHECK_EQ(kinds("a-1"), "Word Int End");     // as in Cassandra: "a" then the integer -1
  CHECK_EQ(kinds("a - 1"), "Word - Int End");
  CHECK_EQ(kinds("a--1\n"), "Word End");      // a comment
  CHECK_EQ(kinds("1..2"), "Int .. Int End");
  CHECK_EQ(kinds("0x 0xAb 0X1f"), "Hex Hex Hex End");
  CHECK_EQ(kinds("1h 2mo3d 5ms 10us 1y2w -3h"), "Duration Duration Duration Duration Duration Duration End");
  CHECK_EQ(kinds("1\xC2\xB5s"), "Duration End");
  CHECK_EQ(kinds("1x"), "Error");
  CHECK_EQ(kinds("1h2"), "Error");
  CHECK_EQ(kinds("12345678-1234-1234-1234-123456789abc"), "Uuid End");
  CHECK_EQ(kinds("abcdef12-1234-1234-1234-123456789ABC"), "Uuid End");
  CHECK_EQ(kinds("abcdefg2-1234-1234-1234-123456789abc"), "Word Int Int Int Error");
  CHECK_EQ(kinds("true FALSE truex"), "Bool Bool Word End");
  CHECK_EQ(kinds("NaN -NaN Infinity -INFINITY -nanx"), "Word Float Word Float - Word End");
  CHECK_EQ(kinds("'a''b' $$c'd$$ ''"), "String String String End");
  CHECK_EQ(kinds("\"a\"\"b\" \"\" \"x\""), "QName EmptyQName QName End");
  CHECK_EQ(kinds("\"\"\"\""), "Error");
  CHECK_EQ(kinds("< <= > >= != = + += - -= * / % . , ; : ?"), "< <= > >= != = + += - -= * / % . , ; : ? End");
  CHECK_EQ(kinds("expr( expr (EXPR( exprx("), "expr( Word ( Word ( Word ( End");
  CHECK_EQ(kinds("a /* b */ c -- d\n e // f\r g"), "Word Word Word Word End");
  CHECK_EQ(kinds("a /* b"), "Word Error");
  CHECK_EQ(kinds("a -- b"), "Word Error");
  CHECK_EQ(kinds("a ! b"), "Word Error");
  CHECK_EQ(kinds("a $ b"), "Word Error");
  CHECK_EQ(kinds("a\tb\rc\nd"), "Word Word Word Word End");
  CHECK_EQ(kinds("a\x01"), "Word Error");
  CHECK_EQ(kinds("\xEF\xBB\xBFSELECT"), "Error"); // byte-order mark

  // Keywords are recognized in any case; reserved ones are not names.
  std::vector<Token> toks;
  tokenize("SeLeCt fRoM key Tables columnfamily foo", toks);
  CHECK(toks[0].kw == Kw::Select && isReserved(toks[0].kw));
  CHECK(toks[1].kw == Kw::From && isReserved(toks[1].kw));
  CHECK(toks[2].kw == Kw::Key && !isReserved(toks[2].kw));
  CHECK(toks[3].kw == Kw::Tables && !isReserved(toks[3].kw));
  CHECK(toks[4].kw == Kw::ColumnFamily && isReserved(toks[4].kw));
  CHECK(toks[5].kw == Kw::None);
  // Every reserved word of Cassandra 5.0 is refused as a table name.
  for (const char* w : {"add", "allow", "alter", "and", "apply", "asc", "authorize", "batch", "begin", "by",
                        "columnfamily", "create", "delete", "desc", "describe", "drop", "entries",
                        "execute", "from", "full", "grant", "if", "in", "index", "infinity", "insert",
                        "into", "is", "keyspace", "limit", "materialized", "modify", "nan",
                        "norecursive", "not", "null", "of", "on", "or", "order", "primary", "rename",
                        "revoke", "schema", "select", "set", "table", "to", "token", "truncate",
                        "unlogged", "update", "use", "using", "view", "where", "with"}) {
    CHECK_MSG(!analyze(std::string("SELECT * FROM ") + w).parseable, w);
    CHECK_MSG(analyze(std::string("SELECT * FROM \"") + w + "\"").parseable, w);
  }
  // And these, though keywords, are fine as names.
  for (const char* w : {"key", "keys", "type", "user", "users", "role", "roles", "list", "map", "values",
                        "json", "distinct", "count", "ttl", "writetime", "timestamp", "text", "int",
                        "uuid", "date", "time", "counter", "filtering", "partition", "per", "group",
                        "exists", "contains", "like", "all", "static", "frozen", "tuple", "function",
                        "aggregate", "trigger", "custom", "replace", "default", "unset", "vector", "ann",
                        "cast", "clustering", "compact", "storage", "permission", "password", "login"}) {
    CHECK_MSG(analyze(std::string("SELECT * FROM ") + w).parseable, w);
  }
}
