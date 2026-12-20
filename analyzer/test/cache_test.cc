#include <atomic>
#include <string>
#include <thread>

#include "cql_analyzer/cache.h"
#include "test.h"

using namespace cql;
using namespace cql::analyzer;

TEST(cache_lru_bounds) {
  SharedLruCache<std::string> cache(/*max_entries=*/4, /*max_bytes=*/1 << 20, /*shards=*/1);
  auto put = [&](const std::string& k) { return cache.put(k, std::make_shared<const std::string>("v" + k), 10); };
  for (const char* k : {"a", "b", "c", "d"}) {
    CHECK(put(k));
  }
  CHECK(cache.stats().entries == 4);
  CHECK(cache.get("a") != nullptr); // a becomes most recently used
  CHECK(put("e"));                  // evicts b, the least recently used
  CHECK(cache.get("b") == nullptr);
  CHECK(cache.get("a") && *cache.get("a") == "va");
  CHECK(cache.get("c") && cache.get("d") && cache.get("e"));
  CHECK(cache.stats().entries == 4 && cache.stats().evictions == 1);
  // replacing keeps one entry and updates the value
  cache.put("a", std::make_shared<const std::string>("new"), 10);
  CHECK(cache.stats().entries == 4 && *cache.get("a") == "new");
  CHECK(cache.erase("a") && !cache.erase("a") && cache.get("a") == nullptr);
  cache.clear();
  CHECK(cache.stats().entries == 0 && cache.stats().bytes == 0);

  // byte budget
  SharedLruCache<std::string> small(1000, /*max_bytes=*/100, 1);
  CHECK(small.put("k1", std::make_shared<const std::string>("x"), 40));
  CHECK(small.put("k2", std::make_shared<const std::string>("x"), 40));
  CHECK(small.stats().entries == 2 && small.stats().bytes == 84);
  CHECK(small.put("k3", std::make_shared<const std::string>("x"), 40)); // 126 > 100: k1 goes
  CHECK(small.stats().entries == 2 && small.get("k1") == nullptr);
  CHECK(!small.put("big", std::make_shared<const std::string>("x"), 200)); // can never fit
  CHECK(small.get("big") == nullptr && small.stats().entries == 2);

  // an evicted value stays valid for whoever still holds it
  SharedLruCache<std::string> one(1, 1 << 20, 1);
  one.put("a", std::make_shared<const std::string>("alive"), 1);
  const std::shared_ptr<const std::string> held = one.get("a");
  one.put("b", std::make_shared<const std::string>("other"), 1);
  CHECK(one.get("a") == nullptr && *held == "alive");

  // keys are byte strings: embedded NULs and binary ids work
  SharedLruCache<std::string> bin(8, 1 << 20, 4);
  const std::string k1("\0\x01\x02", 3), k2("\0\x01\x03", 3);
  bin.put(k1, std::make_shared<const std::string>("1"), 1);
  bin.put(k2, std::make_shared<const std::string>("2"), 1);
  CHECK(*bin.get(k1) == "1" && *bin.get(k2) == "2" && bin.get(std::string_view("\0", 1)) == nullptr);
}

TEST(cache_statements) {
  StatementCacheConfig config;
  config.max_entries = 64;
  config.max_cached_statement_bytes = 64;
  StatementCache cache(config);
  const auto a = cache.analyze("SELECT * FROM t WHERE k = 'acme'");
  const auto b = cache.analyze("SELECT * FROM t WHERE k = 'acme'");
  CHECK(a && a->parseable && a == b); // the same object: parsed once
  CHECK(cache.stats().hits == 1 && cache.stats().misses == 1 && cache.stats().entries == 1);
  // different text, different entry, even if it only differs in case or spacing
  const auto c = cache.analyze("select * from t where k = 'acme'");
  CHECK(c != a && describe(*c) == describe(*a));
  // text is the whole key: a different literal is a different statement
  CHECK(describe(*cache.analyze("SELECT * FROM t WHERE k = 'evil'")) != describe(*a));
  // unparseable results are cached as such
  const auto bad1 = cache.analyze("SELECT * FROM t WHERE k = 'acme' OR 1 = 1");
  const auto bad2 = cache.analyze("SELECT * FROM t WHERE k = 'acme' OR 1 = 1");
  CHECK(!bad1->parseable && bad1 == bad2);
  // long statements are analyzed but not kept
  const std::string longer = "SELECT * FROM t WHERE k = '" + std::string(100, 'x') + "'";
  const size_t before = cache.stats().entries;
  const auto l1 = cache.analyze(longer), l2 = cache.analyze(longer);
  CHECK(l1->parseable && l1 != l2 && cache.stats().entries == before);
  // bounded however many distinct statements arrive
  for (int i = 0; i < 5000; i++) {
    cache.analyze("SELECT * FROM t WHERE k = " + std::to_string(i));
  }
  CHECK(cache.stats().entries <= 64);
  CHECK(cache.stats().evictions > 4000);
}

TEST(cache_prepared) {
  PreparedCacheConfig config;
  config.max_entries = 32;
  config.shards = 4;
  PreparedCache cache(config);
  auto make = [](const char* cql) {
    Prepared p;
    return makePreparedStatement(std::make_shared<const Analysis>(analyze(cql)), p);
  };
  const Buffer id1 = {0xde, 0xad, 0x00, 0x01}, id2 = {0xde, 0xad, 0x00, 0x02};
  CHECK(cache.get(id1) == nullptr); // unknown id: the proxy answers UNPREPARED
  cache.put(id1, make("SELECT * FROM a WHERE k = ?"));
  cache.put(id2, make("SELECT * FROM b WHERE k = ?"));
  CHECK(cache.get(id1)->analysis->statement.table == "a");
  CHECK(cache.get(id2)->analysis->statement.table == "b");
  // the same id prepared again (after a schema change) replaces the entry
  cache.put(id1, make("SELECT * FROM c WHERE k = ?"));
  CHECK(cache.get(id1)->analysis->statement.table == "c" && cache.stats().entries == 2);
  CHECK(cache.erase(id2) && cache.get(id2) == nullptr);
  for (int i = 0; i < 1000; i++) {
    const Buffer id = {static_cast<uint8_t>(i >> 8), static_cast<uint8_t>(i)};
    cache.put(id, make("SELECT * FROM t WHERE k = ?"));
  }
  CHECK(cache.stats().entries <= 32);
}

// Several threads hammering shared caches, as Envoy workers would. Run under ASan/UBSan by
// `make test-asan`; the assertions here are about results staying correct.
TEST(cache_threads) {
  StatementCacheConfig sc;
  sc.max_entries = 128;
  sc.shards = 8;
  StatementCache statements(sc);
  PreparedCacheConfig pc;
  pc.max_entries = 64;
  pc.shards = 8;
  PreparedCache prepared(pc);
  std::atomic<int> wrong{0};
  auto worker = [&](int seed) {
    for (int i = 0; i < 20000; i++) {
      const int n = (i * 7 + seed * 13) % 500;
      const std::string table = "t" + std::to_string(n);
      const auto a = statements.analyze("SELECT * FROM " + table + " WHERE k = " + std::to_string(n));
      if (!a->parseable || a->statement.table != table || a->statement.restrictions.size() != 1 ||
          a->statement.restrictions[0].operands[0].text != std::to_string(n)) {
        wrong++;
      }
      const Buffer id = {static_cast<uint8_t>(n >> 8), static_cast<uint8_t>(n)};
      if (auto p = prepared.get(id)) {
        if (p->analysis->statement.table != table) {
          wrong++;
        }
      } else {
        Prepared meta;
        prepared.put(id, makePreparedStatement(a, meta));
      }
      if (i % 1000 == 999) {
        prepared.erase(id);
      }
    }
  };
  std::vector<std::thread> threads;
  for (int t = 0; t < 8; t++) {
    threads.emplace_back(worker, t);
  }
  for (auto& t : threads) {
    t.join();
  }
  CHECK_EQ(wrong.load(), 0);
  CHECK(statements.stats().entries <= 128 && prepared.stats().entries <= 64);
  CHECK(statements.stats().hits + statements.stats().misses == 8u * 20000u);
}
