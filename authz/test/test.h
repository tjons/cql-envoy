// Minimal test harness (no third-party test framework is assumed to be installed).
#pragma once

#include <cstdio>
#include <functional>
#include <sstream>
#include <string>
#include <vector>

namespace testing {

struct Case {
  const char* name;
  std::function<void()> fn;
};
inline std::vector<Case>& cases() {
  static std::vector<Case> c;
  return c;
}
inline int& failures() {
  static int f = 0;
  return f;
}
struct Registrar {
  Registrar(const char* name, std::function<void()> fn) { cases().push_back({name, std::move(fn)}); }
};
inline void fail(const char* file, int line, const std::string& msg) {
  failures()++;
  std::fprintf(stderr, "  FAIL %s:%d: %s\n", file, line, msg.c_str());
}

} // namespace testing

#define TEST(name)                                                                      \
  static void test_##name();                                                            \
  static ::testing::Registrar registrar_##name(#name, test_##name);                     \
  static void test_##name()

#define CHECK(cond)                                                                     \
  do {                                                                                  \
    if (!(cond)) {                                                                      \
      ::testing::fail(__FILE__, __LINE__, "CHECK(" #cond ")");                          \
    }                                                                                   \
  } while (0)

#define CHECK_MSG(cond, msg)                                                            \
  do {                                                                                  \
    if (!(cond)) {                                                                      \
      std::ostringstream os_;                                                           \
      os_ << "CHECK(" #cond "): " << msg;                                               \
      ::testing::fail(__FILE__, __LINE__, os_.str());                                   \
    }                                                                                   \
  } while (0)

#define CHECK_EQ(a, b)                                                                  \
  do {                                                                                  \
    const auto va_ = (a);                                                               \
    const auto vb_ = (b);                                                               \
    if (!(va_ == vb_)) {                                                                \
      std::ostringstream os_;                                                           \
      os_ << "CHECK_EQ(" #a ", " #b "): " << va_ << " vs " << vb_;                      \
      ::testing::fail(__FILE__, __LINE__, os_.str());                                   \
    }                                                                                   \
  } while (0)

// Set by main() from argv[1] or $CQL_FIXTURES_DIR.
extern std::string g_fixtures_dir;
