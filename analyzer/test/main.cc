#include <cstdlib>
#include <cstring>

#include "test.h"

std::string g_fixtures_dir;

// usage: analyzer_test [fixtures-dir] [name-substring]
int main(int argc, char** argv) {
  if (argc > 1) {
    g_fixtures_dir = argv[1];
  } else if (const char* e = std::getenv("CQL_FIXTURES_DIR")) {
    g_fixtures_dir = e;
  }
  const char* filter = argc > 2 ? argv[2] : nullptr;
  int ran = 0, failed = 0;
  for (const auto& c : testing::cases()) {
    if (filter && !std::strstr(c.name, filter)) {
      continue;
    }
    const int before = testing::failures();
    c.fn();
    ran++;
    const bool ok = testing::failures() == before;
    failed += ok ? 0 : 1;
    std::printf("[%s] %s\n", ok ? " OK " : "FAIL", c.name);
  }
  std::printf("%d tests, %d failed\n", ran, failed);
  return failed == 0 ? 0 : 1;
}
