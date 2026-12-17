// Loads an Authorization from text: a small YAML subset shaped like PLAN.md §5.1 and like
// proto/cql_authz.proto. In Envoy the configuration arrives as that protobuf message; this
// loader exists for tests, tools and the benchmark, and has no dependency.
//
// Supported YAML: block maps and lists by indentation (spaces only), flow maps `{a: b}` and
// flow lists `[a, b]` (which may span lines, so a JSON document loads too), plain,
// single-quoted and double-quoted scalars, `#` comments. Not supported, and reported as
// errors: tabs for indentation, anchors and aliases, tags, block scalars (`|`, `>`),
// multiple documents, duplicate keys.
#pragma once

#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "cql_authz/policy.h"

namespace cql::authz {

// A parsed YAML value.
struct YamlNode {
  enum class Kind : uint8_t { Null, Scalar, Map, List };
  Kind kind = Kind::Null;
  int line = 0;
  std::string scalar;
  bool quoted = false; // the scalar was written in quotes
  std::vector<std::pair<std::string, YamlNode>> map;
  std::vector<YamlNode> list;

  const YamlNode* find(std::string_view key) const;
};
// False with `error` ("line N: ...") on anything outside the subset.
bool parseYaml(std::string_view text, YamlNode& out, std::string& error);

struct LoadResult {
  Authorization authorization;
  // Syntax errors, unknown or mistyped fields, and everything validate() reports.
  std::vector<std::string> errors;
  bool ok() const { return errors.empty(); }
};
// The document is either the authorization itself (`default_action`, `policies`) or a map
// with the single key `authorization`. Unknown keys are errors.
LoadResult loadAuthorization(std::string_view yaml);

} // namespace cql::authz
