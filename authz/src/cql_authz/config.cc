#include "cql_authz/config.h"

#include <initializer_list>

namespace cql::authz {
namespace {

constexpr int kMaxDepth = 32;

class YamlParser {
public:
  explicit YamlParser(std::string_view text) : t_(text) {}

  bool run(YamlNode& out, std::string& error) {
    if (peekLine() && t_.substr(pos_, 3) == "---" && restIsBlank(pos_ + 3)) {
      consumeLine();
    }
    if (!parseBlockNode(0, out, 0)) {
      error = error_;
      return false;
    }
    if (peekLine()) {
      fail(indent_ > 0 ? "unexpected indentation" : "unexpected content after the document");
      error = error_;
      return false;
    }
    return true;
  }

private:
  bool atEnd() const { return pos_ >= t_.size(); }
  char cur() const { return atEnd() ? '\0' : t_[pos_]; }
  char at(size_t p) const { return p < t_.size() ? t_[p] : '\0'; }
  static bool isEol(char c) { return c == '\n' || c == '\r' || c == '\0'; }

  int lineOf(size_t pos) {
    if (pos < line_pos_) {
      line_pos_ = 0;
      line_ = 1;
    }
    for (; line_pos_ < pos && line_pos_ < t_.size(); line_pos_++) {
      if (t_[line_pos_] == '\n') {
        line_++;
      }
    }
    return line_;
  }

  bool fail(const std::string& what) {
    if (error_.empty()) {
      error_ = "line " + std::to_string(lineOf(pos_)) + ": " + what;
    }
    return false;
  }

  // True if only spaces and an optional comment remain on the line from `p`.
  bool restIsBlank(size_t p) const {
    while (at(p) == ' ') {
      p++;
    }
    return isEol(at(p)) || (at(p) == '#' && (p == 0 || t_[p - 1] == ' ' || t_[p - 1] == '\n'));
  }

  void consumeLine() {
    while (!atEnd() && t_[pos_] != '\n') {
      pos_++;
    }
    if (!atEnd()) {
      pos_++;
    }
    at_content_ = false;
  }

  // Positions pos_ on the first character of the next line that has content and sets
  // indent_. False at the end of the text (or on a tab, with the error set).
  bool peekLine() {
    if (at_content_) {
      return true;
    }
    while (!atEnd()) {
      size_t p = pos_;
      while (at(p) == ' ') {
        p++;
      }
      if (at(p) == '\t') {
        pos_ = p;
        return fail("tabs are not allowed for indentation");
      }
      if (isEol(at(p)) || at(p) == '#') {
        pos_ = p;
        consumeLine();
        continue;
      }
      indent_ = static_cast<int>(p - pos_);
      pos_ = p;
      at_content_ = true;
      return true;
    }
    return false;
  }

  bool isDash() const { return cur() == '-' && (at(pos_ + 1) == ' ' || isEol(at(pos_ + 1))); }

  bool parseQuoted(std::string& out) {
    const char quote = cur();
    pos_++;
    out.clear();
    for (;;) {
      if (atEnd() || t_[pos_] == '\n') {
        return fail("unterminated quoted string");
      }
      const char c = t_[pos_++];
      if (c == quote) {
        if (quote == '\'' && cur() == '\'') { // '' inside single quotes
          out.push_back('\'');
          pos_++;
          continue;
        }
        return true;
      }
      if (c == '\\' && quote == '"') {
        const char e = cur();
        pos_++;
        switch (e) {
        case '"':
        case '\\':
        case '/':
          out.push_back(e);
          break;
        case 'n':
          out.push_back('\n');
          break;
        case 't':
          out.push_back('\t');
          break;
        case '0':
          out.push_back('\0');
          break;
        default:
          return fail("unsupported escape sequence in a double-quoted string");
        }
        continue;
      }
      out.push_back(c);
    }
  }

  static void trim(std::string& s) {
    while (!s.empty() && s.back() == ' ') {
      s.pop_back();
    }
  }

  bool checkPlain(const std::string& s) {
    if (s.empty()) {
      return fail("expected a value");
    }
    switch (s[0]) {
    case '&':
    case '*':
    case '!':
    case '|':
    case '>':
    case '%':
    case '@':
    case '`':
    case '?':
      return fail(std::string("a plain value cannot start with '") + s[0] +
                  "' (anchors, aliases, tags and block scalars are not supported; quote the value)");
    default:
      return true;
    }
  }

  // A map key up to its ':'; leaves pos_ after the ':'.
  bool parseKey(std::string& key, bool flow) {
    if (cur() == '"' || cur() == '\'') {
      if (!parseQuoted(key)) {
        return false;
      }
      while (cur() == ' ') {
        pos_++;
      }
    } else {
      key.clear();
      for (;;) {
        const char c = cur();
        if (isEol(c) || (flow && (c == ',' || c == '}' || c == '{' || c == '[' || c == ']'))) {
          return fail("expected 'key: value'");
        }
        if (c == ':' && (flow || at(pos_ + 1) == ' ' || isEol(at(pos_ + 1)))) {
          break;
        }
        key.push_back(c);
        pos_++;
      }
      trim(key);
      if (!checkPlain(key)) {
        return false;
      }
    }
    if (cur() != ':') {
      return fail("expected ':' after the key");
    }
    pos_++;
    if (!flow && cur() != ' ' && !isEol(cur())) {
      return fail("expected a space after ':'");
    }
    return true;
  }

  // True if the rest of the line reads as `key: ...`.
  bool lineHasKey() {
    const size_t save = pos_;
    const std::string save_error = error_;
    std::string key;
    const bool ok = parseKey(key, false);
    pos_ = save;
    error_ = save_error;
    return ok;
  }

  bool endOfLine() {
    if (!restIsBlank(pos_)) {
      return fail("unexpected text after the value");
    }
    consumeLine();
    return true;
  }

  bool parseBlockScalar(YamlNode& out) {
    out.kind = YamlNode::Kind::Scalar;
    out.line = lineOf(pos_);
    if (cur() == '"' || cur() == '\'') {
      out.quoted = true;
      return parseQuoted(out.scalar) && endOfLine();
    }
    while (!isEol(cur()) && !(cur() == '#' && pos_ > 0 && t_[pos_ - 1] == ' ')) {
      out.scalar.push_back(cur());
      pos_++;
    }
    trim(out.scalar);
    consumeLine();
    return checkPlain(out.scalar);
  }

  void skipFlowSpace() {
    for (;;) {
      const char c = cur();
      if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
        pos_++;
      } else if (c == '#' && (pos_ == 0 || t_[pos_ - 1] == ' ' || t_[pos_ - 1] == '\n')) {
        while (!atEnd() && t_[pos_] != '\n') {
          pos_++;
        }
      } else {
        return;
      }
    }
  }

  bool parseFlow(YamlNode& out, int depth) {
    if (depth > kMaxDepth) {
      return fail("nesting too deep");
    }
    skipFlowSpace();
    out.line = lineOf(pos_);
    const char c = cur();
    if (c == '{') {
      out.kind = YamlNode::Kind::Map;
      pos_++;
      for (;;) {
        skipFlowSpace();
        if (cur() == '}') {
          pos_++;
          return true;
        }
        std::string key;
        YamlNode value;
        if (!parseKey(key, true) || !parseFlow(value, depth + 1)) {
          return false;
        }
        if (out.find(key) != nullptr) {
          return fail("duplicate key '" + key + "'");
        }
        out.map.emplace_back(std::move(key), std::move(value));
        skipFlowSpace();
        if (cur() == ',') {
          pos_++;
        } else if (cur() != '}') {
          return fail("expected ',' or '}'");
        }
      }
    }
    if (c == '[') {
      out.kind = YamlNode::Kind::List;
      pos_++;
      for (;;) {
        skipFlowSpace();
        if (cur() == ']') {
          pos_++;
          return true;
        }
        YamlNode value;
        if (!parseFlow(value, depth + 1)) {
          return false;
        }
        out.list.push_back(std::move(value));
        skipFlowSpace();
        if (cur() == ',') {
          pos_++;
        } else if (cur() != ']') {
          return fail("expected ',' or ']'");
        }
      }
    }
    out.kind = YamlNode::Kind::Scalar;
    if (c == '"' || c == '\'') {
      out.quoted = true;
      return parseQuoted(out.scalar);
    }
    while (!isEol(cur()) && cur() != ',' && cur() != '}' && cur() != ']' &&
           !(cur() == '#' && pos_ > 0 && t_[pos_ - 1] == ' ')) {
      out.scalar.push_back(cur());
      pos_++;
    }
    trim(out.scalar);
    return checkPlain(out.scalar);
  }

  bool parseBlockNode(int min_indent, YamlNode& out, int depth) {
    if (depth > kMaxDepth) {
      return fail("nesting too deep");
    }
    if (!peekLine()) {
      return error_.empty(); // nothing there: null
    }
    if (indent_ < min_indent) {
      return true; // null
    }
    if (isDash()) {
      return parseList(indent_, out, depth);
    }
    if (cur() == '{' || cur() == '[') {
      at_content_ = false;
      return parseFlow(out, depth) && endOfLine();
    }
    return parseMap(indent_, out, false, depth);
  }

  bool parseMap(int indent, YamlNode& out, bool first_inline, int depth) {
    out.kind = YamlNode::Kind::Map;
    out.line = lineOf(pos_);
    for (bool first = true;; first = false) {
      if (!(first && first_inline)) {
        if (!peekLine()) {
          return error_.empty();
        }
        if (indent_ < indent || (indent_ == indent && isDash())) {
          return true;
        }
        if (indent_ > indent) {
          return fail("unexpected indentation");
        }
      }
      at_content_ = false;
      std::string key;
      if (!parseKey(key, false)) {
        return false;
      }
      if (out.find(key) != nullptr) {
        return fail("duplicate key '" + key + "'");
      }
      while (cur() == ' ') {
        pos_++;
      }
      YamlNode value;
      value.line = lineOf(pos_);
      if (restIsBlank(pos_)) {
        consumeLine();
        // The value is a deeper block, or a list written at the key's own indentation.
        if (peekLine() && indent_ == indent && isDash()) {
          if (!parseList(indent, value, depth + 1)) {
            return false;
          }
        } else if (!error_.empty() || !parseBlockNode(indent + 1, value, depth + 1)) {
          return false;
        }
      } else if (cur() == '{' || cur() == '[') {
        if (!parseFlow(value, depth + 1) || !endOfLine()) {
          return false;
        }
      } else if (!parseBlockScalar(value)) {
        return false;
      }
      out.map.emplace_back(std::move(key), std::move(value));
    }
  }

  bool parseList(int indent, YamlNode& out, int depth) {
    out.kind = YamlNode::Kind::List;
    out.line = lineOf(pos_);
    for (;;) {
      if (!peekLine()) {
        return error_.empty();
      }
      if (indent_ < indent || (indent_ == indent && !isDash())) {
        return true;
      }
      if (indent_ > indent) {
        return fail("unexpected indentation");
      }
      at_content_ = false;
      const size_t dash = pos_++;
      while (cur() == ' ') {
        pos_++;
      }
      YamlNode item;
      item.line = lineOf(pos_);
      if (restIsBlank(pos_)) {
        consumeLine();
        if (!parseBlockNode(indent + 1, item, depth + 1)) {
          return false;
        }
      } else if (cur() == '{' || cur() == '[') {
        if (!parseFlow(item, depth + 1) || !endOfLine()) {
          return false;
        }
      } else if (isDash()) {
        return fail("a list directly inside a list item is not supported");
      } else if (lineHasKey()) {
        // `- key: value`: a map whose keys are aligned with the first one.
        const int column = indent + static_cast<int>(pos_ - dash);
        if (!parseMap(column, item, true, depth + 1)) {
          return false;
        }
      } else if (!parseBlockScalar(item)) {
        return false;
      }
      out.list.push_back(std::move(item));
    }
  }

  std::string_view t_;
  size_t pos_ = 0;
  bool at_content_ = false;
  int indent_ = 0;
  size_t line_pos_ = 0;
  int line_ = 1;
  std::string error_;
};

// ---- tree -> Authorization ----

class Loader {
public:
  explicit Loader(LoadResult& out) : out_(out) {}

  void document(const YamlNode& root) {
    const YamlNode* node = &root;
    if (root.kind == YamlNode::Kind::Null) {
      return; // an empty document: the defaults, which constrain nobody
    }
    if (root.kind == YamlNode::Kind::Map && root.find("authorization") != nullptr) {
      if (!keys(root, "", {"authorization"})) {
        return;
      }
      node = root.find("authorization");
    }
    if (!isMap(*node, "authorization") || !keys(*node, "", {"default_action", "policies"})) {
      return;
    }
    if (const YamlNode* a = node->find("default_action")) {
      std::string s;
      if (scalar(*a, "default_action", s)) {
        if (s == "ALLOW") {
          out_.authorization.default_action = Action::Allow;
        } else if (s == "DENY") {
          out_.authorization.default_action = Action::Deny;
        } else {
          error(*a, "default_action", "must be ALLOW or DENY");
        }
      }
    }
    if (const YamlNode* p = node->find("policies"); p != nullptr && p->kind != YamlNode::Kind::Null) {
      if (!isMap(*p, "policies")) {
        return;
      }
      for (const auto& [name, policy] : p->map) {
        out_.authorization.policies[name] = this->policy(policy, "policies." + name);
      }
    }
  }

private:
  void error(const YamlNode& n, const std::string& path, const std::string& what) {
    out_.errors.push_back(path + " (line " + std::to_string(n.line) + "): " + what);
  }
  bool isMap(const YamlNode& n, const std::string& path) {
    if (n.kind != YamlNode::Kind::Map) {
      error(n, path, "must be a map");
      return false;
    }
    return true;
  }
  bool isList(const YamlNode& n, const std::string& path) {
    if (n.kind != YamlNode::Kind::List) {
      error(n, path, "must be a list");
      return false;
    }
    return true;
  }
  bool keys(const YamlNode& n, const std::string& path, std::initializer_list<std::string_view> allowed) {
    bool ok = true;
    for (const auto& [key, value] : n.map) {
      bool known = false;
      for (const std::string_view a : allowed) {
        known = known || key == a;
      }
      if (!known) {
        error(value, path.empty() ? key : path + "." + key, "unknown field");
        ok = false;
      }
    }
    return ok;
  }
  bool scalar(const YamlNode& n, const std::string& path, std::string& out) {
    if (n.kind != YamlNode::Kind::Scalar) {
      error(n, path, "must be a string");
      return false;
    }
    out = n.scalar;
    return true;
  }
  bool boolean(const YamlNode& n, const std::string& path, bool& out) {
    if (n.kind != YamlNode::Kind::Scalar || n.quoted || (n.scalar != "true" && n.scalar != "false")) {
      error(n, path, "must be true or false");
      return false;
    }
    out = n.scalar == "true";
    return true;
  }

  bool matcher(const YamlNode& n, const std::string& path, StringMatcher& out) {
    if (!isMap(n, path) || !keys(n, path, {"exact", "prefix", "any"})) {
      return false;
    }
    if (n.map.size() != 1) {
      error(n, path, "set exactly one of exact, prefix, any");
      return false;
    }
    const auto& [key, value] = n.map[0];
    if (key == "any") {
      bool b = false;
      if (!boolean(value, path + ".any", b)) {
        return false;
      }
      if (!b) {
        error(value, path + ".any", "must be true when present");
        return false;
      }
      out = StringMatcher::any();
      return true;
    }
    out.kind = key == "exact" ? StringMatcher::Kind::Exact : StringMatcher::Kind::Prefix;
    return scalar(value, path + "." + key, out.value);
  }

  Principal principal(const YamlNode& n, const std::string& path) {
    Principal out;
    if (!isMap(n, path) || !keys(n, path, {"cql_role", "authenticated"})) {
      return out;
    }
    if (const YamlNode* r = n.find("cql_role")) {
      StringMatcher m;
      if (matcher(*r, path + ".cql_role", m)) {
        out.cql_role = std::move(m);
      }
    }
    if (const YamlNode* a = n.find("authenticated")) {
      const std::string apath = path + ".authenticated";
      if (isMap(*a, apath) && keys(*a, apath, {"principal_name"})) {
        const YamlNode* name = a->find("principal_name");
        StringMatcher m;
        if (name == nullptr) {
          error(*a, apath, "principal_name is required");
        } else if (matcher(*name, apath + ".principal_name", m)) {
          out.authenticated = AuthenticatedPrincipal{std::move(m)};
        }
      }
    }
    return out;
  }

  Constraint constraint(const YamlNode& n, const std::string& path) {
    Constraint out;
    if (!isMap(n, path) ||
        !keys(n, path, {"keyspace", "table", "operations", "partition_key", "require_partition_key"})) {
      return out;
    }
    if (const YamlNode* k = n.find("keyspace")) {
      scalar(*k, path + ".keyspace", out.keyspace);
    }
    if (const YamlNode* t = n.find("table")) {
      scalar(*t, path + ".table", out.table);
    }
    if (const YamlNode* ops = n.find("operations"); ops != nullptr && isList(*ops, path + ".operations")) {
      for (const YamlNode& op : ops->list) {
        std::string name;
        if (!scalar(op, path + ".operations", name)) {
          continue;
        }
        if (const auto parsed = operationFromName(name)) {
          out.operations.push_back(*parsed);
        } else {
          error(op, path + ".operations",
                "unknown operation '" + name +
                    "' (SELECT, INSERT, UPDATE, DELETE, TRUNCATE, DDL, DCL, DESCRIBE, ALL, NONE)");
        }
      }
    }
    if (const YamlNode* pk = n.find("partition_key"); pk != nullptr && isMap(*pk, path + ".partition_key")) {
      for (const auto& [column, values] : pk->map) {
        const std::string cpath = path + ".partition_key." + column;
        ValueMatcher m;
        if (!isMap(values, cpath) || !keys(values, cpath, {"exact", "any_of"})) {
          continue;
        }
        if (const YamlNode* e = values.find("exact")) {
          std::string v;
          if (scalar(*e, cpath + ".exact", v)) {
            m.exact = std::move(v);
          }
        }
        if (const YamlNode* list = values.find("any_of"); list != nullptr && isList(*list, cpath + ".any_of")) {
          for (const YamlNode& item : list->list) {
            std::string v;
            if (scalar(item, cpath + ".any_of", v)) {
              m.any_of.push_back(std::move(v));
            }
          }
        }
        out.partition_key[column] = std::move(m);
      }
    }
    if (const YamlNode* r = n.find("require_partition_key")) {
      boolean(*r, path + ".require_partition_key", out.require_partition_key);
    }
    return out;
  }

  Policy policy(const YamlNode& n, const std::string& path) {
    Policy out;
    if (!isMap(n, path) || !keys(n, path, {"principals", "constraints"})) {
      return out;
    }
    if (const YamlNode* p = n.find("principals"); p != nullptr && isList(*p, path + ".principals")) {
      for (size_t i = 0; i < p->list.size(); i++) {
        out.principals.push_back(principal(p->list[i], path + ".principals[" + std::to_string(i) + "]"));
      }
    }
    if (const YamlNode* c = n.find("constraints"); c != nullptr && isList(*c, path + ".constraints")) {
      for (size_t i = 0; i < c->list.size(); i++) {
        out.constraints.push_back(constraint(c->list[i], path + ".constraints[" + std::to_string(i) + "]"));
      }
    }
    return out;
  }

  LoadResult& out_;
};

} // namespace

const YamlNode* YamlNode::find(std::string_view key) const {
  for (const auto& [k, v] : map) {
    if (k == key) {
      return &v;
    }
  }
  return nullptr;
}

bool parseYaml(std::string_view text, YamlNode& out, std::string& error) {
  out = YamlNode{};
  return YamlParser(text).run(out, error);
}

LoadResult loadAuthorization(std::string_view yaml) {
  LoadResult result;
  YamlNode root;
  std::string error;
  if (!parseYaml(yaml, root, error)) {
    result.errors.push_back(error);
    return result;
  }
  Loader(result).document(root);
  if (result.errors.empty()) {
    result.errors = validate(result.authorization);
  }
  return result;
}

} // namespace cql::authz
