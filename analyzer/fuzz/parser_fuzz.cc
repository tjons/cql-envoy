// libFuzzer harness for the CQL statement analyzer and the typed value parsers.
//
// Input layout: if the first byte is 0x01 the input exercises the value parsers (byte 1:
// column type, byte 2: literal kind, rest: the text / bound bytes). If it is 0x02 the rest is
// the document of an INSERT ... JSON. Any other input is a statement, taken whole, so the
// corpus is plain CQL text; the document of a literal INSERT ... JSON in it is checked like
// a 0x02 input.
//
// Properties checked (abort on violation), besides the sanitizers and libFuzzer's timeout:
//   1. Analysis is deterministic, and the cache returns the same result as a direct call.
//   2. A parseable result is internally consistent: targets known, DML has a table, marker
//      positions are below marker_count and increase in order of appearance, the shape of
//      every restriction matches its kind.
//   3. An unparseable result carries nothing but kind and target.
//   4. Appending ";" or surrounding with whitespace and comments does not change the result;
//      appending a second statement makes it unparseable.
//   5. Tighter limits only ever turn a result into "unparseable", never into another one.
//   6. Partition-key resolution never succeeds on an unparseable statement, and everything
//      it returns can be evaluated without faults.
//   7. Values: a canonical value decoded again from its own bytes is itself.
//   8. JSON documents: parsing is deterministic; an accepted document has no two members
//      for one column, stays the same under trailing white space and tighter limits, and is
//      refused with anything else appended or with one more member that can name an
//      existing column. A key is only ever reported from an accepted document, for members
//      that are present and not null, and it is the same whether the document is given
//      alone, as a literal in the statement or as a bound value.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>

#include "cql_analyzer/analysis.h"
#include "cql_analyzer/cache.h"
#include "cql_analyzer/partition_key.h"
#include "cql_analyzer/values.h"

using namespace cql;
using namespace cql::analyzer;

namespace {

[[noreturn]] void die(const char* what, std::string_view input) {
  std::fprintf(stderr, "PROPERTY VIOLATED: %s\ninput: %.*s\n", what, static_cast<int>(input.size()),
               input.data());
  std::abort();
}

void checkParseable(const Analysis& a, std::string_view text) {
  if (a.error.size() != 0) {
    die("parseable result with an error text", text);
  }
  if (a.isBatch() != (a.statement.kind == StatementKind::Batch) ||
      a.statement_count != a.children.size() || (!a.isBatch() && !a.children.empty()) ||
      !a.batch_targets_complete) {
    die("batch bookkeeping", text);
  }
  int64_t last_marker = -1;
  bool conditional = false;
  for (const Statement& s : a) {
    if (!s.target_known || s.kind == StatementKind::Unknown) {
      die("parseable statement without a target", text);
    }
    if ((isDml(s.kind) || s.kind == StatementKind::Truncate) && s.table.empty()) {
      die("DML without a table", text);
    }
    if (a.isBatch() && s.kind != StatementKind::Insert && s.kind != StatementKind::Update &&
        s.kind != StatementKind::Delete) {
      die("batch child that is not a modification", text);
    }
    conditional = conditional || s.conditional;
    if (s.json_value.has_value() != (s.json && s.kind == StatementKind::Insert)) {
      die("json_value without INSERT JSON", text);
    }
    if (s.json_value && s.json_value->is_marker) {
      last_marker = s.json_value->marker_index;
    }
    for (const Restriction& r : s.restrictions) {
      const bool shape = (r.kind == RestrictionKind::Eq && r.operands.size() == 1) ||
                         r.kind == RestrictionKind::In ||
                         (r.kind == RestrictionKind::InMarker && r.operands.size() == 1 &&
                          r.operands[0].is_marker) ||
                         (r.kind == RestrictionKind::Other && r.operands.empty() &&
                          r.other != OtherReason::None);
      if (!shape || ((r.kind != RestrictionKind::Other) != (r.other == OtherReason::None))) {
        die("restriction shape", text);
      }
      for (const Operand& op : r.operands) {
        if (!op.is_marker) {
          continue;
        }
        if (op.marker_index >= a.marker_count || op.marker_index <= last_marker) {
          die("marker positions", text);
        }
        last_marker = op.marker_index;
      }
    }
  }
  if (conditional != a.conditional) {
    die("conditional flag", text);
  }
}

void checkUnparseable(const Analysis& a, std::string_view text) {
  if (a.error.empty() || a.marker_count != 0 || a.conditional || a.batch_targets_complete ||
      a.statement_count != a.children.size()) {
    die("unparseable result keeps more than the target", text);
  }
  auto bare = [&](const Statement& s) {
    if (!s.restrictions.empty() || s.json_value || s.allow_filtering || s.uses_token || s.conditional ||
        s.json || s.distinct || s.custom_index_expression) {
      die("unparseable statement keeps restrictions or flags", text);
    }
    if (!s.target_known && (s.keyspace || !s.table.empty() || !s.object.empty())) {
      die("unparseable statement keeps an unreliable target", text);
    }
  };
  bare(a.statement);
  for (const Statement& s : a.children) {
    bare(s);
    if (!s.target_known) {
      die("unparseable batch lists a child without target", text);
    }
  }
}

// A JSON string literal for `s` (which is valid UTF-8, having come out of the parser).
std::string jsonString(std::string_view s) {
  static const char digits[] = "0123456789abcdef";
  std::string out = "\"";
  for (char c : s) {
    if (c == '"' || c == '\\') {
      out += '\\';
      out += c;
    } else if (static_cast<uint8_t>(c) < 0x20) {
      out += "\\u00";
      out += digits[static_cast<uint8_t>(c) >> 4];
      out += digits[static_cast<uint8_t>(c) & 0xF];
    } else {
      out += c;
    }
  }
  return out + "\"";
}

bool sameKeys(const KeyValues& a, const KeyValues& b) {
  return a.ok == b.ok && (!a.ok || a.columns == b.columns);
}

void fuzzJson(std::string_view text) {
  const JsonDocument doc = parseJsonDocument(text);
  const JsonDocument again = parseJsonDocument(text);
  if (doc.ok != again.ok || doc.error != again.error || doc.members.size() != again.members.size()) {
    die("JSON parsing is not deterministic", text);
  }
  if (!doc.ok && (doc.error.empty() || !doc.members.empty())) {
    die("refused JSON document keeps members", text);
  }
  if (doc.ok && !doc.error.empty()) {
    die("accepted JSON document with an error", text);
  }
  for (size_t i = 0; i < doc.members.size(); i++) {
    const JsonMember& m = doc.members[i];
    if (m.column != again.members[i].column || m.kind != again.members[i].kind || m.text != again.members[i].text) {
      die("JSON parsing is not deterministic", text);
    }
    if (doc.find(m.column) != &m) {
      die("two JSON members for one column", text);
    }
    if (!m.text.empty() && m.kind != JsonKind::String && m.kind != JsonKind::Integer) {
      die("JSON member text of a value that has none", text);
    }
  }
  const std::string s(text);
  if (doc.ok) {
    if (parseJsonDocument(s + " \n\t\r").members.size() != doc.members.size() ||
        !parseJsonDocument(" " + s).ok) {
      die("JSON result depends on surrounding white space", text);
    }
    if (parseJsonDocument(s + "x").ok || parseJsonDocument(s + "{}").ok || parseJsonDocument(s + ",").ok ||
        parseJsonDocument(s + "}").ok) {
      die("text after a JSON document accepted", text);
    }
    // One more member that can name an existing column, in four spellings.
    const size_t open = s.find('{');
    for (size_t i = 0; i < doc.members.size() && i < 4; i++) {
      const std::string& column = doc.members[i].column;
      std::string upper = column;
      for (char& c : upper) {
        c = (c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c;
      }
      for (const std::string& name : {jsonString(column), jsonString("\"" + column + "\""), jsonString(upper),
                                      jsonString("\"\"" + column + "\"\"")}) {
        const std::string twice = s.substr(0, open + 1) + name + ":null," + s.substr(open + 1);
        // Each spelling folds to the name the existing member folds to.
        if (parseJsonDocument(twice).ok) {
          die("a second member for an existing column accepted", text);
        }
      }
    }
  }
  JsonLimits tight;
  tight.max_depth = 1;
  tight.max_members = 2;
  tight.max_document_bytes = 256;
  const JsonDocument t = parseJsonDocument(text, tight);
  if (t.ok && (!doc.ok || t.members.size() != doc.members.size())) {
    die("tighter limits changed an accepted JSON document", text);
  }

  // Key columns: the first members of the document, and one that may be missing.
  std::vector<KeyColumn> pk;
  for (const JsonMember& m : doc.members) {
    if (pk.size() < 3) {
      pk.push_back({m.column, static_cast<ValueType>(1 + (m.column.size() + m.text.size() + pk.size()) % 14)});
    }
  }
  if (text.size() % 4 == 0) {
    pk.push_back({"k", ValueType::Text});
  }
  const KeyRestriction kr = restrictJsonPartitionKey(text, pk);
  const KeyValues kv = evaluateJsonPartitionKey(text, pk);
  if (kr.restricted && (!doc.ok || kr.components.size() != pk.size() || kr.json_document)) {
    die("JSON key from a refused document", text);
  }
  if (kv.ok && (!kr.restricted || kv.columns.size() != pk.size())) {
    die("JSON key values without a restricted key", text);
  }
  if (kv.ok) {
    for (size_t i = 0; i < pk.size(); i++) {
      const JsonMember* m = doc.find(pk[i].name);
      if (m == nullptr || m->kind == JsonKind::Null || m->kind == JsonKind::Array || m->kind == JsonKind::Object ||
          m->kind == JsonKind::Number || kv.columns[i].size() != 1) {
        die("JSON key value from a member that cannot be one", text);
      }
      // What a text column holds is the member's string, byte for byte.
      if (pk[i].type == ValueType::Text && (m->kind != JsonKind::String || kv.columns[i][0].bytes != m->text)) {
        die("JSON text key differs from the member", text);
      }
    }
  }
  // The same document bound to a marker, and written into the statement.
  const Analysis marker = analyze("INSERT INTO t JSON ?");
  const std::vector<Value> values = {Value::of(asBytes(text))};
  const KeyRestriction mr = restrictPartitionKey(marker.statement, pk);
  if (!sameKeys(evaluatePartitionKey(mr, BoundValues{values, {}}), kv)) {
    die("bound JSON document gives another key", text);
  }
  std::string cql = "INSERT INTO t JSON '";
  for (char c : text) {
    cql += c;
    if (c == '\'') {
      cql += c;
    }
  }
  const Analysis literal = analyze(cql + "'");
  if (literal.parseable) {
    if (!literal.statement.json_value || literal.statement.json_value->text != text) {
      die("JSON literal does not come back as written", text);
    }
    if (!sameKeys(evaluatePartitionKey(restrictPartitionKey(literal.statement, pk), BoundValues{}), kv)) {
      die("literal JSON document gives another key", text);
    }
  } else if (kv.ok) {
    die("unparseable statement around a JSON document that has a key", text);
  }
}

void fuzzStatement(std::string_view text) {
  const Analysis a = analyze(text);
  const std::string d = describe(a);
  if (describe(analyze(text)) != d) {
    die("analysis is not deterministic", text);
  }
  if (a.parseable) {
    checkParseable(a, text);
  } else {
    checkUnparseable(a, text);
  }

  static StatementCache cache;
  if (describe(*cache.analyze(text)) != d) {
    die("cache returns a different analysis", text);
  }

  if (a.parseable) {
    std::string s(text);
    if (describe(analyze(s + ";")) != d || describe(analyze(s + " ; ;\n")) != d ||
        describe(analyze(" \t\r\n/* c */" + s + "\n-- c\n")) != d) {
      die("result depends on trailing ';' or surrounding whitespace", text);
    }
    // A second statement is never accepted. (Statements whose tail is not examined, the
    // DDL family, would swallow other trailing tokens, so only DML is tried with one.)
    if (analyze(s + "; SELECT * FROM t").parseable ||
        (isDml(a.statement.kind) && analyze(s + " )").parseable)) {
      die("trailing input accepted", text);
    }
  }

  // Tighter limits: same result or unparseable.
  Limits tight;
  tight.max_depth = 3;
  tight.max_batch_statements = 2;
  tight.max_statement_bytes = 512;
  const Analysis t = analyze(text, tight);
  if (t.parseable && describe(t) != d) {
    die("tighter limits changed a parseable result", text);
  }

  // Partition-key resolution with key columns taken from the statement itself.
  for (const Statement& s : a) {
    std::vector<KeyColumn> pk;
    for (const Restriction& r : s.restrictions) {
      if (pk.size() < 3) {
        pk.push_back({r.column, static_cast<ValueType>(1 + (r.column.size() + pk.size()) % 14)});
      }
    }
    if (s.json_value && !s.json_value->is_marker && pk.empty()) {
      pk.push_back({"k", ValueType::Text});
    }
    const KeyRestriction kr = restrictPartitionKey(s, pk);
    if (!a.parseable && kr.restricted) {
      die("partition key restricted on an unparseable statement", text);
    }
    if (kr.restricted && kr.components.size() != pk.size()) {
      die("key components do not match the key columns", text);
    }
    static const uint8_t raw[16] = {0, 0, 0, 1, 0, 0, 0, 4, 'a', 'c', 'm', 'e', 0, 0, 0, 0};
    std::vector<Value> values(a.marker_count % 8, Value::of(Bytes(raw, 4 + a.marker_count % 13)));
    const KeyValues kv = evaluatePartitionKey(kr, BoundValues{values, {}});
    if (kv.ok && (!kr.restricted || kv.columns.size() != pk.size())) {
      die("key values without a restricted key", text);
    }
    PreparedMetadata meta;
    for (uint32_t i = 0; i < a.marker_count && i < 16; i++) {
      ColumnSpec spec;
      spec.name = "c";
      spec.type.id = static_cast<uint16_t>(i % 0x16);
      meta.columns.push_back(spec);
      if (i % 2 == 0) {
        meta.pk_indexes.push_back(static_cast<uint16_t>((i * 7) % (a.marker_count + 1)));
      }
    }
    (void)partitionKeyFromPrepared(s, meta);
  }
}

void fuzzValues(const uint8_t* data, size_t size) {
  if (size < 3) {
    return;
  }
  const auto type = static_cast<ValueType>(data[1] % 15);
  const auto kind = static_cast<LiteralKind>(data[2] % 7);
  const Bytes rest(data + 3, size - 3);
  const std::string_view text = asStringView(rest);
  const auto bound = decodeBound(type, rest);
  const auto literal = parseLiteral(type, kind, text);
  const auto plain = parsePlainText(type, text);
  (void)decodeBoundList(type, rest);
  (void)valueTypeFromCqlName(text);
  if (type == ValueType::Unsupported && (bound || literal || plain)) {
    die("value of an unsupported type", text);
  }
  // A canonical value read back from its own bytes is itself. Integers are canonical in
  // their shortest form, which only varint accepts at any length.
  for (const auto* v : {&bound, &literal, &plain}) {
    if (!v->has_value()) {
      continue;
    }
    (void)toString(**v);
    const bool integer = (*v)->cls == CanonicalValue::Class::Integer;
    const ValueType back = integer ? ValueType::VarInt : type;
    const auto again = decodeBound(back, asBytes((*v)->bytes));
    if (!again || !(*again == **v)) {
      die("canonical value is not a fixed point", text);
    }
  }
  if (bound && literal && type == ValueType::Text && !(*bound == *literal) && kind == LiteralKind::String) {
    die("text literal and bound text differ", text);
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 0 && data[0] == 0x01) {
    fuzzValues(data, size);
  } else if (size > 0 && data[0] == 0x02) {
    fuzzJson(std::string_view(reinterpret_cast<const char*>(data + 1), size - 1));
  } else {
    const std::string_view text(reinterpret_cast<const char*>(data), size);
    fuzzStatement(text);
    const Analysis a = analyze(text);
    for (const Statement& s : a) {
      if (s.json_value && !s.json_value->is_marker) {
        fuzzJson(s.json_value->text);
      }
    }
  }
  return 0;
}
