// libFuzzer harness for the CQL statement analyzer and the typed value parsers.
//
// Input layout: if the first byte is 0x01 the input exercises the value parsers (byte 1:
// column type, byte 2: literal kind, rest: the text / bound bytes). Any other input is a
// statement, taken whole, so the corpus is plain CQL text.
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
  } else {
    fuzzStatement(std::string_view(reinterpret_cast<const char*>(data), size));
  }
  return 0;
}
