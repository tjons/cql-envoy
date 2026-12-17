#include "cql_analyzer/analysis.h"

namespace cql::analyzer {
namespace {

void appendOperand(std::string& out, const Operand& op) {
  if (op.is_marker) {
    out += op.marker_name.empty() ? "?" : ":" + op.marker_name + "@";
    out += std::to_string(op.marker_index);
  } else if (op.literal_kind == LiteralKind::String) {
    out += "'" + op.text + "'";
  } else {
    out += op.text;
  }
}

const char* reasonName(OtherReason r) {
  switch (r) {
  case OtherReason::Range:
    return "range";
  case OtherReason::Token:
    return "token";
  case OtherReason::MultiColumn:
    return "multi";
  case OtherReason::Contains:
    return "contains";
  case OtherReason::Like:
    return "like";
  case OtherReason::IsNotNull:
    return "notnull";
  case OtherReason::Element:
    return "element";
  case OtherReason::Expression:
    return "expr";
  case OtherReason::None:
    break;
  }
  return "other";
}

void appendTarget(std::string& out, const Statement& s) {
  out += statementKindName(s.kind);
  if (!s.table.empty() || s.keyspace) {
    out += ' ';
    if (s.keyspace) {
      out += *s.keyspace;
      if (!s.table.empty()) {
        out += '.';
      }
    }
    out += s.table;
  }
  if (!s.object.empty()) {
    out += " object=" + s.object;
  }
}

void appendStatement(std::string& out, const Statement& s) {
  appendTarget(out, s);
  if (!s.restrictions.empty()) {
    out += " {";
    bool first = true;
    for (const Restriction& r : s.restrictions) {
      if (!first) {
        out += ", ";
      }
      first = false;
      out += r.column;
      switch (r.kind) {
      case RestrictionKind::Eq:
        out += '=';
        appendOperand(out, r.operands[0]);
        break;
      case RestrictionKind::In:
        out += " IN (";
        for (size_t i = 0; i < r.operands.size(); i++) {
          if (i > 0) {
            out += ',';
          }
          appendOperand(out, r.operands[i]);
        }
        out += ')';
        break;
      case RestrictionKind::InMarker:
        out += " IN ";
        appendOperand(out, r.operands[0]);
        break;
      case RestrictionKind::Other:
        out += ':';
        out += reasonName(r.other);
        break;
      }
    }
    out += '}';
  }
  if (s.json_value) {
    out += " json=";
    appendOperand(out, *s.json_value);
  }
  if (s.allow_filtering) {
    out += " +filtering";
  }
  if (s.uses_token) {
    out += " +token";
  }
  if (s.custom_index_expression) {
    out += " +expr";
  }
  if (s.conditional) {
    out += " +lwt";
  }
  if (s.json) {
    out += " +json";
  }
  if (s.distinct) {
    out += " +distinct";
  }
}

} // namespace

std::string describe(const Analysis& a) {
  std::string out;
  if (!a.parseable) {
    out = "UNPARSEABLE ";
    appendTarget(out, a.statement);
    if (a.isBatch()) {
      out += '[';
      for (size_t i = 0; i < a.children.size(); i++) {
        if (i > 0) {
          out += "; ";
        }
        appendTarget(out, a.children[i]);
      }
      out += "...]";
    }
    out += " (" + a.error + ")";
    return out;
  }
  if (a.isBatch()) {
    out = "BATCH";
    if (a.batch_type != BatchType::Logged) {
      out += a.batch_type == BatchType::Unlogged ? "(unlogged)" : "(counter)";
    }
    out += '[';
    for (size_t i = 0; i < a.children.size(); i++) {
      if (i > 0) {
        out += "; ";
      }
      appendStatement(out, a.children[i]);
    }
    out += ']';
  } else {
    appendStatement(out, a.statement);
  }
  if (a.marker_count > 0) {
    out += " markers=" + std::to_string(a.marker_count);
  }
  return out;
}

} // namespace cql::analyzer
