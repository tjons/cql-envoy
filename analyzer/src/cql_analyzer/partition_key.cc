#include "cql_analyzer/partition_key.h"

namespace cql::analyzer {
namespace {

KeyRestriction unrestricted(std::string reason) {
  KeyRestriction r;
  r.reason = std::move(reason);
  return r;
}

KeyValues failed(std::string reason) {
  KeyValues v;
  v.reason = std::move(reason);
  return v;
}

const char* otherReasonText(OtherReason r) {
  switch (r) {
  case OtherReason::Range:
    return "a range or inequality";
  case OtherReason::Token:
    return "token()";
  case OtherReason::MultiColumn:
    return "a multi-column relation";
  case OtherReason::Contains:
    return "CONTAINS";
  case OtherReason::Like:
    return "LIKE";
  case OtherReason::IsNotNull:
    return "IS NOT NULL";
  case OtherReason::Element:
    return "an element relation";
  case OtherReason::Expression:
    return "an expression the analyzer does not evaluate";
  case OtherReason::None:
    break;
  }
  return "an unsupported relation";
}

// The bound value for a marker, or nullptr with `why` set.
const Value* lookup(const Operand& marker, const std::string& column, bool whole_list,
                    const BoundValues& bound, std::string& why) {
  if (bound.names.empty()) {
    if (marker.marker_index >= bound.values.size()) {
      why = "no bound value for bind marker " + std::to_string(marker.marker_index);
      return nullptr;
    }
    return &bound.values[marker.marker_index];
  }
  if (bound.names.size() != bound.values.size()) {
    why = "names and values differ in number";
    return nullptr;
  }
  // Cassandra matches named values against each marker's name: the name written after ':',
  // or for '?' the name of the column it is compared with ("in(col)" for `col IN ?`).
  const std::string name = !marker.marker_name.empty() ? marker.marker_name
                           : whole_list                 ? "in(" + column + ")"
                                                        : column;
  const Value* found = nullptr;
  for (size_t i = 0; i < bound.names.size(); i++) {
    if (bound.names[i] == name) {
      if (found != nullptr) {
        why = "bound value name '" + name + "' is given more than once";
        return nullptr;
      }
      found = &bound.values[i];
    }
  }
  if (found == nullptr) {
    why = "no bound value named '" + name + "'";
  }
  return found;
}

} // namespace

KeyRestriction restrictPartitionKey(const Statement& statement,
                                    std::span<const KeyColumn> partition_key) {
  if (partition_key.empty()) {
    return unrestricted("no partition-key columns given");
  }
  switch (statement.kind) {
  case StatementKind::Select:
  case StatementKind::Insert:
  case StatementKind::Update:
  case StatementKind::Delete:
    break;
  default:
    return unrestricted(std::string(statementKindName(statement.kind)) +
                        " does not address partitions by key");
  }
  if (statement.json && statement.kind == StatementKind::Insert) {
    if (!statement.json_value) {
      return unrestricted("INSERT JSON without a document");
    }
    if (!statement.json_value->is_marker) {
      if (statement.json_value->literal_kind != LiteralKind::String) {
        return unrestricted("INSERT JSON: the document is not a string");
      }
      return restrictJsonPartitionKey(statement.json_value->text, partition_key);
    }
    // The document is bound later; evaluatePartitionKey() reads the key from it.
    KeyRestriction out;
    out.json_document = true;
    for (const KeyColumn& key : partition_key) {
      KeyComponent c;
      c.column = key.name;
      c.type = key.type;
      c.operands.push_back(*statement.json_value);
      c.json_document = true;
      out.components.push_back(std::move(c));
    }
    out.restricted = true;
    return out;
  }
  KeyRestriction out;
  for (const KeyColumn& key : partition_key) {
    KeyComponent c;
    c.column = key.name;
    c.type = key.type;
    bool seen = false;
    for (const Restriction& r : statement.restrictions) {
      if (r.column != key.name) {
        continue;
      }
      switch (r.kind) {
      case RestrictionKind::Eq:
      case RestrictionKind::In:
        // Several relations on one key column: every value mentioned anywhere must be
        // acceptable, whichever way the server combines them.
        if (c.whole_list) {
          return unrestricted("partition-key column " + key.name + " is restricted more than once");
        }
        c.operands.insert(c.operands.end(), r.operands.begin(), r.operands.end());
        break;
      case RestrictionKind::InMarker:
        if (seen) {
          return unrestricted("partition-key column " + key.name + " is restricted more than once");
        }
        c.operands = r.operands;
        c.whole_list = true;
        break;
      case RestrictionKind::Other:
        return unrestricted("partition-key column " + key.name + " is restricted by " +
                            otherReasonText(r.other));
      }
      seen = true;
    }
    if (!seen) {
      return unrestricted("partition-key column " + key.name + " is not restricted");
    }
    out.components.push_back(std::move(c));
  }
  out.restricted = true;
  return out;
}

KeyRestriction restrictJsonPartitionKey(std::string_view document,
                                        std::span<const KeyColumn> partition_key,
                                        const JsonLimits& limits) {
  if (partition_key.empty()) {
    return unrestricted("no partition-key columns given");
  }
  const JsonDocument doc = parseJsonDocument(document, limits);
  if (!doc.ok) {
    return unrestricted("INSERT JSON: " + doc.error);
  }
  KeyRestriction out;
  for (const KeyColumn& key : partition_key) {
    const JsonMember* member = doc.find(key.name);
    if (member == nullptr) {
      return unrestricted("INSERT JSON: partition-key column " + key.name + " is not in the document");
    }
    if (member->kind == JsonKind::Null) {
      return unrestricted("INSERT JSON: partition-key column " + key.name + " is null");
    }
    if (key.type == ValueType::Unsupported) {
      return unrestricted("partition-key column " + key.name + " has an unsupported type");
    }
    auto literal = jsonValueAsLiteral(key.type, *member);
    if (!literal) {
      return unrestricted("INSERT JSON: the " + std::string(jsonKindName(member->kind)) + " given for " +
                          key.name + " is not taken as a " + valueTypeName(key.type));
    }
    KeyComponent c;
    c.column = key.name;
    c.type = key.type;
    c.operands.push_back(std::move(*literal));
    out.components.push_back(std::move(c));
  }
  out.restricted = true;
  return out;
}

KeyValues evaluateJsonPartitionKey(std::string_view document, std::span<const KeyColumn> partition_key,
                                   const JsonLimits& limits) {
  return evaluatePartitionKey(restrictJsonPartitionKey(document, partition_key, limits), BoundValues{});
}

std::optional<std::vector<KeyColumn>> partitionKeyFromPrepared(const Statement& statement,
                                                               const PreparedMetadata& metadata) {
  if (metadata.pk_indexes.empty()) {
    return std::nullopt;
  }
  std::vector<KeyColumn> out;
  for (const uint16_t index : metadata.pk_indexes) {
    if (index >= metadata.columns.size()) {
      return std::nullopt;
    }
    // The spec's name is the marker's name for `:name` markers, so the column comes from
    // the analysis: the relation that holds this marker.
    const std::string* column = nullptr;
    for (const Restriction& r : statement.restrictions) {
      if (r.kind != RestrictionKind::Eq && r.kind != RestrictionKind::In) {
        continue;
      }
      for (const Operand& op : r.operands) {
        if (op.is_marker && op.marker_index == index) {
          column = &r.column;
        }
      }
    }
    if (column == nullptr) {
      return std::nullopt;
    }
    for (const KeyColumn& seen : out) {
      if (seen.name == *column) {
        return std::nullopt;
      }
    }
    out.push_back({*column, valueTypeFromProtocol(metadata.columns[index].type)});
  }
  return out;
}

KeyValues evaluatePartitionKey(const KeyRestriction& restriction, const BoundValues& bound) {
  if (!restriction.restricted) {
    return failed(restriction.reason.empty() ? "partition key is not restricted" : restriction.reason);
  }
  if (restriction.json_document) {
    // INSERT ... JSON ?: one marker, bound to the document as text.
    std::vector<KeyColumn> key;
    for (const KeyComponent& c : restriction.components) {
      if (c.operands.size() != 1 || !c.operands[0].is_marker ||
          !(c.operands[0] == restriction.components[0].operands[0])) {
        return failed("malformed INSERT JSON restriction");
      }
      key.push_back({c.column, c.type});
    }
    if (key.empty()) {
      return failed("no partition-key columns given");
    }
    std::string why;
    const Value* value = lookup(restriction.components[0].operands[0], "[json]", false, bound, why);
    if (value == nullptr) {
      return failed(std::move(why));
    }
    if (!value->hasData()) {
      return failed("bound JSON document is null or unset");
    }
    return evaluateJsonPartitionKey(asStringView(value->data), key);
  }
  KeyValues out;
  for (const KeyComponent& c : restriction.components) {
    if (c.json_document) {
      return failed("malformed INSERT JSON restriction");
    }
    if (c.type == ValueType::Unsupported) {
      return failed("partition-key column " + c.column + " has an unsupported type");
    }
    std::vector<CanonicalValue> values;
    for (const Operand& op : c.operands) {
      if (!op.is_marker) {
        auto v = parseLiteral(c.type, op);
        if (!v) {
          return failed("literal for " + c.column + " is not a valid " + valueTypeName(c.type));
        }
        values.push_back(std::move(*v));
        continue;
      }
      std::string why;
      const Value* value = lookup(op, c.column, c.whole_list, bound, why);
      if (value == nullptr) {
        return failed(std::move(why));
      }
      if (!value->hasData()) {
        return failed("bound value for " + c.column + " is null or unset");
      }
      if (c.whole_list) {
        auto list = decodeBoundList(c.type, value->data);
        if (!list) {
          return failed("bound list for " + c.column + " cannot be decoded");
        }
        values.insert(values.end(), std::make_move_iterator(list->begin()),
                      std::make_move_iterator(list->end()));
      } else {
        auto v = decodeBound(c.type, value->data);
        if (!v) {
          return failed("bound value for " + c.column + " is not a valid " + valueTypeName(c.type));
        }
        values.push_back(std::move(*v));
      }
    }
    out.columns.push_back(std::move(values));
  }
  out.ok = true;
  return out;
}

} // namespace cql::analyzer
