#include "cql_authz/plan.h"

#include <algorithm>
#include <array>
#include <optional>

namespace cql::authz {
namespace {

using analyzer::Analysis;
using analyzer::BoundValues;
using analyzer::CanonicalValue;
using analyzer::KeyColumn;
using analyzer::KeyRestriction;
using analyzer::KeyValues;
using analyzer::Statement;
using analyzer::StatementKind;
using Outcome = StatementPlan::Outcome;

constexpr char kPrefix[] = "cql-proxy authorization: ";

bool hasMarker(const KeyRestriction& r) {
  for (const auto& component : r.components) {
    for (const auto& op : component.operands) {
      if (op.is_marker) {
        return true;
      }
    }
  }
  return false;
}

// More specific reasons win when several constraints fail for different causes.
int rank(Reason r) {
  switch (r) {
  case Reason::KeyValueNotAllowed:
    return 6;
  case Reason::KeyValueUnreadable:
    return 5;
  case Reason::KeyNotRestricted:
    return 4;
  case Reason::UnsupportedKeyType:
    return 3;
  case Reason::PolicyColumnNotInKey:
    return 2;
  case Reason::SchemaUnknown:
    return 1;
  default:
    return 0;
  }
}

struct Failure {
  Reason reason = Reason::None;
  std::string detail;
  void note(Reason r, std::string d) {
    if (rank(r) > rank(reason) || reason == Reason::None) {
      reason = r;
      detail = std::move(d);
    }
  }
};

StatementPlan denied(StatementPlan sp, Reason reason, const std::string& detail) {
  sp.outcome = Outcome::Deny;
  sp.reason = reason;
  sp.message = kPrefix + (sp.subject.empty() ? std::string("statement") : sp.subject) + " denied: " + detail;
  sp.columns.clear();
  sp.targets.clear();
  return sp;
}

enum class TargetResult : uint8_t { Pass, Deny, Evaluate };

class StatementCompiler {
public:
  StatementCompiler(const Statement& s, bool parseable, bool single, const CompileContext& ctx, Plan& plan)
      : s_(s), parseable_(parseable), single_(single), ctx_(ctx), plan_(plan) {}

  StatementPlan run() {
    StatementPlan sp;
    if (s_.kind == StatementKind::Use && parseable_) {
      // USE grants nothing: it only changes how later names resolve, and the keyspace the
      // engine resolves them with comes from the server's reply, not from this request.
      return sp;
    }
    const std::optional<Operation> op = operationOf(s_.kind);
    if (!op || !s_.target_known) {
      return unknownTarget(std::move(sp), "its target could not be determined");
    }
    op_ = *op;

    TargetLevel level = TargetLevel::Table;
    switch (s_.kind) {
    case StatementKind::CreateRole:
    case StatementKind::AlterRole:
    case StatementKind::DropRole:
    case StatementKind::List:
    case StatementKind::Describe:
    case StatementKind::AddIdentity:
    case StatementKind::DropIdentity:
      level = TargetLevel::Global;
      break;
    case StatementKind::Grant:
    case StatementKind::Revoke:
      // The analyzer reports a target for the plain table and keyspace resources only.
      level = !s_.table.empty() ? TargetLevel::Table : s_.keyspace ? TargetLevel::Keyspace : TargetLevel::Global;
      break;
    default:
      level = s_.table.empty() ? TargetLevel::Keyspace : TargetLevel::Table;
      break;
    }

    std::string keyspace;
    if (level != TargetLevel::Global) {
      keyspace = s_.keyspace ? *s_.keyspace : std::string(ctx_.keyspace);
      if (single_ && (operationBit(op_) & kKeyedOperations) && !ctx_.server_keyspace.empty()) {
        // A prepared statement: the server said which table it bound the statement to.
        // That is authoritative; a disagreement means the proxy lost track of something.
        if (keyspace.empty()) {
          keyspace = std::string(ctx_.server_keyspace);
        } else if (keyspace != ctx_.server_keyspace ||
                   (!ctx_.server_table.empty() && ctx_.server_table != s_.table)) {
          return unknownTarget(std::move(sp), "the server prepared it against a different table");
        }
      }
      if (keyspace.empty()) {
        return unknownTarget(std::move(sp), "it names no keyspace and the connection has none");
      }
    }
    sp.subject = operationName(op_);
    if (level != TargetLevel::Global) {
      sp.subject += " on " + keyspace + (s_.table.empty() ? std::string() : "." + s_.table);
    }

    // The tables the statement has to be allowed on, each with its partition key if known.
    struct Target {
      TargetLevel level;
      std::string table;
      std::optional<std::vector<KeyColumn>> key;
    };
    std::vector<Target> targets;
    targets.push_back({level, s_.table, std::nullopt});
    if (level == TargetLevel::Table) {
      std::shared_ptr<const TableSchema> info;
      if (ctx_.schema != nullptr) {
        plan_.schema_dependent = true;
        info = ctx_.schema->table(keyspace, s_.table);
      }
      if (single_ && !ctx_.prepared_key.empty()) {
        targets[0].key.emplace(ctx_.prepared_key.begin(), ctx_.prepared_key.end());
      } else if (info != nullptr && !info->partition_key.empty()) {
        targets[0].key = info->partition_key;
      }
      if (op_ == Operation::Select) {
        // A materialized view exposes its base table's rows under another name and key
        // layout. Reading it must be allowed both as a read of the view (above) and as a
        // read of the base table, judged by the base table's partition-key columns, which
        // the view's WHERE clause can pin by name like any other column.
        if (info == nullptr) {
          // A name the principal has a table constraint for is judged by that constraint,
          // which the operator wrote for exactly this name. Any other unknown name could
          // be a view of a table the principal is constrained on.
          if (ctx_.deny_select_on_unknown_table && !ctx_.rules.constrainsTable(keyspace, s_.table) &&
              ctx_.rules.constrainsOtherTable(keyspace, s_.table)) {
            return denied(std::move(sp), Reason::SchemaUnknown,
                          "the proxy does not know yet whether " + keyspace + "." + s_.table +
                              " is a view of a table this principal is constrained on");
          }
        } else if (!info->base_table.empty()) {
          Target base{TargetLevel::Table, info->base_table, std::nullopt};
          if (const auto base_info = ctx_.schema->table(keyspace, info->base_table);
              base_info != nullptr && !base_info->partition_key.empty()) {
            base.key = base_info->partition_key;
          }
          targets.push_back(std::move(base));
        }
      }
    }

    bool evaluate = false;
    for (const Target& t : targets) {
      TargetCheck check;
      Failure failure;
      switch (checkTarget(sp, t.level, keyspace, t.table, t.key, check, failure)) {
      case TargetResult::Pass:
        break;
      case TargetResult::Deny:
        return denied(std::move(sp), failure.reason, failure.detail);
      case TargetResult::Evaluate:
        sp.targets.push_back(std::move(check));
        evaluate = true;
        break;
      }
    }
    if (evaluate) {
      sp.outcome = Outcome::Evaluate;
    } else {
      sp.columns.clear();
    }
    return sp;
  }

private:
  StatementPlan unknownTarget(StatementPlan sp, const std::string& why) {
    // Nothing can be checked. Reached only for a principal that is constrained somewhere
    // (compile() answers for an unrestricted one before any statement is looked at), and a
    // constrained table may be involved: fail closed.
    return denied(std::move(sp), parseable_ ? Reason::UnknownTarget : Reason::Unparseable,
                  (parseable_ ? std::string() : "the statement could not be analyzed and ") + why +
                      ", and this principal is subject to constraints");
  }

  TargetResult checkTarget(StatementPlan& sp, TargetLevel level, const std::string& keyspace,
                           const std::string& table, const std::optional<std::vector<KeyColumn>>& key,
                           TargetCheck& check, Failure& failure) {
    const std::string name = level == TargetLevel::Global ? std::string("this statement")
                             : keyspace + (table.empty() ? std::string() : "." + table);
    const std::vector<const Rule*>* applicable = ctx_.rules.applicable(level, keyspace, table);
    if (applicable == nullptr) {
      if (ctx_.rules.defaultAction() == Action::Allow) {
        return TargetResult::Pass; // Cassandra enforces its own grants
      }
      failure.note(Reason::NoMatchingConstraint, "no policy covers " + name);
      return TargetResult::Deny;
    }

    // Conditional writes (IF NOT EXISTS, IF EXISTS, IF <conditions>) need the write
    // operation only, NOT Select as well. Decided by the owner on 2026-12-17 (PLAN.md §5.3,
    // "LWT by a write-only principal is allowed"): a failed condition returns the current
    // row, which is an accepted, limited read through a write permission. It stays inside
    // the partitions the principal may write, because the partition-key conditions below
    // apply to a conditional statement exactly as to an unconditional one. Do not "fix"
    // this by adding a Select requirement for Statement::conditional.
    std::vector<const Rule*> grants;
    bool keyed_rule = false;
    for (const Rule* r : *applicable) {
      keyed_rule = keyed_rule || r->keyed();
      if (r->operations & operationBit(op_)) {
        grants.push_back(r);
      }
    }
    if (!parseable_ && keyed_rule) {
      // The statement was not understood, so its key restrictions are unknown.
      failure.note(Reason::Unparseable,
                   "the statement could not be analyzed and " + name + " has a partition-key policy");
      return TargetResult::Deny;
    }
    if (grants.empty()) {
      failure.note(Reason::OperationNotAllowed, "the policy for " + name + " does not grant " + operationName(op_));
      return TargetResult::Deny;
    }
    for (const Rule* r : grants) {
      if (!r->keyed()) {
        return TargetResult::Pass;
      }
    }
    // Every grant carries a partition-key condition.
    if (!(operationBit(op_) & kKeyedOperations) || level != TargetLevel::Table) {
      failure.note(Reason::OperationNotAllowed,
                   std::string(operationName(op_)) + " is granted on " + name +
                       " only for specific partitions, and it does not address partitions by key");
      return TargetResult::Deny;
    }
    if (!key) {
      failure.note(Reason::SchemaUnknown, "the partition key of " + name + " is not known to the proxy yet");
      return TargetResult::Deny;
    }

    for (const Rule* r : grants) {
      Alternative alt;
      bool possible = true;
      if (r->require_partition_key) {
        for (const KeyColumn& column : *key) {
          if (!sp.columns[columnIndex(sp, column)].restricted) {
            failure.note(Reason::KeyNotRestricted, "partition-key column '" + column.name + "' of " + name +
                                                       " must be restricted with = or IN over values");
            possible = false;
            break;
          }
        }
      }
      for (size_t i = 0; possible && i < r->key_values.size(); i++) {
        const auto& [column_name, texts] = r->key_values[i];
        const auto column = std::find_if(key->begin(), key->end(),
                                         [&](const KeyColumn& k) { return k.name == column_name; });
        if (column == key->end()) {
          failure.note(Reason::PolicyColumnNotInKey, "the policy constrains column '" + column_name +
                                                         "', which is not a partition-key column of " + name);
          possible = false;
          break;
        }
        if (column->type == analyzer::ValueType::Unsupported) {
          failure.note(Reason::UnsupportedKeyType, "partition-key column '" + column_name + "' of " + name +
                                                       " has a type the proxy cannot compare");
          possible = false;
          break;
        }
        const uint16_t index = columnIndex(sp, *column);
        const KeyRestriction& restriction = sp.columns[index];
        if (!restriction.restricted) {
          // Not pinned to values (a scan, token() range, an index query, an expression,
          // INSERT JSON without key extraction, ...): the rows touched are not confined to
          // the allowed values, with or without require_partition_key.
          failure.note(Reason::KeyNotRestricted, "partition-key column '" + column_name + "' of " + name +
                                                     " must be restricted with = or IN over values");
          possible = false;
          break;
        }
        KeyCondition condition;
        condition.column = index;
        for (const std::string& text : texts) {
          // A value that is not valid text for the column's type can never match.
          if (auto v = analyzer::parsePlainText(column->type, text)) {
            condition.allowed.add(std::move(*v));
          }
        }
        condition.allowed.seal();
        if (hasMarker(restriction)) {
          alt.conditions.push_back(std::move(condition));
          continue;
        }
        // Literals only: settled now, nothing to do per request.
        const KeyValues values = analyzer::evaluatePartitionKey(restriction, BoundValues{});
        if (!values.ok) {
          failure.note(Reason::KeyValueUnreadable, "the value given for partition-key column '" + column_name +
                                                       "' of " + name + " is not a valid " +
                                                       analyzer::valueTypeName(column->type));
          possible = false;
          break;
        }
        for (const CanonicalValue& v : values.columns[0]) {
          if (!condition.allowed.contains(v)) {
            failure.note(Reason::KeyValueNotAllowed, "partition-key column '" + column_name + "' of " + name +
                                                         " is restricted to a value this principal may not access");
            possible = false;
            break;
          }
        }
      }
      if (!possible) {
        continue;
      }
      if (alt.conditions.empty()) {
        return TargetResult::Pass; // this grant holds whatever is bound
      }
      check.alternatives.push_back(std::move(alt));
    }
    return check.alternatives.empty() ? TargetResult::Deny : TargetResult::Evaluate;
  }

  // The one-column restriction of `column`, computed once per statement.
  uint16_t columnIndex(StatementPlan& sp, const KeyColumn& column) {
    for (size_t i = 0; i < seen_.size(); i++) {
      if (seen_[i].name == column.name && seen_[i].type == column.type) {
        return static_cast<uint16_t>(i);
      }
    }
    seen_.push_back(column);
    sp.columns.push_back(analyzer::restrictPartitionKey(s_, std::span<const KeyColumn>(&column, 1)));
    return static_cast<uint16_t>(sp.columns.size() - 1);
  }

  const Statement& s_;
  const bool parseable_;
  const bool single_;
  const CompileContext& ctx_;
  Plan& plan_;
  Operation op_ = Operation::None;
  std::vector<KeyColumn> seen_; // parallel to StatementPlan::columns
};

Decision deny(Reason reason, std::string message, const Plan& plan, size_t index) {
  Decision d;
  d.verdict = Verdict::Deny;
  d.reason = reason;
  d.message = std::move(message);
  if (plan.is_batch) {
    d.statement_index = static_cast<int32_t>(index);
  }
  return d;
}

// The values of the key columns of one request, decoded on first use.
class RequestValues {
public:
  RequestValues(const StatementPlan& sp, const BoundValues& bound) : sp_(sp), bound_(bound) {
    if (sp.columns.size() > inline_.size()) {
      heap_.resize(sp.columns.size());
    }
  }
  const KeyValues& get(uint16_t column) {
    Slot& slot = heap_.empty() ? inline_[column] : heap_[column];
    if (!slot.done) {
      slot.values = analyzer::evaluatePartitionKey(sp_.columns[column], bound_);
      slot.done = true;
    }
    return slot.values;
  }

private:
  struct Slot {
    bool done = false;
    KeyValues values;
  };
  const StatementPlan& sp_;
  const BoundValues& bound_;
  std::array<Slot, 4> inline_;
  std::vector<Slot> heap_;
};

} // namespace

const char* reasonName(Reason reason) {
  switch (reason) {
  case Reason::None:
    return "none";
  case Reason::NoMatchingConstraint:
    return "no_matching_constraint";
  case Reason::OperationNotAllowed:
    return "operation_not_allowed";
  case Reason::KeyNotRestricted:
    return "key_not_restricted";
  case Reason::KeyValueNotAllowed:
    return "key_value_not_allowed";
  case Reason::KeyValueUnreadable:
    return "key_value_unreadable";
  case Reason::PolicyColumnNotInKey:
    return "policy_column_not_in_key";
  case Reason::UnsupportedKeyType:
    return "unsupported_key_type";
  case Reason::Unparseable:
    return "unparseable";
  case Reason::UnknownTarget:
    return "unknown_target";
  case Reason::SchemaUnknown:
    return "schema_unknown";
  case Reason::UnknownPreparedId:
    return "unknown_prepared_id";
  }
  return "?";
}

std::optional<Operation> operationOf(StatementKind kind) {
  switch (kind) {
  case StatementKind::Select:
    return Operation::Select;
  case StatementKind::Insert:
    return Operation::Insert;
  case StatementKind::Update:
    return Operation::Update;
  case StatementKind::Delete:
    return Operation::Delete;
  case StatementKind::Truncate:
    return Operation::Truncate;
  case StatementKind::CreateKeyspace:
  case StatementKind::AlterKeyspace:
  case StatementKind::DropKeyspace:
  case StatementKind::CreateTable:
  case StatementKind::AlterTable:
  case StatementKind::DropTable:
  case StatementKind::CreateIndex:
  case StatementKind::DropIndex:
  case StatementKind::CreateView:
  case StatementKind::AlterView:
  case StatementKind::DropView:
  case StatementKind::CreateType:
  case StatementKind::AlterType:
  case StatementKind::DropType:
  case StatementKind::CreateFunction:
  case StatementKind::DropFunction:
  case StatementKind::CreateAggregate:
  case StatementKind::DropAggregate:
  case StatementKind::CreateTrigger:
  case StatementKind::DropTrigger:
    return Operation::Ddl;
  case StatementKind::CreateRole:
  case StatementKind::AlterRole:
  case StatementKind::DropRole:
  case StatementKind::Grant:
  case StatementKind::Revoke:
  case StatementKind::List:
  case StatementKind::AddIdentity:
  case StatementKind::DropIdentity:
    return Operation::Dcl;
  case StatementKind::Describe:
    return Operation::Describe;
  case StatementKind::Use:
  case StatementKind::Batch:
  case StatementKind::Unknown:
    break;
  }
  return std::nullopt;
}

void AllowedValues::add(CanonicalValue v) { values_.push_back(std::move(v)); }

void AllowedValues::seal() {
  std::sort(values_.begin(), values_.end(), [](const CanonicalValue& a, const CanonicalValue& b) {
    return a.bytes != b.bytes ? a.bytes < b.bytes : a.cls < b.cls;
  });
}

bool AllowedValues::contains(const CanonicalValue& v) const {
  auto it = std::lower_bound(values_.begin(), values_.end(), v, [](const CanonicalValue& a, const CanonicalValue& b) {
    return a.bytes != b.bytes ? a.bytes < b.bytes : a.cls < b.cls;
  });
  return it != values_.end() && *it == v;
}

std::shared_ptr<const Plan> compile(const Analysis& analysis, const CompileContext& context) {
  auto plan = std::make_shared<Plan>();
  if (context.rules.unrestricted()) {
    return plan; // Allow, without looking at the statement
  }
  // Read before any lookup: if the schema changes while this plan is being built, the plan
  // carries the old version and is rebuilt on its next use.
  const uint64_t schema_version = context.schema != nullptr ? context.schema->version() : 0;
  plan->is_batch = analysis.isBatch();
  if (!analysis.parseable && (analysis.isBatch() || !analysis.statement.target_known)) {
    // An unparseable batch lists only the statements read before the error: its set of
    // tables is incomplete, which is as good as unknown.
    plan->is_batch = false;
    Statement unknown;
    unknown.kind = StatementKind::Unknown;
    plan->statements.push_back(StatementCompiler(unknown, false, true, context, *plan).run());
  } else {
    const bool single = !analysis.isBatch();
    for (const Statement& s : analysis) {
      plan->statements.push_back(StatementCompiler(s, analysis.parseable, single, context, *plan).run());
    }
  }
  for (size_t i = 0; i < plan->statements.size(); i++) {
    const Outcome o = plan->statements[i].outcome;
    if (o == Outcome::Deny) {
      plan->outcome = Outcome::Deny;
      plan->denied = i;
      break;
    }
    if (o == Outcome::Evaluate) {
      plan->outcome = Outcome::Evaluate;
    }
  }
  plan->schema_version = schema_version;
  return plan;
}

Decision evaluate(const Plan& plan, const BoundValues& bound) {
  if (plan.outcome == Outcome::Allow) {
    return {};
  }
  if (plan.outcome == Outcome::Deny) {
    const StatementPlan& sp = plan.statements[plan.denied];
    return deny(sp.reason, sp.message, plan, plan.denied);
  }
  for (size_t index = 0; index < plan.statements.size(); index++) {
    const StatementPlan& sp = plan.statements[index];
    if (sp.outcome != Outcome::Evaluate) {
      continue;
    }
    RequestValues values(sp, bound);
    for (const TargetCheck& target : sp.targets) {
      bool held = false;
      Reason why = Reason::KeyValueNotAllowed;
      uint16_t column = 0;
      for (size_t a = 0; a < target.alternatives.size() && !held; a++) {
        held = true;
        for (const KeyCondition& condition : target.alternatives[a].conditions) {
          const KeyValues& v = values.get(condition.column);
          bool ok = v.ok;
          if (!ok) {
            why = Reason::KeyValueUnreadable;
            column = condition.column;
          } else {
            // IN lists and `IN ?`: every value the column can take must be allowed.
            for (const CanonicalValue& value : v.columns[0]) {
              if (!condition.allowed.contains(value)) {
                ok = false;
                if (why != Reason::KeyValueUnreadable) {
                  column = condition.column;
                }
                break;
              }
            }
          }
          if (!ok) {
            held = false;
            break;
          }
        }
      }
      if (!held) {
        const std::string& name = sp.columns[column].components[0].column;
        return deny(why,
                    kPrefix + sp.subject + " denied: " +
                        (why == Reason::KeyValueUnreadable
                             ? "the value bound to partition-key column '" + name +
                                   "' is missing, null, unset or not a valid value of its type"
                             : "partition-key column '" + name +
                                   "' is bound to a value this principal may not access"),
                    plan, index);
      }
    }
  }
  return {};
}

} // namespace cql::authz
