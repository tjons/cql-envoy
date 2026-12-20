#include "cql_authz/engine.h"

#include <cstring>
#include <tuple>

namespace cql::authz {
namespace {

// Plans kept per statement. A statement is normally used under one or two (rules, keyspace)
// pairs; the oldest plan goes when there are more, which also retires the plans of
// replaced policy snapshots.
constexpr size_t kMaxSlots = 8;
// Prepared statements a connection remembers the plans of (direct-mapped).
constexpr size_t kLocalSlots = 64;

Decision unprepared(Bytes id) {
  Decision d;
  d.verdict = Verdict::Unprepared;
  d.reason = Reason::UnknownPreparedId;
  d.unprepared_id = id;
  return d;
}

using Outcome = StatementPlan::Outcome;

} // namespace

std::shared_ptr<const Plan> Engine::PlanSlots::find(uint64_t rules_id, std::string_view keyspace) const {
  std::lock_guard<std::mutex> lock(mu_);
  for (const Slot& s : slots_) {
    if (s.rules_id == rules_id && s.keyspace == keyspace) {
      return s.plan;
    }
  }
  return nullptr;
}

void Engine::PlanSlots::store(uint64_t rules_id, std::string_view keyspace, std::shared_ptr<const Plan> plan) {
  std::shared_ptr<const Plan> dropped; // destroyed outside the lock
  std::lock_guard<std::mutex> lock(mu_);
  for (Slot& s : slots_) {
    if (s.rules_id == rules_id && s.keyspace == keyspace) {
      dropped = std::move(s.plan);
      s.plan = std::move(plan);
      return;
    }
  }
  if (slots_.size() >= kMaxSlots) {
    dropped = std::move(slots_.front().plan);
    slots_.erase(slots_.begin());
  }
  slots_.push_back({rules_id, std::string(keyspace), std::move(plan)});
}

Engine::Engine(std::shared_ptr<const PolicySnapshot> policy, std::shared_ptr<const SchemaSource> schema,
               const EngineConfig& config)
    : config_(config), schema_(std::move(schema)),
      policy_(policy != nullptr ? std::move(policy) : PolicySnapshot::allowAll()),
      prepared_(config.max_prepared, config.max_prepared_bytes, config.shards),
      statements_(config.max_statements, config.max_statement_bytes, config.shards) {}

void Engine::setPolicy(std::shared_ptr<const PolicySnapshot> policy) {
  if (policy == nullptr) {
    return;
  }
  std::shared_ptr<const PolicySnapshot> old; // destroyed outside the lock
  {
    std::lock_guard<std::mutex> lock(policy_mu_);
    old = std::move(policy_);
    policy_ = std::move(policy);
    generation_.fetch_add(1, std::memory_order_release);
  }
}

std::shared_ptr<const PolicySnapshot> Engine::policy() const {
  std::lock_guard<std::mutex> lock(policy_mu_);
  return policy_;
}

const PrincipalRules& Engine::refresh(ConnectionState& c) {
  // One atomic load per request. The generation only moves under policy_mu_, together
  // with the snapshot, so the pair read below is consistent.
  if (c.rules_ == nullptr || c.engine_ != this || c.generation_ != generation_.load(std::memory_order_acquire)) {
    c.engine_ = this;
    std::shared_ptr<const PolicySnapshot> snapshot;
    {
      std::lock_guard<std::mutex> lock(policy_mu_);
      snapshot = policy_;
      c.generation_ = generation_.load(std::memory_order_relaxed);
    }
    c.rules_ = snapshot->rulesFor(c.principals_);
    c.local_.clear(); // plans built for other rules
    c.scratch_.reset();
  }
  return *c.rules_;
}

std::shared_ptr<const PrincipalRules> Engine::rulesFor(ConnectionState& connection) {
  refresh(connection);
  return connection.rules_;
}

bool Engine::current(const Plan& plan) const {
  return !plan.schema_dependent || plan.schema_version == schema_->version();
}

void Engine::onPrepared(std::string_view query, std::string_view keyspace, const Prepared& prepared) {
  auto analysis = std::make_shared<const analyzer::Analysis>(analyzer::analyze(query, config_.limits));
  auto entry = std::make_shared<PreparedEntry>();
  entry->statement = analyzer::makePreparedStatement(std::move(analysis), prepared);
  entry->keyspace = std::string(keyspace);
  // The table the server bound the statement to: from the bind variables, or for a SELECT
  // without any from its result columns.
  if (!prepared.metadata.keyspace.empty()) {
    entry->server_keyspace = std::string(prepared.metadata.keyspace);
    entry->server_table = std::string(prepared.metadata.table);
  } else if (!prepared.result_metadata.keyspace.empty()) {
    entry->server_keyspace = std::string(prepared.result_metadata.keyspace);
    entry->server_table = std::string(prepared.result_metadata.table);
  }
  const size_t cost = sizeof(PreparedEntry) + entry->statement->memoryUsage() + entry->keyspace.capacity() +
                      entry->server_keyspace.capacity() + entry->server_table.capacity();
  // Replaces any entry under the same id, and so drops the plans built for it.
  prepared_.put(asStringView(prepared.id), std::move(entry), cost);
  // After the change is visible: connections drop the plans they remember.
  prepared_epoch_.fetch_add(1, std::memory_order_release);
}

std::shared_ptr<const analyzer::PreparedStatement> Engine::prepared(Bytes id) {
  const auto entry = prepared_.get(asStringView(id));
  return entry != nullptr ? entry->statement : nullptr;
}

void Engine::forgetPrepared(Bytes id) {
  prepared_.erase(asStringView(id));
  prepared_epoch_.fetch_add(1, std::memory_order_release);
}

const Plan* Engine::preparedPlan(ConnectionState& c, const PrincipalRules& rules, Bytes id) {
  // Read before the shared map is consulted: a statement prepared again in between leaves
  // this connection with an epoch that is already stale, and it looks again next time.
  const uint64_t epoch = prepared_epoch_.load(std::memory_order_acquire);
  if (c.prepared_epoch_ != epoch) {
    c.local_.clear();
    c.prepared_epoch_ = epoch;
  }
  ConnectionState::LocalPlan* slot = nullptr;
  if (id.size() <= std::tuple_size<decltype(ConnectionState::LocalPlan::id)>::value && !id.empty()) {
    if (c.local_.empty()) {
      c.local_.resize(kLocalSlots);
    }
    uint64_t h = 1469598103934665603ull;
    for (const uint8_t b : id) {
      h = (h ^ b) * 1099511628211ull;
    }
    slot = &c.local_[(h ^ (h >> 29)) % kLocalSlots];
    if (slot->plan != nullptr && slot->id_size == id.size() && std::memcmp(slot->id.data(), id.data(), id.size()) == 0 &&
        current(*slot->plan)) {
      return slot->plan.get();
    }
  }
  const auto entry = prepared_.get(asStringView(id));
  if (entry == nullptr) {
    return nullptr;
  }
  std::shared_ptr<const Plan> plan = planFor(*entry, rules);
  if (slot == nullptr) {
    c.scratch_ = std::move(plan);
    return c.scratch_.get();
  }
  slot->id_size = static_cast<uint8_t>(id.size());
  std::memcpy(slot->id.data(), id.data(), id.size());
  slot->plan = std::move(plan);
  return slot->plan.get();
}

std::shared_ptr<const Plan> Engine::planFor(const PreparedEntry& entry, const PrincipalRules& rules) {
  // The keyspace a prepared statement resolves names in was fixed when it was prepared (it
  // is part of the id), so the executing connection's keyspace plays no part.
  if (auto plan = entry.plans.find(rules.id(), {}); plan != nullptr && current(*plan)) {
    return plan;
  }
  CompileContext ctx{rules};
  ctx.keyspace = entry.keyspace;
  ctx.schema = schema_.get();
  ctx.deny_select_on_unknown_table = config_.deny_select_on_unknown_table;
  ctx.prepared_key = entry.statement->partition_key;
  ctx.server_keyspace = entry.server_keyspace;
  ctx.server_table = entry.server_table;
  auto plan = compile(*entry.statement->analysis, ctx);
  plans_compiled_.fetch_add(1, std::memory_order_relaxed);
  entry.plans.store(rules.id(), {}, plan);
  return plan;
}

std::shared_ptr<const Plan> Engine::planFor(std::string_view query, std::string_view keyspace,
                                            const PrincipalRules& rules) {
  const bool cacheable = query.size() <= config_.max_cached_statement_bytes;
  std::shared_ptr<const QueryEntry> entry = cacheable ? statements_.get(query) : nullptr;
  if (entry == nullptr) {
    auto fresh = std::make_shared<QueryEntry>();
    fresh->analysis = std::make_shared<const analyzer::Analysis>(analyzer::analyze(query, config_.limits));
    entry = fresh;
    if (cacheable) {
      statements_.put(query, entry, sizeof(QueryEntry) + entry->analysis->memoryUsage());
    }
  } else if (auto plan = entry->plans.find(rules.id(), keyspace); plan != nullptr && current(*plan)) {
    return plan;
  }
  CompileContext ctx{rules};
  ctx.keyspace = keyspace;
  ctx.schema = schema_.get();
  ctx.deny_select_on_unknown_table = config_.deny_select_on_unknown_table;
  auto plan = compile(*entry->analysis, ctx);
  plans_compiled_.fetch_add(1, std::memory_order_relaxed);
  entry->plans.store(rules.id(), keyspace, plan);
  return plan;
}

Decision Engine::authorize(ConnectionState& connection, const Execute& execute) {
  const PrincipalRules& rules = refresh(connection);
  if (rules.unrestricted()) {
    return {};
  }
  const Plan* plan = preparedPlan(connection, rules, execute.id);
  if (plan == nullptr) {
    // Never authorize by id alone: without the statement nothing is known about this
    // request. The driver prepares again through the proxy and repeats it.
    return unprepared(execute.id);
  }
  if (plan->outcome == Outcome::Allow) {
    return {};
  }
  // Cassandra honours names for values on EXECUTE too, reordering the values by name.
  return evaluate(*plan, analyzer::BoundValues{execute.params.values, execute.params.names});
}

Decision Engine::authorize(ConnectionState& connection, const Query& query) {
  const PrincipalRules& rules = refresh(connection);
  if (rules.unrestricted()) {
    return {};
  }
  const std::string_view keyspace =
      (query.params.flags & QueryFlags::Keyspace) ? query.params.keyspace : std::string_view(connection.keyspace_);
  const auto plan = planFor(query.query, keyspace, rules);
  if (plan->outcome == Outcome::Allow) {
    return {};
  }
  return evaluate(*plan, analyzer::BoundValues{query.params.values, query.params.names});
}

Decision Engine::authorize(ConnectionState& connection, const Batch& batch) {
  const PrincipalRules& rules = refresh(connection);
  if (rules.unrestricted()) {
    return {};
  }
  const std::string_view keyspace =
      (batch.flags & QueryFlags::Keyspace) ? batch.keyspace : std::string_view(connection.keyspace_);
  // Every entry is checked; the first one that is not allowed decides for the whole batch.
  for (size_t i = 0; i < batch.statements.size(); i++) {
    const BatchStatement& s = batch.statements[i];
    Decision d;
    if (s.kind == 0) {
      const auto plan = planFor(s.query, keyspace, rules);
      if (plan->outcome == Outcome::Allow) {
        continue;
      }
      d = evaluate(*plan, analyzer::BoundValues{s.values, {}});
    } else {
      const Plan* plan = preparedPlan(connection, rules, s.id);
      if (plan == nullptr) {
        d = unprepared(s.id);
      } else {
        if (plan->outcome == Outcome::Allow) {
          continue;
        }
        d = evaluate(*plan, analyzer::BoundValues{s.values, {}});
      }
    }
    if (!d.allowed()) {
      d.batch_index = static_cast<int32_t>(i);
      return d;
    }
  }
  return {};
}

EngineStats Engine::stats() const {
  EngineStats s;
  s.plans_compiled = plans_compiled_.load(std::memory_order_relaxed);
  s.prepared = prepared_.stats();
  s.statements = statements_.stats();
  return s;
}

} // namespace cql::authz
