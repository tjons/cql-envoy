// The policy engine as the filter uses it: one Engine per upstream cluster, shared by all
// worker threads; one ConnectionState per downstream connection, used by the one thread
// that owns the connection.
//
//   AUTH_SUCCESS                 connection.setCqlRole(...)
//   RESULT Set_keyspace          connection.setKeyspace(...)
//   PREPARE + RESULT Prepared    engine.onPrepared(query, keyspace, prepared)
//   QUERY / EXECUTE / BATCH      engine.authorize(connection, message) -> Decision
//
// Threading model (README.md has the full statement):
//   * The policy is an immutable PolicySnapshot. setPolicy() swaps it at any time from any
//     thread. Each connection notices the swap at its next request and fetches the rules of
//     the new snapshot; a request already being decided finishes under the old one.
//   * The engine keeps, per prepared statement and per distinct QUERY string, the Plan
//     (plan.h) for each (rules, keyspace) that used it. A plan built for the rules of an
//     old snapshot is never found again, because rules ids are never reused; a plan built
//     at an older schema version is rebuilt; a statement prepared again replaces its entry
//     and with it every plan.
//   * Each ConnectionState also remembers the plans of the prepared statements it used
//     last, so a connection's repeated EXECUTEs touch no lock; that memory is dropped on
//     any of the three events above.
#pragma once

#include <array>
#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "cql_analyzer/cache.h"
#include "cql_authz/plan.h"
#include "cql_authz/rules.h"
#include "cql_authz/schema.h"
#include "cql_codec/messages.h"

namespace cql::authz {

struct EngineConfig {
  // Prepared statements remembered (PLAN.md §5.2: an id that fell out is answered with
  // UNPREPARED and the driver prepares again).
  size_t max_prepared = 16384;
  size_t max_prepared_bytes = 32 << 20;
  // Distinct unprepared statement strings remembered, with their analysis.
  size_t max_statements = 4096;
  size_t max_statement_bytes = 8 << 20;
  // Longer statements are analyzed and decided every time.
  size_t max_cached_statement_bytes = 16 << 10;
  size_t shards = 16;
  analyzer::Limits limits;
  // README.md, "Materialized views". Turning this off lets a principal constrained on a
  // table read that table through a view the schema source has not learned.
  bool deny_select_on_unknown_table = true;
};

struct EngineStats {
  uint64_t plans_compiled = 0;
  analyzer::CacheStats prepared;
  analyzer::CacheStats statements;
};

// Per downstream connection. Not thread-safe: owned by the connection's worker thread.
class Engine;

class ConnectionState {
public:
  // Call only after the server's AUTH_SUCCESS (PLAN.md §4.7); nullopt for a connection that
  // did not authenticate.
  void setCqlRole(std::optional<std::string> role) {
    principals_.cql_role = std::move(role);
    rules_.reset();
  }
  void setPeerPrincipal(std::optional<std::string> principal) {
    principals_.peer_principal = std::move(principal);
    rules_.reset();
  }
  // From the server's Set_keyspace result, never from the USE request.
  void setKeyspace(std::string_view keyspace) { keyspace_.assign(keyspace); }

  const ConnectionPrincipals& principals() const { return principals_; }
  const std::string& keyspace() const { return keyspace_; }

private:
  friend class Engine;
  ConnectionPrincipals principals_;
  std::string keyspace_;
  // The rules fetched last, and the engine and policy generation they belong to.
  const Engine* engine_ = nullptr;
  uint64_t generation_ = 0;
  std::shared_ptr<const PrincipalRules> rules_;

  // The plans of the prepared statements this connection executed recently, under rules_:
  // a small direct-mapped table in front of the engine's shared map, so that the hot path
  // of a connection touches no lock and no shared reference count. Emptied whenever
  // rules_ changes or any statement is prepared (again) anywhere.
  struct LocalPlan {
    uint8_t id_size = 0;
    std::array<uint8_t, 32> id{};
    std::shared_ptr<const Plan> plan;
  };
  std::vector<LocalPlan> local_;
  uint64_t prepared_epoch_ = 0;
  std::shared_ptr<const Plan> scratch_; // keeps a plan that has no slot alive for one call
};

class Engine {
public:
  // `schema` may be null: then only what PREPARED results reveal is known.
  Engine(std::shared_ptr<const PolicySnapshot> policy, std::shared_ptr<const SchemaSource> schema,
         const EngineConfig& config = {});

  // Replaces the policy. `policy` must not be null. Any thread.
  void setPolicy(std::shared_ptr<const PolicySnapshot> policy);
  std::shared_ptr<const PolicySnapshot> policy() const;

  // Call for every PREPARED result, also for an id seen before (after a schema change the
  // same id returns with other metadata). `keyspace` is the one the PREPARE ran under: the
  // connection's, or the PREPARE's own (v5 keyspace flag). Copies what it keeps.
  void onPrepared(std::string_view query, std::string_view keyspace, const Prepared& prepared);
  // What is remembered about an id (for logs and stats); nullptr if unknown.
  std::shared_ptr<const analyzer::PreparedStatement> prepared(Bytes id);
  void forgetPrepared(Bytes id);

  Decision authorize(ConnectionState& connection, const Query& query);
  Decision authorize(ConnectionState& connection, const Execute& execute);
  Decision authorize(ConnectionState& connection, const Batch& batch);

  // The rules in force for the connection right now.
  std::shared_ptr<const PrincipalRules> rulesFor(ConnectionState& connection);

  EngineStats stats() const;

private:
  // Plans of one cached statement, by the rules and keyspace they were built for.
  class PlanSlots {
  public:
    std::shared_ptr<const Plan> find(uint64_t rules_id, std::string_view keyspace) const;
    void store(uint64_t rules_id, std::string_view keyspace, std::shared_ptr<const Plan> plan);

  private:
    struct Slot {
      uint64_t rules_id;
      std::string keyspace;
      std::shared_ptr<const Plan> plan;
    };
    mutable std::mutex mu_;
    std::vector<Slot> slots_;
  };
  struct PreparedEntry {
    std::shared_ptr<const analyzer::PreparedStatement> statement;
    std::string keyspace; // at PREPARE time
    std::string server_keyspace, server_table;
    mutable PlanSlots plans;
  };
  struct QueryEntry {
    std::shared_ptr<const analyzer::Analysis> analysis;
    mutable PlanSlots plans;
  };

  const PrincipalRules& refresh(ConnectionState& connection);
  // The plan for a prepared id under the connection's rules; nullptr if the id is unknown.
  // Valid until the next call for this connection.
  const Plan* preparedPlan(ConnectionState& connection, const PrincipalRules& rules, Bytes id);
  bool current(const Plan& plan) const;
  std::shared_ptr<const Plan> planFor(const PreparedEntry& entry, const PrincipalRules& rules);
  std::shared_ptr<const Plan> planFor(std::string_view query, std::string_view keyspace,
                                      const PrincipalRules& rules);

  const EngineConfig config_;
  const std::shared_ptr<const SchemaSource> schema_;

  mutable std::mutex policy_mu_;
  std::shared_ptr<const PolicySnapshot> policy_; // guarded by policy_mu_
  std::atomic<uint64_t> generation_{1};          // bumped under policy_mu_

  analyzer::SharedLruCache<PreparedEntry> prepared_;
  analyzer::SharedLruCache<QueryEntry> statements_;
  // Bumped after every change to prepared_ made through onPrepared() / forgetPrepared().
  std::atomic<uint64_t> prepared_epoch_{1};
  std::atomic<uint64_t> plans_compiled_{0};
};

} // namespace cql::authz
