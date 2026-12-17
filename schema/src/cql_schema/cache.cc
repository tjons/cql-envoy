#include "cql_schema/cache.h"

#include <algorithm>
#include <map>
#include <set>

namespace cql::schema {

const char* sourceName(Source s) {
  switch (s) {
  case Source::Columns:
    return "columns";
  case Source::Tables:
    return "tables";
  case Source::Views:
    return "views";
  case Source::Indexes:
    return "indexes";
  case Source::None:
    break;
  }
  return "none";
}

std::optional<PreparedKey> keyFromPrepared(const PreparedMetadata& md,
                                           std::span<const std::string_view> names) {
  if (md.pk_indexes.empty() || names.size() != md.pk_indexes.size()) {
    return std::nullopt;
  }
  const bool global = (md.flags & RowsFlags::GlobalTablesSpec) != 0;
  PreparedKey key;
  for (size_t i = 0; i < md.pk_indexes.size(); i++) {
    const size_t index = md.pk_indexes[i];
    if (index >= md.columns.size() || names[i].empty()) {
      return std::nullopt;
    }
    const ColumnSpec& spec = md.columns[index];
    const std::string_view ks = global ? md.keyspace : spec.keyspace;
    const std::string_view table = global ? md.table : spec.table;
    if (ks.empty() || table.empty() || (i > 0 && (ks != key.keyspace || table != key.table))) {
      return std::nullopt;
    }
    for (size_t j = 0; j < i; j++) {
      if (md.pk_indexes[j] == index || names[j] == names[i]) {
        return std::nullopt;
      }
    }
    key.keyspace = std::string(ks);
    key.table = std::string(table);
    key.partition_key.push_back({std::string(names[i]), typeFromProtocol(spec.type), false});
  }
  return key;
}

// ---- snapshot ----

Lookup SchemaSnapshot::find(std::string_view keyspace, std::string_view name) const {
  const auto k = keyspaces_.find(keyspace);
  if (k == keyspaces_.end()) {
    return {complete_ ? LookupStatus::Absent : LookupStatus::Unknown, nullptr};
  }
  const Keyspace& ks = *k->second;
  if (ks.dropped) {
    return {LookupStatus::Absent, nullptr};
  }
  const auto s = ks.slots.find(name);
  if (s == ks.slots.end()) {
    return {ks.complete ? LookupStatus::Absent : LookupStatus::Unknown, nullptr};
  }
  if (s->second.info) {
    return {LookupStatus::Known, s->second.info};
  }
  return {s->second.dropped ? LookupStatus::Absent : LookupStatus::Unknown, nullptr};
}

IndexLookup SchemaSnapshot::findIndex(std::string_view keyspace, std::string_view index_name) const {
  const auto k = keyspaces_.find(keyspace);
  if (k == keyspaces_.end()) {
    return {};
  }
  const auto i = k->second->indexes.find(index_name);
  if (i == k->second->indexes.end()) {
    return {};
  }
  return {true, i->second.first, i->second.second};
}

std::vector<std::shared_ptr<const TableInfo>> SchemaSnapshot::tables() const {
  std::vector<std::shared_ptr<const TableInfo>> out;
  for (const auto& [ks_name, ks] : keyspaces_) {
    for (const auto& [name, slot] : ks->slots) {
      if (slot.info) {
        out.push_back(slot.info);
      }
    }
  }
  std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
    return std::tie(a->keyspace, a->name) < std::tie(b->keyspace, b->name);
  });
  return out;
}

std::vector<std::shared_ptr<const TableInfo>> SchemaSnapshot::viewsOf(std::string_view keyspace,
                                                                      std::string_view table) const {
  std::vector<std::shared_ptr<const TableInfo>> out;
  const auto k = keyspaces_.find(keyspace);
  if (k == keyspaces_.end()) {
    return out;
  }
  for (const auto& [name, slot] : k->second->slots) {
    if (slot.info && slot.info->kind == RelationKind::View && slot.info->base_table == table) {
      out.push_back(slot.info);
    }
  }
  std::sort(out.begin(), out.end(),
            [](const auto& a, const auto& b) { return a->name < b->name; });
  return out;
}

// ---- cache: readers ----

SchemaCache::SchemaCache(CacheLimits limits)
    : limits_(limits), snapshot_(std::make_shared<const SchemaSnapshot>()) {}

std::shared_ptr<const SchemaSnapshot> SchemaCache::snapshot() const {
  std::lock_guard<std::mutex> lock(snapshot_mu_);
  return snapshot_;
}

Lookup SchemaCache::find(std::string_view keyspace, std::string_view name) const {
  return snapshot()->find(keyspace, name);
}

IndexLookup SchemaCache::findIndex(std::string_view keyspace, std::string_view index_name) const {
  return snapshot()->findIndex(keyspace, index_name);
}

CacheStats SchemaCache::stats() const {
  std::lock_guard<std::mutex> lock(mu_);
  return stats_;
}

const SchemaSnapshot& SchemaReader::current() const {
  const uint64_t g = cache_->generation();
  if (g != generation_ || !snapshot_) {
    // The generation is read first: if a writer publishes in between, the snapshot taken
    // here is newer than `g` and the next call simply fetches again.
    snapshot_ = cache_->snapshot();
    generation_ = g;
  }
  return *snapshot_;
}

Lookup SchemaReader::find(std::string_view keyspace, std::string_view name) const {
  return current().find(keyspace, name);
}

IndexLookup SchemaReader::findIndex(std::string_view keyspace, std::string_view index_name) const {
  return current().findIndex(keyspace, index_name);
}

// ---- cache: master state ----

void SchemaCache::Entry::forget() {
  key_source = KeySource::None;
  partition_key.clear();
  clustering.clear();
  is_table = false;
  is_view = false;
  base_table.clear();
  indexes.clear();
  published.reset();
}

SchemaCache::Keyspace* SchemaCache::keyspaceFor(const std::string& name, uint64_t create_ticket,
                                                bool is_virtual, bool* overflow) {
  const auto it = keyspaces_.find(name);
  if (it != keyspaces_.end()) {
    return &it->second;
  }
  // A keyspace that a later full read did not return is not brought back by older news.
  if (create_ticket == 0 || create_ticket < absent_ticket_[is_virtual ? 1 : 0] || name.empty() ||
      name.size() > limits_.max_name_bytes) {
    return nullptr;
  }
  if (keyspaces_.size() >= limits_.max_keyspaces) {
    // Make room by dropping a keyspace that holds nothing but the memory of an
    // invalidation; that memory moves to the global floor.
    for (auto k = keyspaces_.begin(); k != keyspaces_.end(); ++k) {
      if (k->second.entries.empty()) {
        floor_ = std::max({floor_, k->second.floor, k->second.absent_ticket});
        complete_[0] = complete_[1] = false;
        keyspaces_.erase(k);
        dirty_ = true;
        break;
      }
    }
    if (keyspaces_.size() >= limits_.max_keyspaces || create_ticket <= floor_) {
      stats_.overflows++;
      if (overflow) {
        *overflow = true;
      }
      return nullptr;
    }
  }
  dirty_ = true;
  Keyspace& ks = keyspaces_[name];
  ks.is_virtual = is_virtual;
  ks.dirty = true;
  return &ks;
}

void SchemaCache::forgetKeyspace(Keyspace& ks, uint64_t seq) {
  ks.entries.clear();
  ks.floor = seq;
  ks.complete = false;
  ks.dirty = true;
}

void SchemaCache::forgetEverything(uint64_t seq) {
  keyspaces_.clear();
  floor_ = seq;
  complete_[0] = complete_[1] = false;
  dirty_ = true;
}

SchemaCache::Entry* SchemaCache::entryFor(Keyspace& ks, const std::string& name,
                                          uint64_t create_ticket, bool* overflow) {
  const auto it = ks.entries.find(name);
  if (it != ks.entries.end()) {
    return &it->second;
  }
  // A name that a later read of the keyspace's columns did not return is not brought back
  // by older news.
  if (create_ticket == 0 || create_ticket < ks.absent_ticket || name.empty() ||
      name.size() > limits_.max_name_bytes) {
    return nullptr;
  }
  if (ks.entries.size() >= limits_.max_tables_per_keyspace) {
    stats_.overflows++;
    forgetKeyspace(ks, ticket());
    if (overflow) {
      *overflow = true;
    }
    return nullptr;
  }
  ks.dirty = true;
  return &ks.entries[name];
}

bool SchemaCache::buildKey(std::span<const Scan::ColumnRow*> rows,
                           std::vector<KeyColumn>& partition_key,
                           std::vector<KeyColumn>& clustering) const {
  if (rows.size() > limits_.max_key_columns) {
    return false;
  }
  std::vector<const Scan::ColumnRow*> sorted(rows.begin(), rows.end());
  std::sort(sorted.begin(), sorted.end(), [](const auto* a, const auto* b) {
    return std::tie(b->partition_key, a->position) < std::tie(a->partition_key, b->position);
  });
  std::set<std::string_view> names;
  for (const Scan::ColumnRow* row : sorted) {
    std::vector<KeyColumn>& out = row->partition_key ? partition_key : clustering;
    // Positions must be exactly 0, 1, 2, ...: a gap means a row is missing.
    if (row->position != static_cast<int32_t>(out.size()) || row->column.empty() ||
        row->column.size() > limits_.max_name_bytes || row->type.size() > limits_.max_name_bytes ||
        !names.insert(row->column).second) {
      return false;
    }
    auto type = parseCqlType(row->type);
    if (!type) {
      return false;
    }
    out.push_back({row->column, std::move(*type), row->descending});
  }
  return !partition_key.empty();
}

void SchemaCache::applyColumns(const Scan& scan, Keyspace& ks,
                               std::span<const Scan::ColumnRow*> rows) {
  std::map<std::string_view, std::vector<const Scan::ColumnRow*>> by_table;
  for (const Scan::ColumnRow* row : rows) {
    by_table[row->table].push_back(row);
  }
  for (auto& [table, table_rows] : by_table) {
    bool overflow = false;
    Entry* e = entryFor(ks, std::string(table), scan.ticket, &overflow);
    if (overflow) {
      return; // the keyspace was forgotten as a whole
    }
    if (!e || scan.ticket <= e->invalidated || scan.ticket < e->key_ticket) {
      stats_.tables_skipped_stale++;
      continue;
    }
    std::vector<KeyColumn> pk, ck;
    if (!buildKey(table_rows, pk, ck)) {
      stats_.keys_rejected++;
      pk.clear();
      ck.clear();
    }
    const KeySource source = pk.empty() ? KeySource::None : KeySource::Schema;
    if (e->key_source != source || e->partition_key != pk || e->clustering != ck) {
      if (e->key_source != KeySource::None && source != KeySource::None && e->partition_key != pk) {
        stats_.key_changes++;
      }
      e->key_source = source;
      e->partition_key = std::move(pk);
      e->clustering = std::move(ck);
      e->published.reset();
      ks.dirty = true;
    }
    if (e->dropped) {
      e->dropped = false;
      ks.dirty = true;
    }
    e->key_ticket = scan.ticket;
  }
  // What the read covered and did not return has no columns, so it does not exist.
  for (auto it = ks.entries.begin(); it != ks.entries.end();) {
    Entry& e = it->second;
    if ((scan.scope.name && it->first != *scan.scope.name) || by_table.count(it->first) ||
        scan.ticket <= e.invalidated) {
      ++it;
      continue;
    }
    if (scan.ticket < std::max({e.key_ticket, e.table_ticket, e.view_ticket, e.index_ticket})) {
      // Something newer than this read says otherwise; only withdraw what is older.
      if (scan.ticket >= e.key_ticket && e.key_source != KeySource::None) {
        e.key_source = KeySource::None;
        e.partition_key.clear();
        e.clustering.clear();
        e.published.reset();
        ks.dirty = true;
      }
      ++it;
      continue;
    }
    ks.dirty = true;
    if (scan.scope.name) {
      // A read of one table cannot make the keyspace complete, so remember the absence.
      e.forget();
      e.dropped = true;
      e.key_ticket = e.table_ticket = e.view_ticket = e.index_ticket = scan.ticket;
      ++it;
    } else {
      it = ks.entries.erase(it);
    }
  }
  if (!scan.scope.name) {
    ks.absent_ticket = std::max(ks.absent_ticket, scan.ticket);
    if (!ks.complete) {
      ks.complete = true;
      ks.dirty = true;
    }
  }
}

void SchemaCache::applyNames(const Scan& scan, Keyspace& ks, std::span<const Scan::NameRow*> rows) {
  const bool views = scan.source == Source::Views;
  std::set<std::string_view> seen;
  for (const Scan::NameRow* row : rows) {
    if (views && (row->base_table.empty() || row->base_table.size() > limits_.max_name_bytes)) {
      continue;
    }
    seen.insert(row->name);
    bool overflow = false;
    Entry* e = entryFor(ks, row->name, scan.ticket, &overflow);
    if (overflow) {
      return;
    }
    if (!e || scan.ticket <= e->invalidated ||
        scan.ticket < (views ? e->view_ticket : e->table_ticket)) {
      stats_.tables_skipped_stale++;
      continue;
    }
    (views ? e->view_ticket : e->table_ticket) = scan.ticket;
    bool& flag = views ? e->is_view : e->is_table;
    if (!flag || e->dropped || (views && e->base_table != row->base_table)) {
      flag = true;
      e->dropped = false;
      if (views) {
        e->base_table = row->base_table;
      }
      e->published.reset();
      ks.dirty = true;
    }
  }
  for (auto it = ks.entries.begin(); it != ks.entries.end();) {
    Entry& e = it->second;
    bool& flag = views ? e.is_view : e.is_table;
    uint64_t& fact_ticket = views ? e.view_ticket : e.table_ticket;
    if ((scan.scope.name && it->first != *scan.scope.name) || seen.count(it->first) || !flag ||
        scan.ticket <= e.invalidated || scan.ticket < fact_ticket) {
      ++it;
      continue;
    }
    flag = false;
    e.base_table.clear();
    fact_ticket = scan.ticket;
    e.published.reset();
    ks.dirty = true;
    if (e.empty() && e.invalidated == 0) {
      it = ks.entries.erase(it);
    } else {
      ++it;
    }
  }
}

void SchemaCache::applyIndexes(const Scan& scan, Keyspace& ks,
                               std::span<const Scan::IndexRow*> rows) {
  std::map<std::string_view, std::vector<IndexInfo>> by_table;
  for (const Scan::IndexRow* row : rows) {
    if (row->index.name.empty() || row->index.name.size() > limits_.max_name_bytes ||
        row->index.kind.size() > limits_.max_name_bytes ||
        row->index.target.size() > limits_.max_name_bytes) {
      continue;
    }
    std::vector<IndexInfo>& list = by_table[row->table];
    if (list.size() < limits_.max_indexes_per_table) {
      list.push_back(row->index);
    }
  }
  for (auto& [table, list] : by_table) {
    std::sort(list.begin(), list.end(),
              [](const IndexInfo& a, const IndexInfo& b) { return a.name < b.name; });
    bool overflow = false;
    Entry* e = entryFor(ks, std::string(table), scan.ticket, &overflow);
    if (overflow) {
      return;
    }
    if (!e || scan.ticket <= e->invalidated || scan.ticket < e->index_ticket) {
      stats_.tables_skipped_stale++;
      continue;
    }
    e->index_ticket = scan.ticket;
    if (e->indexes != list || e->dropped) {
      e->indexes = std::move(list);
      e->dropped = false;
      e->published.reset();
      ks.dirty = true;
    }
  }
  for (auto it = ks.entries.begin(); it != ks.entries.end();) {
    Entry& e = it->second;
    if ((scan.scope.name && it->first != *scan.scope.name) || by_table.count(it->first) ||
        e.indexes.empty() || scan.ticket <= e.invalidated || scan.ticket < e.index_ticket) {
      ++it;
      continue;
    }
    e.indexes.clear();
    e.index_ticket = scan.ticket;
    e.published.reset();
    ks.dirty = true;
    if (e.empty() && e.invalidated == 0) {
      it = ks.entries.erase(it);
    } else {
      ++it;
    }
  }
}

void SchemaCache::apply(const Scan& scan) {
  if (scan.source == Source::None || scan.ticket == 0 ||
      (scan.scope.name && !scan.scope.keyspace)) {
    return;
  }
  struct Group {
    std::vector<const Scan::ColumnRow*> columns;
    std::vector<const Scan::NameRow*> names;
    std::vector<const Scan::IndexRow*> indexes;
  };
  std::map<std::string, Group> groups;
  const auto covered = [&](const std::string& ks, const std::string& name) {
    return !ks.empty() && !name.empty() && ks.size() <= limits_.max_name_bytes &&
           name.size() <= limits_.max_name_bytes &&
           (!scan.scope.keyspace || *scan.scope.keyspace == ks) &&
           (!scan.scope.name || *scan.scope.name == name);
  };
  // A row outside the scope the scan claims means the scan is not what it says it is.
  for (const auto& row : scan.columns) {
    if (scan.source != Source::Columns || !covered(row.keyspace, row.table)) {
      return;
    }
    groups[row.keyspace].columns.push_back(&row);
  }
  for (const auto& row : scan.names) {
    if ((scan.source != Source::Tables && scan.source != Source::Views) ||
        !covered(row.keyspace, row.name)) {
      return;
    }
    groups[row.keyspace].names.push_back(&row);
  }
  for (const auto& row : scan.indexes) {
    if (scan.source != Source::Indexes || !covered(row.keyspace, row.table)) {
      return;
    }
    groups[row.keyspace].indexes.push_back(&row);
  }

  std::lock_guard<std::mutex> lock(mu_);
  if (scan.ticket <= floor_) {
    stats_.scans_stale++;
    return;
  }
  stats_.scans_applied++;
  // Keyspaces to visit: those with rows, and those the scope covers that returned none.
  std::set<std::string> visit;
  for (const auto& [name, group] : groups) {
    visit.insert(name);
  }
  if (scan.scope.keyspace) {
    visit.insert(*scan.scope.keyspace);
  } else {
    for (const auto& [name, ks] : keyspaces_) {
      if (ks.is_virtual == scan.is_virtual) {
        visit.insert(name);
      }
    }
  }
  const bool full_columns = scan.source == Source::Columns && !scan.scope.keyspace;
  bool all_stored = true;
  for (const std::string& name : visit) {
    const auto g = groups.find(name);
    const bool has_rows = g != groups.end();
    // A keyspace is only ever created for rows the server sent, never for an empty answer.
    bool overflow = false;
    Keyspace* ks = keyspaceFor(name, has_rows ? scan.ticket : 0, scan.is_virtual, &overflow);
    all_stored = all_stored && !overflow;
    if (!ks) {
      continue;
    }
    if (scan.ticket <= ks->floor) {
      stats_.tables_skipped_stale++;
      continue;
    }
    if (has_rows && (ks->dropped || ks->is_virtual != scan.is_virtual)) {
      ks->dropped = false;
      ks->is_virtual = scan.is_virtual;
      ks->dirty = true;
      for (auto& [entry_name, e] : ks->entries) {
        e.published.reset();
      }
    }
    std::vector<const Scan::ColumnRow*> columns;
    std::vector<const Scan::NameRow*> names;
    std::vector<const Scan::IndexRow*> indexes;
    if (has_rows) {
      columns = g->second.columns;
      names = g->second.names;
      indexes = g->second.indexes;
    }
    switch (scan.source) {
    case Source::Columns:
      applyColumns(scan, *ks, columns);
      break;
    case Source::Tables:
    case Source::Views:
      applyNames(scan, *ks, names);
      break;
    case Source::Indexes:
      applyIndexes(scan, *ks, indexes);
      break;
    case Source::None:
      break;
    }
  }
  if (full_columns) {
    const size_t v = scan.is_virtual ? 1 : 0;
    absent_ticket_[v] = std::max(absent_ticket_[v], scan.ticket);
    if (complete_[v] != all_stored) {
      complete_[v] = all_stored;
      dirty_ = true;
    }
  }
  publish();
}

void SchemaCache::learnPrepared(const PreparedKey& key, uint64_t ticket) {
  if (ticket == 0 || key.partition_key.empty() ||
      key.partition_key.size() > limits_.max_key_columns) {
    return;
  }
  for (const KeyColumn& c : key.partition_key) {
    if (c.name.empty() || c.name.size() > limits_.max_name_bytes) {
      return;
    }
  }
  std::lock_guard<std::mutex> lock(mu_);
  if (ticket <= floor_) {
    return;
  }
  Keyspace* ks = keyspaceFor(key.keyspace, ticket, false, nullptr);
  if (!ks || ticket <= ks->floor) {
    publish();
    return;
  }
  Entry* e = entryFor(*ks, key.table, ticket, nullptr);
  if (!e || ticket <= e->invalidated) {
    publish();
    return;
  }
  const auto same = [&]() {
    if (e->partition_key.size() != key.partition_key.size()) {
      return false;
    }
    for (size_t i = 0; i < key.partition_key.size(); i++) {
      if (e->partition_key[i].name != key.partition_key[i].name ||
          !sameColumnType(e->partition_key[i].type, key.partition_key[i].type)) {
        return false;
      }
    }
    return true;
  };
  // The schema that was read and the server's current view of the table disagree: a change
  // was missed. Neither is trusted until the schema is read again.
  const auto conflict = [&]() {
    stats_.prepared_conflicts++;
    e->forget();
    e->invalidated = this->ticket();
    e->dropped = false;
    ks->dirty = true;
    publish();
  };
  if (ticket >= e->key_ticket) {
    if (e->key_source == KeySource::Schema) {
      if (!same()) {
        conflict();
        return;
      }
    } else if (e->key_source == KeySource::Prepared && same()) {
      e->key_ticket = ticket;
    } else {
      if (e->key_source == KeySource::Prepared) {
        stats_.key_changes++;
      }
      stats_.prepared_learned++;
      e->key_source = KeySource::Prepared;
      e->partition_key = key.partition_key;
      e->clustering.clear();
      e->key_ticket = ticket;
      e->published.reset();
      ks->dirty = true;
    }
  }
  if (key.written && ticket >= e->table_ticket && ticket >= e->view_ticket) {
    if (e->is_view) {
      conflict(); // a view does not accept writes: the name was reused for a table
      return;
    }
    if (!e->is_table) {
      e->is_table = true;
      e->published.reset();
      ks->dirty = true;
    }
    e->table_ticket = ticket;
  }
  if (e->dropped || ks->dropped) {
    e->dropped = false;
    ks->dropped = false;
    ks->dirty = true;
  }
  publish();
}

void SchemaCache::onSchemaChange(const SchemaChange& change) {
  std::lock_guard<std::mutex> lock(mu_);
  const bool table = change.target == "TABLE";
  const bool keyspace = change.target == "KEYSPACE";
  if (change.target == "TYPE" || change.target == "FUNCTION" || change.target == "AGGREGATE" ||
      (keyspace && change.change_type == "UPDATED")) {
    // None of these can change which columns form a key: ALTER KEYSPACE changes
    // replication and durability only, and the cache stores type names, not definitions.
    stats_.ignored_changes++;
    return;
  }
  stats_.invalidations++;
  const uint64_t seq = ticket();
  const bool dropped = change.change_type == "DROPPED";
  const bool known_keyspace = keyspaces_.count(std::string(change.keyspace)) != 0;
  Keyspace* ks =
      change.keyspace.empty() ? nullptr : keyspaceFor(std::string(change.keyspace), seq, false, nullptr);
  if (ks && !known_keyspace && table && complete_[0]) {
    // The whole schema had been read and showed no tables in this keyspace, so the table
    // this change names is the only one it can have.
    ks->complete = true;
    ks->absent_ticket = absent_ticket_[0];
  }
  if (!ks) {
    // No keyspace named, or no room to remember this one: forget everything.
    forgetEverything(seq);
    publish();
    return;
  }
  if (!table || change.name.empty()) {
    // CREATED / DROPPED KEYSPACE, or a target this library does not know.
    forgetKeyspace(*ks, seq);
    ks->dropped = keyspace && dropped;
    publish();
    return;
  }
  const std::string name(change.name);
  Entry* e = entryFor(*ks, name, seq, nullptr);
  if (!e) {
    if (ks->floor < seq) {
      forgetKeyspace(*ks, ticket());
    }
    ks->dropped = false;
    publish();
    return;
  }
  e->forget();
  e->invalidated = seq;
  e->dropped = dropped;
  ks->dropped = false;
  ks->dirty = true;
  if (change.change_type != "CREATED") {
    // A renamed key column of the base table is renamed in its views too.
    for (auto& [view_name, view] : ks->entries) {
      if (view.is_view && view.base_table == name) {
        view.forget();
        view.invalidated = seq;
        view.dropped = false;
      }
    }
  }
  publish();
}

void SchemaCache::invalidateAll() {
  std::lock_guard<std::mutex> lock(mu_);
  stats_.invalidations++;
  forgetEverything(ticket());
  publish();
}

void SchemaCache::publish() {
  bool dirty = dirty_;
  for (const auto& [name, ks] : keyspaces_) {
    dirty = dirty || ks.dirty || !ks.published;
  }
  if (!dirty) {
    return;
  }
  auto snap = std::make_shared<SchemaSnapshot>();
  snap->complete_ = complete_[0] && complete_[1];
  for (auto& [ks_name, ks] : keyspaces_) {
    if (ks.dirty || !ks.published) {
      auto view = std::make_shared<SchemaSnapshot::Keyspace>();
      view->complete = ks.complete;
      view->dropped = ks.dropped;
      for (auto& [name, e] : ks.entries) {
        if (e.empty()) {
          view->slots.emplace(name, SchemaSnapshot::Slot{nullptr, e.dropped});
          continue;
        }
        if (!e.published) {
          auto info = std::make_shared<TableInfo>();
          info->keyspace = ks_name;
          info->name = name;
          info->is_virtual = ks.is_virtual;
          info->kind = e.is_view    ? RelationKind::View
                       : e.is_table ? RelationKind::Table
                                    : RelationKind::Unknown;
          info->base_table = e.is_view ? e.base_table : std::string();
          info->key_source = e.key_source;
          info->partition_key = e.partition_key;
          info->clustering_known = e.key_source == KeySource::Schema;
          info->clustering = e.clustering;
          info->indexes = e.indexes;
          e.published = std::move(info);
        }
        view->slots.emplace(name, SchemaSnapshot::Slot{e.published, false});
        for (const IndexInfo& index : e.indexes) {
          view->indexes.emplace(index.name, std::make_pair(name, index));
        }
      }
      ks.published = std::move(view);
      ks.dirty = false;
    }
    snap->keyspaces_.emplace(ks_name, ks.published);
  }
  dirty_ = false;
  {
    std::lock_guard<std::mutex> lock(snapshot_mu_);
    snapshot_ = std::move(snap);
  }
  generation_.fetch_add(1, std::memory_order_acq_rel);
}

} // namespace cql::schema
