#include "cql_analyzer/cache.h"

namespace cql::analyzer {

size_t PreparedStatement::memoryUsage() const {
  size_t n = sizeof(PreparedStatement) + keyspace.capacity() + table.capacity() +
             (bind_columns.capacity() + partition_key.capacity()) * sizeof(KeyColumn) +
             key.components.capacity() * sizeof(KeyComponent);
  for (const KeyColumn& c : bind_columns) {
    n += c.name.capacity();
  }
  for (const KeyComponent& c : key.components) {
    n += c.column.capacity() + c.operands.capacity() * sizeof(Operand);
  }
  // The analysis is usually shared with nothing else that is cached.
  return n + (analysis ? analysis->memoryUsage() : 0);
}

std::shared_ptr<const PreparedStatement> makePreparedStatement(std::shared_ptr<const Analysis> analysis,
                                                              const Prepared& prepared) {
  auto out = std::make_shared<PreparedStatement>();
  out->analysis = std::move(analysis);
  const PreparedMetadata& m = prepared.metadata;
  out->keyspace = std::string(m.keyspace);
  out->table = std::string(m.table);
  out->bind_columns.reserve(m.columns.size());
  for (const ColumnSpec& c : m.columns) {
    out->bind_columns.push_back({std::string(c.name), valueTypeFromProtocol(c.type)});
  }
  const Analysis* a = out->analysis.get();
  if (a == nullptr || !a->parseable) {
    out->key.reason = "the statement is unparseable";
  } else if (a->isBatch()) {
    out->key.reason = "a batch has no single partition key";
  } else if (auto key = partitionKeyFromPrepared(a->statement, m)) {
    out->partition_key = std::move(*key);
    out->key = restrictPartitionKey(a->statement, out->partition_key);
  } else {
    out->key.reason = "the PREPARED result does not reveal the partition key";
  }
  return out;
}

} // namespace cql::analyzer
