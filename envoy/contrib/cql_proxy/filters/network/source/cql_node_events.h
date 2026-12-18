#pragma once

#include <vector>

#include "envoy/common/pure.h"
#include "envoy/thread_local/thread_local_object.h"

#include "absl/container/flat_hash_set.h"
#include "contrib/cql_proxy/filters/network/source/cql_node_map.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

/**
 * Gets told when nodes come, go, fail and recover. A connection whose client has sent REGISTER.
 */
class NodeEventSubscriber {
public:
  virtual ~NodeEventSubscriber() = default;

  virtual void onNodeChanges(const std::vector<NodeChange>& changes) PURE;
};

/**
 * The subscribers of one worker thread. Used on that thread only.
 */
class NodeEventHub : public ThreadLocal::ThreadLocalObject {
public:
  void subscribe(NodeEventSubscriber& subscriber) { subscribers_.insert(&subscriber); }
  void unsubscribe(NodeEventSubscriber& subscriber) { subscribers_.erase(&subscriber); }
  size_t subscribers() const { return subscribers_.size(); }

  void deliver(const std::vector<NodeChange>& changes) {
    // Writing to a connection can end it, and with it its subscription.
    const std::vector<NodeEventSubscriber*> current(subscribers_.begin(), subscribers_.end());
    for (NodeEventSubscriber* subscriber : current) {
      if (subscribers_.contains(subscriber)) {
        subscriber->onNodeChanges(changes);
      }
    }
  }

private:
  absl::flat_hash_set<NodeEventSubscriber*> subscribers_;
};

/**
 * Where a connection finds the hub of its thread.
 */
class NodeEventSource {
public:
  virtual ~NodeEventSource() = default;

  // The hub of the calling thread. Null if no events are sent.
  virtual NodeEventHub* hub() PURE;
};

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
