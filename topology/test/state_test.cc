#include <thread>

#include "cql_topology/state.h"
#include "test.h"

using namespace cql;
using namespace cql::topology;

namespace {

IpAddress ip(const char* s) { return *IpAddress::parse(s); }
HostId hid(uint8_t n) {
  HostId h;
  h.bytes.fill(n);
  return h;
}

} // namespace

TEST(address_parse_and_format) {
  CHECK_EQ(ip("192.0.2.7").toString(), std::string("192.0.2.7"));
  CHECK_EQ(ip("192.0.2.7").size(), size_t{4});
  CHECK_EQ(ip("2001:db8::1").toString(), std::string("2001:db8::1"));
  CHECK_EQ(ip("2001:db8::1").size(), size_t{16});
  CHECK(!IpAddress::parse("").has_value());
  CHECK(!IpAddress::parse("300.1.1.1").has_value());
  CHECK(!IpAddress::parse("example.com").has_value());
  CHECK(!IpAddress::parse("[2001:db8::1]").has_value());
  CHECK(ip("0.0.0.0").isUnspecified());
  CHECK(ip("::").isUnspecified());
  CHECK(!ip("::1").isUnspecified());
  // An IPv4 address and its 16-byte IPv4-mapped form are different values, as on the wire.
  CHECK(!(ip("192.0.2.7") == ip("::ffff:192.0.2.7")));
  const uint8_t three[] = {1, 2, 3};
  CHECK(!IpAddress::fromBytes(three).has_value());

  const auto h = HostId::parse("3C994460-f9cf-11f1-8d01-0f53db1d9796");
  CHECK(h.has_value());
  CHECK_EQ(h->toString(), std::string("3c994460-f9cf-11f1-8d01-0f53db1d9796"));
  CHECK_EQ(int{h->bytes[0]}, 0x3c);
  CHECK_EQ(int{h->bytes[15]}, 0x96);
  CHECK(!HostId::parse("3c994460f9cf11f18d010f53db1d9796").has_value());
  CHECK(!HostId::parse("3c994460-f9cf-11f1-8d01-0f53db1d979g").has_value());
  CHECK(!HostId::parse("3c994460-f9cf-11f1-8d01_0f53db1d9796").has_value());
}

TEST(snapshot_validation) {
  std::string error;
  CHECK(TopologySnapshot::make(IpAddress{}, 9042, {}, &error) == nullptr);
  CHECK(!error.empty());
  CHECK(TopologySnapshot::make(ip("0.0.0.0"), 9042, {}, &error) == nullptr);
  CHECK(TopologySnapshot::make(ip("10.0.0.1"), 0, {}, &error) == nullptr);
  CHECK(TopologySnapshot::make(ip("10.0.0.1"), 9042, {{hid(1), {0, {}, {}}}}, &error) == nullptr);
  CHECK(TopologySnapshot::make(ip("10.0.0.1"), 9042, {{hid(1), {9042, {}, ip("0.0.0.0")}}}, &error) ==
        nullptr);
  // Two nodes at one endpoint would be one host to a driver: on the contact address ...
  error.clear();
  CHECK(TopologySnapshot::make(ip("10.0.0.1"), 9042, {{hid(1), {19001, {}, {}}}, {hid(2), {19001, {}, {}}}},
                               &error) == nullptr);
  CHECK(error.find("19001") != std::string::npos);
  // ... and on an address of their own.
  error.clear();
  CHECK(TopologySnapshot::make(ip("10.0.0.1"), 9042,
                               {{hid(1), {9042, {}, ip("10.0.0.11")}}, {hid(2), {9042, {}, ip("10.0.0.11")}}},
                               &error) == nullptr);
  CHECK(error.find("10.0.0.11") != std::string::npos);
  // A node advertised at the contact endpoint itself is refused (Java would drop it as a
  // peer), whether the address is spelled out or defaulted.
  error.clear();
  CHECK(TopologySnapshot::make(ip("10.0.0.1"), 9042, {{hid(1), {9042, {}, {}}}}, &error) == nullptr);
  CHECK(error.find("contact endpoint") != std::string::npos);
  CHECK(TopologySnapshot::make(ip("10.0.0.1"), 9042, {{hid(1), {9042, {}, ip("10.0.0.1")}}}, &error) ==
        nullptr);
  // No nodes at all is a valid (if useless) snapshot.
  CHECK(TopologySnapshot::make(ip("10.0.0.1"), 9042, {}) != nullptr);
}

TEST(snapshot_address_per_node) {
  // The default deployment: an address per node, one shared port, a separate contact address.
  const auto s = TopologySnapshot::make(
      ip("10.0.0.1"), 9042,
      {{hid(1), {9042, Endpoint{ip("10.1.0.1"), 9042}, ip("10.0.0.11")}},
       {hid(2), {9042, Endpoint{ip("10.1.0.2"), 0}, ip("10.0.0.12")}},
       {hid(3), {9042, {}, ip("2001:db8::13")}}});
  CHECK(s != nullptr);
  CHECK(s->addressPerNode());
  CHECK(s->allOnContactPort());
  CHECK(s->contactAddress() == ip("10.0.0.1"));
  CHECK(s->vip() == ip("10.0.0.1"));
  CHECK_EQ(s->contactPort(), 9042);
  CHECK(s->find(hid(1))->address == ip("10.0.0.11"));
  CHECK_EQ(s->find(hid(1))->port, 9042);
  CHECK(s->find(hid(3))->address == ip("2001:db8::13"));
  CHECK(s->find(hid(4)) == nullptr);
  CHECK(s->findByNative(ip("10.1.0.1"), 9042) == hid(1));
  CHECK(s->findByNative(ip("10.1.0.1"), 0) == hid(1));
  CHECK(!s->findByNative(ip("10.1.0.1"), 9999).has_value());
  CHECK(s->findByNative(ip("10.1.0.2"), 1234) == hid(2)); // configured without a port
  CHECK(!s->findByNative(ip("10.1.0.3"), 9042).has_value());

  // An address per node on a port other than the contact port: fine for clients that read
  // peers_v2, not for legacy-only ones.
  const auto other_port = TopologySnapshot::make(
      ip("10.0.0.1"), 9042, {{hid(1), {9142, {}, ip("10.0.0.11")}}, {hid(2), {9142, {}, ip("10.0.0.12")}}});
  CHECK(other_port->addressPerNode());
  CHECK(!other_port->allOnContactPort());
}

TEST(snapshot_port_per_node) {
  // One address, a port per node: the map before address-per-node. Still accepted, and
  // an empty node address means the contact address.
  const auto s = TopologySnapshot::make(ip("2001:db8::1"), 9042,
                                        {{hid(1), {19001, {}, {}}}, {hid(2), {19002, {}, {}}}});
  CHECK(s != nullptr);
  CHECK(!s->addressPerNode());
  CHECK(!s->allOnContactPort());
  CHECK(s->find(hid(1))->address == ip("2001:db8::1"));
  CHECK_EQ(s->find(hid(2))->port, 19002);

  // Mixed: two nodes behind one address on different ports, one on an address of its own.
  // Accepted, but not address-per-node.
  const auto mixed = TopologySnapshot::make(
      ip("10.0.0.1"), 9042,
      {{hid(1), {9042, {}, ip("10.0.0.11")}}, {hid(2), {9043, {}, ip("10.0.0.11")}}, {hid(3), {9042, {}, ip("10.0.0.13")}}});
  CHECK(mixed != nullptr);
  CHECK(!mixed->addressPerNode());
  // A single node that shares the contact address on another port is not address-per-node
  // either: a driver that ignores ports cannot tell it from the contact point.
  const auto shares_contact =
      TopologySnapshot::make(ip("10.0.0.1"), 9042, {{hid(1), {19001, {}, ip("10.0.0.1")}}, {hid(2), {9042, {}, ip("10.0.0.12")}}});
  CHECK(shares_contact != nullptr);
  CHECK(!shares_contact->addressPerNode());
}

TEST(state_snapshot_swap) {
  const auto a = TopologySnapshot::make(ip("10.0.0.1"), 9042, {{hid(1), {19001, {}, {}}}});
  const auto b = TopologySnapshot::make(ip("10.0.0.1"), 9042, {{hid(2), {19002, {}, {}}}});
  TopologyState state(a);
  const auto held = state.snapshot();
  CHECK(held == a);
  const uint64_t g = state.generation();
  state.setSnapshot(b);
  CHECK(state.snapshot() == b);
  CHECK(state.generation() == g + 1);
  // A reader that took the old snapshot keeps a consistent view.
  CHECK(held->find(hid(1)) != nullptr);
  state.setSnapshot(nullptr);
  CHECK(state.snapshot() == b);
}

TEST(state_directory) {
  TopologyState state(TopologySnapshot::make(ip("10.0.0.1"), 9042, {}));
  CHECK(!state.lookupNative(ip("10.1.0.1"), 9042).has_value());
  CHECK(state.learn(hid(1), {ip("10.1.0.1"), 9042}, ip("10.2.0.1")));
  CHECK(state.learn(hid(2), {ip("10.1.0.2"), 9042}, ip("10.2.0.2")));
  CHECK(state.lookupNative(ip("10.1.0.1"), 9042) == hid(1));
  CHECK(state.lookupNative(ip("10.1.0.1"), 0) == hid(1));
  CHECK(!state.lookupNative(ip("10.1.0.1"), 9043).has_value());
  CHECK(state.lookupInternode(ip("10.2.0.2")) == hid(2));
  CHECK(!state.lookupInternode(ip("10.1.0.2")).has_value());
  CHECK_EQ(state.learnedHosts(), size_t{2});

  // A legacy peers row (no port) does not make the directory forget the port.
  CHECK(state.learn(hid(1), {ip("10.1.0.1"), 0}, IpAddress{}));
  CHECK(!state.lookupNative(ip("10.1.0.1"), 9043).has_value());
  CHECK(state.lookupInternode(ip("10.2.0.1")) == hid(1));

  // A host learned without a port matches any event port.
  CHECK(state.learn(hid(3), {ip("10.1.0.3"), 0}, IpAddress{}));
  CHECK(state.lookupNative(ip("10.1.0.3"), 9042) == hid(3));
  // ... until its port is learned.
  CHECK(state.learn(hid(3), {ip("10.1.0.3"), 9142}, IpAddress{}));
  CHECK(!state.lookupNative(ip("10.1.0.3"), 9042).has_value());
  CHECK(state.lookupNative(ip("10.1.0.3"), 9142) == hid(3));

  // A node that comes back with a new address: the old address stops resolving.
  CHECK(state.learn(hid(1), {ip("10.1.0.9"), 9042}, ip("10.2.0.9")));
  CHECK(!state.lookupNative(ip("10.1.0.1"), 9042).has_value());
  CHECK(!state.lookupInternode(ip("10.2.0.1")).has_value());
  CHECK(state.lookupNative(ip("10.1.0.9"), 9042) == hid(1));

  // An address reused by another host goes to the new owner.
  CHECK(state.learn(hid(4), {ip("10.1.0.2"), 9042}, ip("10.2.0.2")));
  CHECK(state.lookupNative(ip("10.1.0.2"), 9042) == hid(4));
  CHECK(state.lookupInternode(ip("10.2.0.2")) == hid(4));

  // Several nodes on one address, told apart by port.
  CHECK(state.learn(hid(5), {ip("10.1.0.50"), 9042}, IpAddress{}));
  CHECK(state.learn(hid(6), {ip("10.1.0.50"), 9043}, IpAddress{}));
  CHECK(state.lookupNative(ip("10.1.0.50"), 9042) == hid(5));
  CHECK(state.lookupNative(ip("10.1.0.50"), 9043) == hid(6));
  CHECK(!state.lookupNative(ip("10.1.0.50"), 0).has_value()); // ambiguous

  // Unspecified addresses carry no information.
  CHECK(state.learn(hid(7), {ip("0.0.0.0"), 9042}, IpAddress{}));
  CHECK(!state.lookupNative(ip("0.0.0.0"), 9042).has_value());
}

TEST(state_directory_bound) {
  StateLimits limits;
  limits.max_learned_hosts = 3;
  TopologyState state(TopologySnapshot::make(ip("10.0.0.1"), 9042, {}), limits);
  for (uint8_t i = 1; i <= 3; i++) {
    CHECK(state.learn(hid(i), {ip(("10.1.0." + std::to_string(i)).c_str()), 9042}, IpAddress{}));
  }
  CHECK(!state.learn(hid(4), {ip("10.1.0.4"), 9042}, IpAddress{}));
  CHECK_EQ(state.learnedHosts(), size_t{3});
  CHECK(!state.lookupNative(ip("10.1.0.4"), 9042).has_value());
  // Known hosts can still be updated.
  CHECK(state.learn(hid(2), {ip("10.1.0.22"), 9042}, IpAddress{}));
  CHECK(state.lookupNative(ip("10.1.0.22"), 9042) == hid(2));
}

TEST(state_prepared_registry) {
  StateLimits limits;
  limits.max_prepared = 2;
  TopologyState state(TopologySnapshot::make(ip("10.0.0.1"), 9042, {}), limits);
  const uint8_t a[] = {1, 2, 3}, b[] = {4, 5, 6}, c[] = {7, 8, 9};
  CHECK_EQ(state.preparedCount(), size_t{0});
  CHECK(state.findPrepared(a) == nullptr);
  CHECK(state.registerPrepared(a, {Table::Peers, {{"peer", 0x10}}}));
  CHECK(state.registerPrepared(b, {Table::Local, {}}));
  CHECK_EQ(state.preparedCount(), size_t{2});
  CHECK(!state.registerPrepared(c, {Table::PeersV2, {}}));
  CHECK(state.findPrepared(c) == nullptr);
  // Re-preparing a known statement is not growth.
  CHECK(state.registerPrepared(a, {Table::Peers, {{"peer", 0x10}, {"host_id", 0x0c}}}));
  CHECK_EQ(state.findPrepared(a)->columns.size(), size_t{2});
  CHECK(state.findPrepared(b)->table == Table::Local);
}

TEST(state_concurrent_use) {
  // Several "workers" learning, looking up, registering and swapping snapshots at once.
  // Meaningful under TSan / ASan; here it only checks the final state.
  auto make = [](uint16_t base) {
    TopologySnapshot::Nodes nodes;
    for (uint8_t i = 1; i <= 8; i++) {
      nodes[hid(i)] = {static_cast<uint16_t>(base + i), std::nullopt, {}};
    }
    return TopologySnapshot::make(ip("10.0.0.1"), 9042, std::move(nodes));
  };
  TopologyState state(make(19000));
  std::vector<std::thread> threads;
  std::atomic<int> bad{0};
  for (int t = 0; t < 4; t++) {
    threads.emplace_back([&state, &bad, &make, t] {
      for (int n = 0; n < 2000; n++) {
        const uint8_t i = static_cast<uint8_t>(1 + (n + t) % 8);
        const IpAddress a = ip(("10.1.0." + std::to_string(i)).c_str());
        state.learn(hid(i), {a, 9042}, IpAddress{});
        const auto found = state.lookupNative(a, 9042);
        if (!found || !(*found == hid(i))) {
          bad++;
        }
        const auto snapshot = state.snapshot();
        const NodeConfig* node = snapshot->find(hid(i));
        if (node == nullptr || (node->port != 19000 + i && node->port != 20000 + i)) {
          bad++;
        }
        if (n % 100 == 0) {
          state.setSnapshot(make(t % 2 ? 19000 : 20000));
        }
        const uint8_t id[] = {i};
        state.registerPrepared(id, {Table::PeersV2, {}});
        if (state.preparedCount() > 0 && state.findPrepared(id) == nullptr) {
          bad++;
        }
      }
    });
  }
  for (auto& th : threads) {
    th.join();
  }
  CHECK_EQ(bad.load(), 0);
  CHECK_EQ(state.learnedHosts(), size_t{8});
  CHECK_EQ(state.preparedCount(), size_t{8});
}
