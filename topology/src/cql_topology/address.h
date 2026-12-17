// Value types for the topology rewriter: IP addresses, Cassandra host ids, endpoints.
#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include "cql_codec/types.h"

namespace cql::topology {

// An IPv4 or IPv6 address in network byte order, as a CQL `inet` value carries it.
class IpAddress {
public:
  IpAddress() = default;
  // 4 or 16 raw bytes; anything else gives nullopt.
  static std::optional<IpAddress> fromBytes(Bytes b);
  // Textual IPv4 ("192.0.2.1") or IPv6 ("2001:db8::1", no brackets, no zone).
  static std::optional<IpAddress> parse(std::string_view text);

  // A view into this object; not available on temporaries.
  Bytes bytes() const& { return {b_.data(), size_}; }
  Bytes bytes() const&& = delete;
  size_t size() const { return size_; }
  bool empty() const { return size_ == 0; }
  bool isV4() const { return size_ == 4; }
  // 0.0.0.0 or ::
  bool isUnspecified() const;
  std::string toString() const;

  bool operator==(const IpAddress& o) const {
    return size_ == o.size_ && std::memcmp(b_.data(), o.b_.data(), size_) == 0;
  }
  size_t hash() const;

private:
  std::array<uint8_t, 16> b_{};
  uint8_t size_ = 0;
};

// A Cassandra host_id (UUID), 16 bytes as on the wire.
struct HostId {
  std::array<uint8_t, 16> bytes{};

  // 16 raw bytes; anything else gives nullopt.
  static std::optional<HostId> fromBytes(Bytes b);
  // "8-4-4-4-12" hex form, either case.
  static std::optional<HostId> parse(std::string_view text);
  std::string toString() const;

  bool operator==(const HostId& o) const { return bytes == o.bytes; }
  bool operator<(const HostId& o) const { return bytes < o.bytes; }
  size_t hash() const;
};

// Address and port. Port 0 means "not known".
struct Endpoint {
  IpAddress address;
  int32_t port = 0;
  bool operator==(const Endpoint& o) const { return address == o.address && port == o.port; }
};

struct IpAddressHash {
  size_t operator()(const IpAddress& a) const { return a.hash(); }
};
struct HostIdHash {
  size_t operator()(const HostId& h) const { return h.hash(); }
};
struct EndpointHash {
  size_t operator()(const Endpoint& e) const {
    return e.address.hash() * 1000003u ^ std::hash<int32_t>()(e.port);
  }
};

} // namespace cql::topology
