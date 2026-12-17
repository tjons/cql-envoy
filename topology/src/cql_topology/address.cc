#include "cql_topology/address.h"

#include <arpa/inet.h>

namespace cql::topology {

namespace {

size_t fnv1a(const uint8_t* p, size_t n) {
  uint64_t h = 1469598103934665603ull;
  for (size_t i = 0; i < n; i++) {
    h = (h ^ p[i]) * 1099511628211ull;
  }
  return static_cast<size_t>(h);
}

int hexDigit(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

} // namespace

std::optional<IpAddress> IpAddress::fromBytes(Bytes b) {
  if (b.size() != 4 && b.size() != 16) {
    return std::nullopt;
  }
  IpAddress a;
  std::memcpy(a.b_.data(), b.data(), b.size());
  a.size_ = static_cast<uint8_t>(b.size());
  return a;
}

std::optional<IpAddress> IpAddress::parse(std::string_view text) {
  if (text.empty() || text.size() >= INET6_ADDRSTRLEN) {
    return std::nullopt;
  }
  const std::string s(text);
  IpAddress a;
  const bool v6 = s.find(':') != std::string::npos;
  if (inet_pton(v6 ? AF_INET6 : AF_INET, s.c_str(), a.b_.data()) != 1) {
    return std::nullopt;
  }
  a.size_ = v6 ? 16 : 4;
  return a;
}

bool IpAddress::isUnspecified() const {
  for (uint8_t i = 0; i < size_; i++) {
    if (b_[i] != 0) {
      return false;
    }
  }
  return true;
}

std::string IpAddress::toString() const {
  if (size_ == 0) {
    return "";
  }
  char buf[INET6_ADDRSTRLEN];
  const char* r = inet_ntop(size_ == 4 ? AF_INET : AF_INET6, b_.data(), buf, sizeof buf);
  return r ? r : "";
}

size_t IpAddress::hash() const { return fnv1a(b_.data(), size_); }

std::optional<HostId> HostId::fromBytes(Bytes b) {
  if (b.size() != 16) {
    return std::nullopt;
  }
  HostId h;
  std::memcpy(h.bytes.data(), b.data(), 16);
  return h;
}

std::optional<HostId> HostId::parse(std::string_view text) {
  if (text.size() != 36) {
    return std::nullopt;
  }
  HostId h;
  size_t n = 0;
  for (size_t i = 0; i < 36;) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (text[i] != '-') {
        return std::nullopt;
      }
      i++;
      continue;
    }
    const int hi = hexDigit(text[i]), lo = hexDigit(text[i + 1]);
    if (hi < 0 || lo < 0) {
      return std::nullopt;
    }
    h.bytes[n++] = static_cast<uint8_t>(hi << 4 | lo);
    i += 2;
  }
  return h;
}

std::string HostId::toString() const {
  static const char* digits = "0123456789abcdef";
  std::string s;
  s.reserve(36);
  for (size_t i = 0; i < 16; i++) {
    if (i == 4 || i == 6 || i == 8 || i == 10) {
      s.push_back('-');
    }
    s.push_back(digits[bytes[i] >> 4]);
    s.push_back(digits[bytes[i] & 15]);
  }
  return s;
}

size_t HostId::hash() const { return fnv1a(bytes.data(), bytes.size()); }

} // namespace cql::topology
