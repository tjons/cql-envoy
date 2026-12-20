#include "contrib/cql_proxy/filters/network/source/cql_access_log.h"

#include <functional>
#include <optional>
#include <utility>

#include "source/common/common/hex.h"
#include "source/common/common/macros.h"
#include "source/common/common/utility.h"
#include "source/common/protobuf/utility.h"

#include "absl/container/flat_hash_map.h"
#include "absl/strings/str_cat.h"
#include "absl/types/span.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

const char* consistencyName(uint16_t consistency) {
  static const char* const names[] = {"ANY",    "ONE",          "TWO",          "THREE",
                                      "QUORUM", "ALL",          "LOCAL_QUORUM", "EACH_QUORUM",
                                      "SERIAL", "LOCAL_SERIAL", "LOCAL_ONE"};
  return consistency < sizeof(names) / sizeof(names[0]) ? names[consistency] : nullptr;
}

const char* resultKindName(int32_t kind) {
  switch (kind) {
  case cql::ResultKind::Void:
    return "Void";
  case cql::ResultKind::Rows:
    return "Rows";
  case cql::ResultKind::SetKeyspace:
    return "Set_keyspace";
  case cql::ResultKind::Prepared:
    return "Prepared";
  case cql::ResultKind::SchemaChange:
    return "Schema_change";
  default:
    return nullptr;
  }
}

const char* errorCodeName(int32_t code) {
  switch (code) {
  case cql::ErrorCodes::ServerError:
    return "Server_error";
  case cql::ErrorCodes::ProtocolError:
    return "Protocol_error";
  case cql::ErrorCodes::BadCredentials:
    return "Bad_credentials";
  case cql::ErrorCodes::Unavailable:
    return "Unavailable";
  case cql::ErrorCodes::Overloaded:
    return "Overloaded";
  case cql::ErrorCodes::IsBootstrapping:
    return "Is_bootstrapping";
  case cql::ErrorCodes::TruncateError:
    return "Truncate_error";
  case cql::ErrorCodes::WriteTimeout:
    return "Write_timeout";
  case cql::ErrorCodes::ReadTimeout:
    return "Read_timeout";
  case cql::ErrorCodes::ReadFailure:
    return "Read_failure";
  case cql::ErrorCodes::FunctionFailure:
    return "Function_failure";
  case cql::ErrorCodes::WriteFailure:
    return "Write_failure";
  case cql::ErrorCodes::CdcWriteFailure:
    return "CDC_write_failure";
  case cql::ErrorCodes::CasWriteUnknown:
    return "CAS_write_unknown";
  case cql::ErrorCodes::SyntaxError:
    return "Syntax_error";
  case cql::ErrorCodes::Unauthorized:
    return "Unauthorized";
  case cql::ErrorCodes::Invalid:
    return "Invalid";
  case cql::ErrorCodes::ConfigError:
    return "Config_error";
  case cql::ErrorCodes::AlreadyExists:
    return "Already_exists";
  case cql::ErrorCodes::Unprepared:
    return "Unprepared";
  default:
    return nullptr;
  }
}

const char* compressionName(cql::Compression compression) {
  switch (compression) {
  case cql::Compression::None:
    return "none";
  case cql::Compression::Lz4:
    return "lz4";
  case cql::Compression::Snappy:
    return "snappy";
  }
  return "none";
}

namespace {

// An error code the way the protocol specification writes it: 0x2200.
std::string hexCode(int32_t code) {
  static const char digits[] = "0123456789abcdef";
  const uint32_t value = static_cast<uint32_t>(code);
  std::string out = "0x";
  bool started = false;
  for (int shift = 28; shift >= 0; shift -= 4) {
    const uint32_t digit = (value >> shift) & 0xf;
    // At least four digits.
    if (digit != 0 || started || shift < 16) {
      out.push_back(digits[digit]);
      started = true;
    }
  }
  return out;
}

std::optional<std::string> named(const char* name) {
  if (name == nullptr) {
    return std::nullopt;
  }
  return std::string(name);
}

std::optional<std::string> unlessEmpty(const std::string& value) {
  if (value.empty()) {
    return std::nullopt;
  }
  return value;
}

/**
 * A command whose value is text.
 */
class TextProvider : public Formatter::FormatterProvider {
public:
  using Extractor = std::function<std::optional<std::string>(const CqlLogEntry&)>;

  explicit TextProvider(Extractor extractor) : extractor_(std::move(extractor)) {}

  // FormatterProvider
  std::optional<std::string> format(const Formatter::Context& context,
                                    const StreamInfo::StreamInfo&) const override {
    const auto entry = context.typedExtension<CqlLogEntry>();
    if (!entry.has_value()) {
      return std::nullopt;
    }
    return extractor_(*entry);
  }
  Protobuf::Value formatValue(const Formatter::Context& context,
                              const StreamInfo::StreamInfo& stream_info) const override {
    const std::optional<std::string> value = format(context, stream_info);
    return value.has_value() ? ValueUtil::stringValue(*value) : ValueUtil::nullValue();
  }

private:
  const Extractor extractor_;
};

/**
 * A command whose value is a number: printed in decimal, a JSON number in a JSON format.
 */
class NumberProvider : public Formatter::FormatterProvider {
public:
  using Extractor = std::function<std::optional<int64_t>(const CqlLogEntry&)>;

  explicit NumberProvider(Extractor extractor) : extractor_(std::move(extractor)) {}

  // FormatterProvider
  std::optional<std::string> format(const Formatter::Context& context,
                                    const StreamInfo::StreamInfo&) const override {
    const std::optional<int64_t> value = extract(context);
    if (!value.has_value()) {
      return std::nullopt;
    }
    return absl::StrCat(*value);
  }
  Protobuf::Value formatValue(const Formatter::Context& context,
                              const StreamInfo::StreamInfo&) const override {
    const std::optional<int64_t> value = extract(context);
    return value.has_value() ? ValueUtil::numberValue(*value) : ValueUtil::nullValue();
  }

private:
  std::optional<int64_t> extract(const Formatter::Context& context) const {
    const auto entry = context.typedExtension<CqlLogEntry>();
    if (!entry.has_value()) {
      return std::nullopt;
    }
    return extractor_(*entry);
  }

  const Extractor extractor_;
};

Formatter::FormatterProviderPtr text(TextProvider::Extractor extractor) {
  return std::make_unique<TextProvider>(std::move(extractor));
}

Formatter::FormatterProviderPtr number(NumberProvider::Extractor extractor) {
  return std::make_unique<NumberProvider>(std::move(extractor));
}

std::optional<int64_t> micros(const std::optional<std::chrono::microseconds>& duration) {
  if (!duration.has_value()) {
    return std::nullopt;
  }
  return duration->count();
}

class CqlCommandParser : public Formatter::CommandParser {
public:
  using ProviderFunc = std::function<Formatter::FormatterProviderPtr()>;
  using ProviderFuncTable = absl::flat_hash_map<std::string, ProviderFunc>;

  // CommandParser
  absl::StatusOr<Formatter::FormatterProviderPtr>
  parse(absl::string_view command, absl::string_view, std::optional<size_t>) const override {
    const ProviderFuncTable& table = providerFuncTable();
    const auto it = table.find(command);
    if (it == table.end()) {
      // Not one of ours. No provider and no error: Envoy's own commands get their turn.
      return Formatter::FormatterProviderPtr();
    }
    return it->second();
  }

private:
  static const ProviderFuncTable& providerFuncTable() {
    CONSTRUCT_ON_FIRST_USE(
        ProviderFuncTable,
        {
            {"CQL_OPCODE",
             [] {
               return text([](const CqlLogEntry& entry) {
                 return named(cql::opcodeName(entry.record_.opcode_));
               });
             }},
            {"CQL_STREAM",
             [] {
               return number([](const CqlLogEntry& entry) -> std::optional<int64_t> {
                 return entry.record_.stream_;
               });
             }},
            {"CQL_PROTOCOL_VERSION",
             [] {
               return number([](const CqlLogEntry& entry) -> std::optional<int64_t> {
                 return entry.record_.version_;
               });
             }},
            {"CQL_ROLE",
             [] {
               return text(
                   [](const CqlLogEntry& entry) { return unlessEmpty(entry.connection_.role_); });
             }},
            {"CQL_KEYSPACE",
             [] {
               return text([](const CqlLogEntry& entry) {
                 return unlessEmpty(entry.connection_.keyspace_);
               });
             }},
            {"CQL_CONSISTENCY",
             [] {
               return text([](const CqlLogEntry& entry) -> std::optional<std::string> {
                 if (!entry.record_.consistency_.has_value()) {
                   return std::nullopt;
                 }
                 const char* name = consistencyName(*entry.record_.consistency_);
                 return name != nullptr ? std::string(name)
                                        : absl::StrCat(*entry.record_.consistency_);
               });
             }},
            {"CQL_OUTCOME",
             [] {
               return text([](const CqlLogEntry& entry) {
                 if (entry.record_.proxy_event_) {
                   return named("proxy_event");
                 }
                 return named(requestOutcomeName(entry.record_.outcome_));
               });
             }},
            {"CQL_RESPONSE_OPCODE",
             [] {
               return text([](const CqlLogEntry& entry) -> std::optional<std::string> {
                 if (!entry.record_.response_opcode_.has_value()) {
                   return std::nullopt;
                 }
                 return named(cql::opcodeName(*entry.record_.response_opcode_));
               });
             }},
            {"CQL_RESULT_KIND",
             [] {
               return text([](const CqlLogEntry& entry) -> std::optional<std::string> {
                 if (!entry.record_.result_kind_.has_value()) {
                   return std::nullopt;
                 }
                 const char* name = resultKindName(*entry.record_.result_kind_);
                 return name != nullptr ? std::string(name)
                                        : absl::StrCat(*entry.record_.result_kind_);
               });
             }},
            {"CQL_ERROR_CODE",
             [] {
               return text([](const CqlLogEntry& entry) -> std::optional<std::string> {
                 if (!entry.record_.error_code_.has_value()) {
                   return std::nullopt;
                 }
                 return hexCode(*entry.record_.error_code_);
               });
             }},
            {"CQL_ERROR_NAME",
             [] {
               return text([](const CqlLogEntry& entry) -> std::optional<std::string> {
                 if (!entry.record_.error_code_.has_value()) {
                   return std::nullopt;
                 }
                 const char* name = errorCodeName(*entry.record_.error_code_);
                 return name != nullptr ? std::string(name) : hexCode(*entry.record_.error_code_);
               });
             }},
            {"CQL_REQUEST_BYTES",
             [] {
               return number([](const CqlLogEntry& entry) -> std::optional<int64_t> {
                 if (entry.record_.outcome_ == RequestOutcome::Event) {
                   return std::nullopt;
                 }
                 return static_cast<int64_t>(entry.record_.request_bytes_);
               });
             }},
            {"CQL_RESPONSE_BYTES",
             [] {
               return number([](const CqlLogEntry& entry) -> std::optional<int64_t> {
                 if (!entry.record_.response_started_) {
                   return std::nullopt;
                 }
                 return static_cast<int64_t>(entry.record_.response_bytes_);
               });
             }},
            {"CQL_DURATION",
             [] {
               return number(
                   [](const CqlLogEntry& entry) { return micros(entry.record_.duration()); });
             }},
            {"CQL_UPSTREAM_DURATION",
             [] {
               return number([](const CqlLogEntry& entry) {
                 return micros(entry.record_.upstreamDuration());
               });
             }},
            {"CQL_START_TIME",
             [] {
               return text([](const CqlLogEntry& entry) -> std::optional<std::string> {
                 return AccessLogDateTimeFormatter::fromTime(entry.start_time_);
               });
             }},
            {"CQL_PREPARED_ID",
             [] {
               return text([](const CqlLogEntry& entry) -> std::optional<std::string> {
                 if (entry.record_.prepared_id_.empty()) {
                   return std::nullopt;
                 }
                 const std::string& id = entry.record_.prepared_id_;
                 return Hex::encode(absl::Span<const uint8_t>(
                     reinterpret_cast<const uint8_t*>(id.data()), id.size()));
               });
             }},
            {"CQL_TOPOLOGY_REWRITTEN",
             [] {
               return text([](const CqlLogEntry& entry) -> std::optional<std::string> {
                 return std::string(entry.record_.topology_rewritten_ ? "true" : "false");
               });
             }},
            {"CQL_DRIVER_NAME",
             [] {
               return text([](const CqlLogEntry& entry) {
                 return unlessEmpty(entry.connection_.driver_name_);
               });
             }},
            {"CQL_DRIVER_VERSION",
             [] {
               return text([](const CqlLogEntry& entry) {
                 return unlessEmpty(entry.connection_.driver_version_);
               });
             }},
            {"CQL_COMPRESSION",
             [] {
               return text([](const CqlLogEntry& entry) {
                 return named(compressionName(entry.connection_.compression_));
               });
             }},
            {"CQL_NODE",
             [] {
               return text([](const CqlLogEntry& entry) { return unlessEmpty(entry.node_); });
             }},
        });
  }
};

} // namespace

Formatter::CommandParserPtr createCqlCommandParser() {
  return std::make_unique<CqlCommandParser>();
}

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
