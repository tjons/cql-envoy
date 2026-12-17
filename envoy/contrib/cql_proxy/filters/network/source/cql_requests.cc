#include "contrib/cql_proxy/filters/network/source/cql_requests.h"

#include <algorithm>
#include <utility>

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

const char* requestOutcomeName(RequestOutcome outcome) {
  switch (outcome) {
  case RequestOutcome::Response:
    return "response";
  case RequestOutcome::LocalReply:
    return "local_reply";
  case RequestOutcome::Superseded:
    return "superseded";
  case RequestOutcome::ConnectionClosed:
    return "connection_closed";
  case RequestOutcome::Event:
    return "event";
  }
  return "";
}

std::optional<std::chrono::microseconds> RequestRecord::duration() const {
  if (outcome_ == RequestOutcome::Event || !response_complete_) {
    return std::nullopt;
  }
  return std::chrono::duration_cast<std::chrono::microseconds>(response_end_ - request_start_);
}

std::optional<std::chrono::microseconds> RequestRecord::upstreamDuration() const {
  if (outcome_ != RequestOutcome::Response || !request_complete_ || !response_started_ ||
      response_start_ < request_end_) {
    return std::nullopt;
  }
  return std::chrono::duration_cast<std::chrono::microseconds>(response_start_ - request_end_);
}

bool RequestRecord::failed() const {
  switch (outcome_) {
  case RequestOutcome::Response:
    return error_code_.has_value();
  case RequestOutcome::Event:
    return false;
  default:
    return true;
  }
}

// ---- FieldScanner ----

void FieldScanner::start(const cql::FrameHeader& header) {
  opcode_ = header.opcode;
  version_ = header.version;
  flags_ = header.flags;
  response_ = header.response;
  skip_ = 0;
  capture_ = false;
  need_ = 0;
  have_ = 0;
  count_ = 0;
  consistency_.reset();
  result_kind_.reset();
  prepared_id_.clear();
  const bool wanted =
      header.version <= cql::kMaxVersion &&
      (header.response ? header.is(cql::Opcode::Result)
                       : header.is(cql::Opcode::Query) || header.is(cql::Opcode::Execute));
  if (!wanted) {
    step_ = Step::Done;
    return;
  }
  enter(Step::TracingId);
}

void FieldScanner::afterPrefix() {
  if (response_) {
    enter(Step::ResultKind);
  } else if (opcode_ == static_cast<uint8_t>(cql::Opcode::Query)) {
    enter(Step::QueryLength);
  } else {
    enter(Step::ExecuteIdLength);
  }
}

void FieldScanner::enter(Step step) {
  step_ = step;
  switch (step) {
  case Step::Done:
    break;
  case Step::TracingId:
    // Responses only: a 16-byte tracing id.
    if (response_ && (flags_ & cql::FrameFlags::Tracing) != 0) {
      skip(16, Step::WarningCount);
    } else {
      enter(Step::WarningCount);
    }
    break;
  case Step::WarningCount:
    // Responses only: a <string list>.
    if (response_ && (flags_ & cql::FrameFlags::Warning) != 0) {
      read(2);
    } else {
      enter(Step::PayloadCount);
    }
    break;
  case Step::WarningLength:
    if (count_ == 0) {
      enter(Step::PayloadCount);
    } else {
      read(2);
    }
    break;
  case Step::PayloadCount:
    // A <bytes map>.
    if ((flags_ & cql::FrameFlags::CustomPayload) != 0) {
      read(2);
    } else {
      afterPrefix();
    }
    break;
  case Step::PayloadKeyLength:
    if (count_ == 0) {
      afterPrefix();
    } else {
      read(2);
    }
    break;
  case Step::PayloadValueLength:
  case Step::QueryLength:
  case Step::ResultKind:
    read(4);
    break;
  case Step::ExecuteIdLength:
  case Step::Consistency:
  case Step::PreparedIdLength:
    read(2);
    break;
  case Step::ExecuteMetadataIdLength:
    if (version_ >= 5) {
      read(2);
    } else {
      enter(Step::Consistency);
    }
    break;
  }
}

void FieldScanner::onValue(uint32_t value) {
  switch (step_) {
  case Step::WarningCount:
    count_ = value;
    enter(Step::WarningLength);
    break;
  case Step::WarningLength:
    count_--;
    skip(value, Step::WarningLength);
    break;
  case Step::PayloadCount:
    count_ = value;
    enter(Step::PayloadKeyLength);
    break;
  case Step::PayloadKeyLength:
    skip(value, Step::PayloadValueLength);
    break;
  case Step::PayloadValueLength:
    count_--;
    // A negative length is a null value with no bytes.
    skip(static_cast<int32_t>(value) > 0 ? value : 0, Step::PayloadKeyLength);
    break;
  case Step::QueryLength:
    if (static_cast<int32_t>(value) < 0) {
      step_ = Step::Done;
    } else {
      skip(value, Step::Consistency);
    }
    break;
  case Step::ExecuteIdLength:
    capture_ = true;
    skip(value, Step::ExecuteMetadataIdLength);
    break;
  case Step::ExecuteMetadataIdLength:
    skip(value, Step::Consistency);
    break;
  case Step::Consistency:
    consistency_ = static_cast<uint16_t>(value);
    step_ = Step::Done;
    break;
  case Step::ResultKind:
    result_kind_ = static_cast<int32_t>(value);
    // Prepared: the id comes first.
    if (static_cast<int32_t>(value) == 4) {
      enter(Step::PreparedIdLength);
    } else {
      step_ = Step::Done;
    }
    break;
  case Step::PreparedIdLength:
    capture_ = true;
    skip(value, Step::Done);
    break;
  default:
    step_ = Step::Done;
    break;
  }
  // A skip of nothing is over at once.
  if (step_ != Step::Done && need_ == 0 && skip_ == 0) {
    capture_ = false;
    enter(after_skip_);
  }
}

void FieldScanner::feed(cql::Bytes chunk) {
  size_t pos = 0;
  while (step_ != Step::Done && pos < chunk.size()) {
    if (need_ > 0) {
      const size_t take = std::min(need_ - have_, chunk.size() - pos);
      std::copy(chunk.begin() + static_cast<ptrdiff_t>(pos),
                chunk.begin() + static_cast<ptrdiff_t>(pos + take), value_ + have_);
      have_ += take;
      pos += take;
      if (have_ < need_) {
        break;
      }
      uint32_t value = 0;
      for (size_t i = 0; i < need_; i++) {
        value = value << 8 | value_[i];
      }
      need_ = 0;
      have_ = 0;
      onValue(value);
      continue;
    }
    if (skip_ > 0) {
      const size_t take = static_cast<size_t>(std::min<uint64_t>(skip_, chunk.size() - pos));
      if (capture_ && prepared_id_.size() < MaxPreparedIdSize) {
        const size_t keep = std::min(take, MaxPreparedIdSize - prepared_id_.size());
        prepared_id_.append(reinterpret_cast<const char*>(chunk.data()) + pos, keep);
      }
      skip_ -= take;
      pos += take;
      if (skip_ == 0) {
        capture_ = false;
        enter(after_skip_);
      }
      continue;
    }
    // A step that neither reads nor skips has been entered: nothing more to do with it.
    step_ = Step::Done;
  }
}

// ---- RequestTable ----

RequestRecord* RequestTable::find(int16_t stream) {
  const auto it = records_.find(stream);
  return it == records_.end() ? nullptr : &it->second;
}

RequestRecord* RequestTable::open(int16_t stream) {
  if (records_.size() >= max_requests_) {
    return nullptr;
  }
  RequestRecord& record = records_[stream];
  record = RequestRecord();
  record.stream_ = stream;
  return &record;
}

bool RequestTable::pop(RequestRecord& out) {
  if (records_.empty()) {
    return false;
  }
  out = std::move(records_.begin()->second);
  records_.erase(records_.begin());
  return true;
}

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
