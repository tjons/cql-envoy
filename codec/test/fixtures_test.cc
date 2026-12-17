// Round-trips every captured connection in fixtures/ through the codec.
//
// Each stream is decoded and re-encoded three ways (one byte at a time, one frame/segment
// at a time, the whole stream as one buffer) and in both body modes (buffered frames,
// streamed chunks). The re-encoded bytes must equal the capture, the frame headers must
// match the golden summary written by tools/cqldump.py, and every body must survive a
// typed parse + serialize unchanged.
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>

#include "cql_codec/connection.h"
#include "cql_codec/messages.h"
#include "test.h"

namespace fs = std::filesystem;
using namespace cql;

namespace {

Buffer readFile(const fs::path& p) {
  std::ifstream f(p, std::ios::binary);
  return Buffer(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

struct FrameRec {
  FrameHeader header;
  Buffer body;
  bool operator==(const FrameRec& o) const {
    return header.version == o.header.version && header.response == o.header.response &&
           header.flags == o.header.flags && header.stream == o.header.stream &&
           header.opcode == o.header.opcode && header.length == o.header.length &&
           body == o.body;
  }
};

struct TypedStats {
  std::map<std::string, int> parsed;       // by "OPCODE" or "RESULT/kind"
  std::map<std::string, int> failed;       // typed parse failed or did not round-trip
  int compressed_bodies = 0;               // v3/v4 bodies with the compression flag
  int decompressed = 0;                    // ... that decompressed and parsed
  void merge(const TypedStats& o) {
    for (auto& [k, v] : o.parsed) parsed[k] += v;
    for (auto& [k, v] : o.failed) failed[k] += v;
    compressed_bodies += o.compressed_bodies;
    decompressed += o.decompressed;
  }
};

// Decodes one direction: records frames, re-encodes them, checks typed round trips.
class Recorder : public FrameSink {
public:
  Recorder(ConnectionCodec& codec, FrameDecoder& decoder, BodyMode mode)
      : codec_(codec), decoder_(decoder), mode_(mode) {}

  BodyMode onHeader(const FrameHeader&) override {
    chunk_body_.clear();
    return mode_;
  }
  void onFrame(const Frame& f) override {
    CHECK(f.framing == decoder_.framing());
    handle(f.header, f.body);
  }
  void onBodyChunk(const FrameHeader& h, Bytes chunk, bool last) override {
    chunk_body_.insert(chunk_body_.end(), chunk.begin(), chunk.end());
    if (last) {
      handle(h, chunk_body_);
    }
  }
  bool onUnsupportedVersion(const FrameHeader&) override {
    unsupported_versions++;
    return true; // forward, as a proxy that lets the server answer would
  }
  void onSegmentEnd(const SegmentInfo& s) override {
    segments++;
    compressed_segments += s.compressed ? 1 : 0;
    multi_frame_segments += frames_in_segment_ > 1 ? 1 : 0;
    non_self_contained += s.self_contained ? 0 : 1;
    frames_in_segment_ = 0;
    if (encoder_) {
      encoder_->flush();
    }
    wire_pos_ += s.wire_size;
    boundaries.push_back(wire_pos_);
  }

  std::vector<FrameRec> frames;
  Buffer out;                     // re-encoded stream
  std::vector<size_t> boundaries; // input offsets at which a frame / segment ends
  TypedStats typed;
  int segments = 0, compressed_segments = 0, multi_frame_segments = 0, non_self_contained = 0;
  int unsupported_versions = 0;

private:
  void handle(const FrameHeader& h, Bytes body) {
    CHECK_EQ(size_t{h.length}, body.size());
    frames.push_back({h, Buffer(body.begin(), body.end())});
    const Framing framing = decoder_.framing();
    if (framing == Framing::Legacy) {
      appendFrame(out, h, body);
      wire_pos_ += kFrameHeaderSize + body.size();
      boundaries.push_back(wire_pos_);
    } else {
      if (!encoder_) {
        encoder_.emplace(out, framing);
      }
      encoder_->addFrame(h, body);
      frames_in_segment_++;
    }
    checkTyped(h, body);
  }

  void checkTyped(const FrameHeader& h, Bytes body) {
    std::string key = opcodeName(h.opcode) ? opcodeName(h.opcode) : "?";
    Buffer plain;
    if (h.version > kMaxVersion) {
      typed.parsed["(unsupported-version probes, body not parsed)"]++;
      return;
    }
    const bool compressed = (h.flags & FrameFlags::Compression) && h.version < 5;
    if (compressed) {
      typed.compressed_bodies++;
      if (!decompressBody(codec_.compression(), body, 64 << 20, plain)) {
        typed.failed[key + " (decompress)"]++;
        return;
      }
      body = plain;
    }
    BodyPrefix prefix;
    Bytes message;
    Message msg;
    if (!parseBodyPrefix(h, body, prefix, message) || !parseMessage(h, message, msg)) {
      typed.failed[key + " (parse)"]++;
      return;
    }
    Buffer again;
    serializeBodyPrefix(h, prefix, again);
    serializeMessage(h, msg, again);
    if (again.size() != body.size() || !std::equal(again.begin(), again.end(), body.begin())) {
      typed.failed[key + " (reserialize)"]++;
      return;
    }
    if (const auto* r = std::get_if<Result>(&msg)) {
      static const char* kinds[] = {"?", "Void", "Rows", "Set_keyspace", "Prepared",
                                    "Schema_change"};
      key += std::string("/") + kinds[r->kind >= 1 && r->kind <= 5 ? r->kind : 0];
    }
    if (const auto* e = std::get_if<Error>(&msg)) {
      char buf[16];
      std::snprintf(buf, sizeof buf, "/0x%04x", e->code);
      key += buf;
    }
    if (const auto* ev = std::get_if<Event>(&msg)) {
      key += "/" + std::string(ev->type);
    }
    if (!prefix.warnings.empty()) {
      typed.parsed["(frames with warnings)"]++;
    }
    if (prefix.tracing_id) {
      typed.parsed["(frames with tracing id)"]++;
    }
    typed.parsed[key]++;
    typed.decompressed += compressed ? 1 : 0;
  }

  ConnectionCodec& codec_;
  FrameDecoder& decoder_;
  BodyMode mode_;
  Buffer chunk_body_;
  std::optional<SegmentEncoder> encoder_;
  int frames_in_segment_ = 0;
  size_t wire_pos_ = 0;
};

enum class Feed { Bytewise, Units, Whole };
const char* feedName(Feed f) {
  return f == Feed::Bytewise ? "byte-at-a-time" : f == Feed::Units ? "frame-at-a-time" : "one-buffer";
}

struct Run {
  ConnectionCodec codec;
  Recorder req, resp;
  Status req_status, resp_status;
  Run(BodyMode mode)
      : req(codec, codec.request(), mode), resp(codec, codec.response(), mode) {}
};

std::vector<size_t> chunkEnds(Feed feed, size_t size, const std::vector<size_t>& units) {
  std::vector<size_t> ends;
  if (feed == Feed::Bytewise) {
    for (size_t i = 1; i <= size; i++) ends.push_back(i);
  } else if (feed == Feed::Units) {
    ends = units;
  } else if (size > 0) {
    ends.push_back(size);
  }
  return ends;
}

// Feeds both directions. Requests go first; when the request decoder pauses after a v5
// STARTUP, responses are fed until the server's reply releases it, as a proxy would.
void feedConnection(Run& run, Bytes req, Bytes resp, const std::vector<size_t>& req_ends,
                    const std::vector<size_t>& resp_ends) {
  size_t qi = 0, ri = 0, qpos = 0, rpos = 0;
  auto feedResp = [&] {
    run.resp_status = run.codec.onResponseData(resp.subspan(rpos, resp_ends[ri] - rpos), run.resp);
    rpos = resp_ends[ri++];
  };
  while (qi < req_ends.size() && run.req_status.ok() && run.resp_status.ok()) {
    if (run.codec.request().paused()) {
      if (ri == resp_ends.size()) {
        break; // STARTUP never answered
      }
      feedResp();
      if (!run.codec.request().paused()) {
        run.req_status = run.codec.onRequestData({}, run.req); // release what was held
      }
      continue;
    }
    run.req_status = run.codec.onRequestData(req.subspan(qpos, req_ends[qi] - qpos), run.req);
    qpos = req_ends[qi++];
  }
  while (ri < resp_ends.size() && run.resp_status.ok()) {
    feedResp();
  }
  if (run.req_status.ok()) {
    run.req_status = run.codec.onRequestData({}, run.req);
  }
}

struct GoldenLine {
  int version, stream, length;
  std::string opcode, flags;
};

// Parses "> v5 s=   128 AUTH_RESPONSE  f=-   len=     21 ..." lines.
void readGolden(const fs::path& p, std::vector<GoldenLine>& req, std::vector<GoldenLine>& resp) {
  std::ifstream f(p);
  std::string line;
  while (std::getline(f, line)) {
    if (line.empty() || (line[0] != '>' && line[0] != '<')) {
      continue;
    }
    GoldenLine g;
    char op[32], fl[16];
    if (std::sscanf(line.c_str() + 1, " v%d s=%d %31s f=%15s len=%d", &g.version, &g.stream, op,
                    fl, &g.length) != 5) {
      CHECK_MSG(false, "unparseable golden line: " << line);
      continue;
    }
    g.opcode = op;
    g.flags = fl;
    (line[0] == '>' ? req : resp).push_back(g);
  }
}

std::string flagString(uint8_t flags) {
  std::string s;
  if (flags & FrameFlags::Compression) s += 'C';
  if (flags & FrameFlags::Tracing) s += 'T';
  if (flags & FrameFlags::CustomPayload) s += 'P';
  if (flags & FrameFlags::Warning) s += 'W';
  if (flags & FrameFlags::Beta) s += 'B';
  return s.empty() ? "-" : s;
}

void compareGolden(const std::string& what, const std::vector<FrameRec>& frames,
                   const std::vector<GoldenLine>& golden) {
  CHECK_MSG(frames.size() == golden.size(),
            what << ": " << frames.size() << " frames, golden has " << golden.size());
  for (size_t i = 0; i < std::min(frames.size(), golden.size()); i++) {
    const FrameHeader& h = frames[i].header;
    const GoldenLine& g = golden[i];
    const bool same = h.version == g.version && h.stream == g.stream &&
                      static_cast<int>(h.length) == g.length && g.opcode == opcodeName(h.opcode) &&
                      g.flags == flagString(h.flags);
    CHECK_MSG(same, what << ": frame " << i << " differs from the golden summary");
    if (!same) {
      return;
    }
  }
}

struct DirTotals {
  int conns = 0;
  size_t req_frames = 0, resp_frames = 0, req_bytes = 0, resp_bytes = 0;
  int segments = 0, compressed_segments = 0, multi_frame_segments = 0, non_self_contained = 0;
  int runs = 0, identical = 0, semantic_only = 0, unsupported_versions = 0;
  bool golden_checked = false;
  TypedStats typed;
};

void runConnection(const fs::path& dir, const std::string& conn, DirTotals& totals) {
  const Buffer req = readFile(dir / (conn + ".request.bin"));
  const Buffer resp = readFile(dir / (conn + ".response.bin"));
  const std::string label = dir.filename().string() + "/" + conn;
  std::vector<GoldenLine> golden_req, golden_resp;
  readGolden(dir / (conn + ".txt"), golden_req, golden_resp);

  // Reference run: whole stream, buffered bodies. Also yields the unit boundaries.
  Run ref(BodyMode::Buffered);
  feedConnection(ref, req, resp, chunkEnds(Feed::Whole, req.size(), {}),
                 chunkEnds(Feed::Whole, resp.size(), {}));
  CHECK_MSG(ref.req_status.ok(), label << " request: " << ref.req_status.message);
  CHECK_MSG(ref.resp_status.ok(), label << " response: " << ref.resp_status.message);
  if (!ref.req_status.ok() || !ref.resp_status.ok()) {
    return;
  }
  const bool lz4_segments = ref.codec.request().framing() == Framing::SegmentsLz4;

  totals.conns++;
  totals.req_frames += ref.req.frames.size();
  totals.resp_frames += ref.resp.frames.size();
  totals.req_bytes += req.size();
  totals.resp_bytes += resp.size();
  for (const Recorder* r : {&ref.req, &ref.resp}) {
    totals.segments += r->segments;
    totals.compressed_segments += r->compressed_segments;
    totals.multi_frame_segments += r->multi_frame_segments;
    totals.non_self_contained += r->non_self_contained;
    totals.unsupported_versions += r->unsupported_versions;
    totals.typed.merge(r->typed);
  }
  CHECK_MSG(!ref.req.boundaries.empty() && ref.req.boundaries.back() == req.size(),
            label << ": request boundaries do not cover the stream");
  CHECK_MSG(!ref.resp.boundaries.empty() && ref.resp.boundaries.back() == resp.size(),
            label << ": response boundaries do not cover the stream");

  // The golden summary lists compressed v5 segments as opaque SEGMENT lines, so it cannot
  // be compared frame by frame for those captures.
  if (!lz4_segments) {
    compareGolden(label + " request", ref.req.frames, golden_req);
    compareGolden(label + " response", ref.resp.frames, golden_resp);
    totals.golden_checked = true;
  }

  for (Feed feed : {Feed::Bytewise, Feed::Units, Feed::Whole}) {
    for (BodyMode mode : {BodyMode::Buffered, BodyMode::Streamed}) {
      const std::string what =
          label + " [" + feedName(feed) + (mode == BodyMode::Buffered ? ", buffered]" : ", streamed]");
      Run run(mode);
      feedConnection(run, req, resp, chunkEnds(feed, req.size(), ref.req.boundaries),
                     chunkEnds(feed, resp.size(), ref.resp.boundaries));
      totals.runs++;
      CHECK_MSG(run.req_status.ok(), what << " request: " << run.req_status.message);
      CHECK_MSG(run.resp_status.ok(), what << " response: " << run.resp_status.message);
      CHECK_MSG(run.codec.request().atBoundary(), what << ": request stream ends inside a frame");
      CHECK_MSG(run.codec.response().atBoundary(), what << ": response stream ends inside a frame");
      const bool frames_same = run.req.frames == ref.req.frames && run.resp.frames == ref.resp.frames;
      CHECK_MSG(frames_same, what << ": frames differ from the reference run");
      CHECK_MSG(run.req.typed.failed.empty() && run.resp.typed.failed.empty(),
                what << ": typed body round trip failed");

      if (!lz4_segments) {
        const bool same = run.req.out == req && run.resp.out == resp;
        CHECK_MSG(run.req.out == req, what << ": re-encoded request differs from the capture");
        CHECK_MSG(run.resp.out == resp, what << ": re-encoded response differs from the capture");
        totals.identical += same && frames_same ? 1 : 0;
        continue;
      }
      // LZ4 segments: this library does not compress, so its output (segments in the LZ4
      // format with stored payloads) cannot match the capture byte for byte. Check that it
      // decodes back to the same frames instead.
      Run again(BodyMode::Buffered);
      feedConnection(again, run.req.out, run.resp.out,
                     chunkEnds(Feed::Whole, run.req.out.size(), {}),
                     chunkEnds(Feed::Whole, run.resp.out.size(), {}));
      const bool same = again.req_status.ok() && again.resp_status.ok() &&
                        again.req.frames == ref.req.frames && again.resp.frames == ref.resp.frames;
      CHECK_MSG(same, what << ": re-encoded stream does not decode to the same frames");
      totals.semantic_only += same && frames_same ? 1 : 0;
    }
  }
}

} // namespace

TEST(fixtures_round_trip) {
  if (g_fixtures_dir.empty() || !fs::is_directory(g_fixtures_dir)) {
    CHECK_MSG(false, "fixtures directory not given or missing: '" << g_fixtures_dir << "'");
    return;
  }
  std::vector<fs::path> dirs;
  for (const auto& e : fs::directory_iterator(g_fixtures_dir)) {
    if (e.is_directory()) {
      dirs.push_back(e.path());
    }
  }
  std::sort(dirs.begin(), dirs.end());
  CHECK(!dirs.empty());
  TypedStats all;
  std::printf("  %-20s %5s %11s %11s %9s %s\n", "fixture", "conns", "req frames", "resp frames",
              "segments", "result (6 runs per connection: 3 feeds x 2 body modes)");
  for (const auto& dir : dirs) {
    std::vector<std::string> conns;
    for (const auto& e : fs::directory_iterator(dir)) {
      const std::string name = e.path().filename().string();
      const std::string suffix = ".request.bin";
      if (name.size() > suffix.size() && name.ends_with(suffix)) {
        conns.push_back(name.substr(0, name.size() - suffix.size()));
      }
    }
    std::sort(conns.begin(), conns.end());
    if (conns.empty()) {
      std::printf("  %-20s no connNN.request.bin files, skipped\n", dir.filename().string().c_str());
      continue;
    }
    DirTotals t;
    for (const auto& c : conns) {
      runConnection(dir, c, t);
    }
    CHECK_MSG(t.conns == static_cast<int>(conns.size()),
              dir.filename().string() << ": not every connection decoded");
    char result[160];
    if (t.semantic_only > 0 || t.compressed_segments > 0) {
      std::snprintf(result, sizeof result,
                    "%d/%d decode + re-decode equal (LZ4 segments: %d of %d compressed; not byte-identical)",
                    t.semantic_only, t.runs, t.compressed_segments, t.segments);
    } else {
      std::snprintf(result, sizeof result, "%d/%d byte-identical%s%s", t.identical, t.runs,
                    t.golden_checked ? ", golden headers match" : "",
                    t.typed.compressed_bodies
                        ? " (compressed bodies kept opaque for re-encode)"
                        : "");
    }
    std::printf("  %-20s %5d %11zu %11zu %9d %s\n", dir.filename().string().c_str(), t.conns,
                t.req_frames, t.resp_frames, t.segments, result);
    if (t.typed.compressed_bodies) {
      std::printf("  %-20s       %d compressed v4 bodies, %d decompressed and parsed\n", "",
                  t.typed.compressed_bodies, t.typed.decompressed);
    }
    if (t.unsupported_versions) {
      std::printf("  %-20s       %d frames with an unsupported version (driver probes), forwarded\n",
                  "", t.unsupported_versions);
    }
    if (t.multi_frame_segments || t.non_self_contained) {
      std::printf("  %-20s       %d multi-frame segments, %d non-self-contained segments\n", "",
                  t.multi_frame_segments, t.non_self_contained);
    }
    all.merge(t.typed);
  }
  std::printf("  typed bodies parsed and re-serialized identically (reference runs):\n");
  for (const auto& [k, v] : all.parsed) {
    std::printf("    %-34s %6d\n", k.c_str(), v);
  }
  for (const auto& [k, v] : all.failed) {
    std::printf("    FAILED %-27s %6d\n", k.c_str(), v);
  }
  CHECK(all.failed.empty());
}
