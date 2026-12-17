#!/usr/bin/env python3
"""Decode one CQL connection's byte streams into a readable, diffable summary.

    cqldump.py <connNN.request.bin> <connNN.response.bin>

Handles protocol v3/v4 legacy framing and v5 segment framing (switching after
the server answers STARTUP with READY or AUTHENTICATE, native_protocol_v5.spec
s2.3.1), verifying segment CRC24/CRC32. Compressed v4 bodies and compressed v5
segments are reported but not decoded (stdlib only: no snappy/lz4).

The output is the "golden" expectation for decoder tests: frame order, version,
stream id, opcode, flags, length and a short body summary. Credentials in
AUTH_RESPONSE are never printed.

Stdlib only. Exit status 1 if any stream fails to decode.
"""
import struct
import sys
import zlib

OPCODES = {
    0x00: "ERROR", 0x01: "STARTUP", 0x02: "READY", 0x03: "AUTHENTICATE",
    0x05: "OPTIONS", 0x06: "SUPPORTED", 0x07: "QUERY", 0x08: "RESULT",
    0x09: "PREPARE", 0x0A: "EXECUTE", 0x0B: "REGISTER", 0x0C: "EVENT",
    0x0D: "BATCH", 0x0E: "AUTH_CHALLENGE", 0x0F: "AUTH_RESPONSE", 0x10: "AUTH_SUCCESS",
}
FLAG_COMPRESSION, FLAG_TRACING, FLAG_CUSTOM_PAYLOAD, FLAG_WARNING, FLAG_BETA = 0x01, 0x02, 0x04, 0x08, 0x10
CONSISTENCY = {
    0x0000: "ANY", 0x0001: "ONE", 0x0002: "TWO", 0x0003: "THREE", 0x0004: "QUORUM",
    0x0005: "ALL", 0x0006: "LOCAL_QUORUM", 0x0007: "EACH_QUORUM", 0x0008: "SERIAL",
    0x0009: "LOCAL_SERIAL", 0x000A: "LOCAL_ONE",
}
ERROR_CODES = {
    0x0000: "Server_error", 0x000A: "Protocol_error", 0x0100: "Bad_credentials",
    0x1000: "Unavailable", 0x1001: "Overloaded", 0x1002: "Is_bootstrapping",
    0x1003: "Truncate_error", 0x1100: "Write_timeout", 0x1200: "Read_timeout",
    0x1300: "Read_failure", 0x1400: "Function_failure", 0x1500: "Write_failure",
    0x1600: "CDC_write_failure", 0x1700: "CAS_write_unknown", 0x2000: "Syntax_error",
    0x2100: "Unauthorized", 0x2200: "Invalid", 0x2300: "Config_error",
    0x2400: "Already_exists", 0x2500: "Unprepared",
}
RESULT_KINDS = {1: "Void", 2: "Rows", 3: "Set_keyspace", 4: "Prepared", 5: "Schema_change"}
BATCH_TYPES = {0: "LOGGED", 1: "UNLOGGED", 2: "COUNTER"}

CRC24_INIT, CRC24_POLY = 0x875060, 0x1974F0B
CRC32_INIT_BYTES = bytes([0xFA, 0x2D, 0x55, 0xCA])
MAX_SEGMENT_PAYLOAD = 0x1FFFF


def crc24(data):
    crc = CRC24_INIT
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= CRC24_POLY
    return crc & 0xFFFFFF


def crc32(data):
    return zlib.crc32(data, zlib.crc32(CRC32_INIT_BYTES)) & 0xFFFFFFFF


class DecodeError(Exception):
    pass


class Reader:
    def __init__(self, data):
        self.d, self.p = data, 0

    def take(self, n):
        if n < 0 or self.p + n > len(self.d):
            raise DecodeError(f"short read: need {n} at {self.p}/{len(self.d)}")
        v = self.d[self.p:self.p + n]
        self.p += n
        return v

    def byte(self): return self.take(1)[0]
    def short(self): return struct.unpack(">H", self.take(2))[0]
    def int(self): return struct.unpack(">i", self.take(4))[0]
    def string(self): return self.take(self.short()).decode("utf-8", "replace")
    def long_string(self): return self.take(self.int()).decode("utf-8", "replace")
    def short_bytes(self): return self.take(self.short())

    def bytes_(self):
        n = self.int()
        return None if n < 0 else self.take(n)

    def string_list(self): return [self.string() for _ in range(self.short())]
    def string_map(self): return {self.string(): self.string() for _ in range(self.short())}
    def string_multimap(self): return {self.string(): self.string_list() for _ in range(self.short())}
    def bytes_map(self): return {self.string(): self.bytes_() for _ in range(self.short())}


def clip(s, n=110):
    s = " ".join(s.split())
    return s if len(s) <= n else s[:n - 3] + "..."


def summarize(version, flags, opcode, body, is_response):
    """Short human summary of a frame body. Returns (summary, error_or_None)."""
    # v5 compresses whole segments, never envelope bodies. The Java driver still sets
    # the legacy flag on v5 envelopes when LZ4 is negotiated, so ignore it there.
    if flags & FLAG_COMPRESSION and version < 5:
        return "<compressed body>", None
    r = Reader(body)
    extra = []
    if is_response and flags & FLAG_TRACING:
        extra.append("trace=" + r.take(16).hex())
    if is_response and flags & FLAG_WARNING:
        extra.append(f"warnings={len(r.string_list())}")
    if flags & FLAG_CUSTOM_PAYLOAD:
        extra.append(f"custom_payload={len(r.bytes_map())}")
    name = OPCODES.get(opcode, "?")
    s = ""
    if name == "STARTUP":
        s = " ".join(f"{k}={v}" for k, v in sorted(r.string_map().items()))
    elif name == "SUPPORTED":
        m = r.string_multimap()
        s = " ".join(f"{k}={','.join(v)}" for k, v in sorted(m.items()) if k in ("COMPRESSION", "PROTOCOL_VERSIONS", "CQL_VERSION"))
    elif name == "AUTHENTICATE":
        s = r.string()
    elif name in ("AUTH_RESPONSE", "AUTH_CHALLENGE", "AUTH_SUCCESS"):
        tok = r.bytes_()
        s = f"token=<{'null' if tok is None else len(tok)} bytes, redacted>"
    elif name == "QUERY":
        q = r.long_string()
        s = f"cl={CONSISTENCY.get(r.short(), '?')} q=\"{clip(q)}\""
    elif name == "PREPARE":
        s = f"q=\"{clip(r.long_string())}\""
    elif name == "EXECUTE":
        pid = r.short_bytes()
        s = f"id={pid.hex()[:12]}"
        if version >= 5:
            s += f" result_md={r.short_bytes().hex()[:12]}"
        s += f" cl={CONSISTENCY.get(r.short(), '?')}"
    elif name == "BATCH":
        btype = r.byte()
        n = r.short()
        kinds = []
        for _ in range(n):
            k = r.byte()
            if k == 0:
                r.long_string()
                kinds.append("q")
            else:
                r.short_bytes()
                kinds.append("p")
            for _ in range(r.short()):
                r.bytes_()  # [value]; named values are not allowed in batches
        s = f"type={BATCH_TYPES.get(btype, btype)} n={n} [{''.join(kinds)}] cl={CONSISTENCY.get(r.short(), '?')}"
    elif name == "REGISTER":
        s = ",".join(r.string_list())
    elif name == "ERROR":
        code = r.int()
        s = f"code=0x{code:04x}({ERROR_CODES.get(code, '?')}) msg=\"{clip(r.string(), 80)}\""
    elif name == "RESULT":
        kind = r.int()
        s = RESULT_KINDS.get(kind, f"kind={kind}")
        if kind == 3:
            s += " " + r.string()
        elif kind == 4:
            s += f" id={r.short_bytes().hex()[:12]}"
        elif kind == 5:
            s += f" {r.string()} {r.string()} {r.string()}"
        elif kind == 2:
            mflags = r.int()
            s += f" cols={r.int()}" + (" has_more_pages" if mflags & 0x0002 else "")
    elif name == "EVENT":
        s = r.string()
    return " ".join(x for x in [s] + extra if x), None


class StreamDecoder:
    """Splits one direction of a connection into CQL frames."""

    def __init__(self, data, is_response):
        self.data, self.p, self.is_response = data, 0, is_response
        self.modern = False  # v5 segment framing active
        self.frames = []     # (version, flags, stream, opcode, length, summary, note)
        self.notes = []

    def legacy_frame(self, buf, pos):
        if len(buf) - pos < 9:
            return None
        version_byte, flags, stream, opcode, length = struct.unpack(">BBhBi", buf[pos:pos + 9])
        if len(buf) - pos - 9 < length:
            return None
        body = buf[pos + 9:pos + 9 + length]
        return version_byte, flags, stream, opcode, length, body, pos + 9 + length

    def add_frame(self, version_byte, flags, stream, opcode, length, body):
        is_resp = bool(version_byte & 0x80)
        if is_resp != self.is_response:
            raise DecodeError(f"direction bit mismatch at frame {len(self.frames)}")
        version = version_byte & 0x7F
        try:
            summary, _ = summarize(version, flags, opcode, body, self.is_response)
        except DecodeError as e:
            summary = f"<body decode error: {e}>"
        self.frames.append((version, flags, stream, opcode, length, summary))
        return version, opcode

    def decode_legacy_until_switch(self, switch_after):
        """Decode legacy frames; stop after the frame for which switch_after(...) is true."""
        while self.p < len(self.data):
            f = self.legacy_frame(self.data, self.p)
            if f is None:
                raise DecodeError(f"truncated legacy frame at offset {self.p}")
            version_byte, flags, stream, opcode, length, body, nxt = f
            version, opcode = self.add_frame(version_byte, flags, stream, opcode, length, body)
            self.p = nxt
            if switch_after(version, opcode):
                self.modern = True
                self.notes.append(f"switched to v5 segment framing after {OPCODES[opcode]} (offset {self.p})")
                return

    def decode_segments(self):
        pending = b""  # envelope bytes spanning non-self-contained segments
        nseg = ncomp = 0
        while self.p < len(self.data):
            hdr = self.data[self.p:self.p + 6]
            if len(hdr) < 6:
                raise DecodeError(f"truncated segment header at {self.p}")
            h = int.from_bytes(hdr[:3], "little")
            got_crc = int.from_bytes(hdr[3:6], "little")
            if crc24(hdr[:3]) == got_crc:
                plen, self_contained, hsize, compressed = h & MAX_SEGMENT_PAYLOAD, bool(h & (1 << 17)), 6, False
            else:
                hdr = self.data[self.p:self.p + 8]
                h = int.from_bytes(hdr[:5], "little")
                if len(hdr) < 8 or crc24(hdr[:5]) != int.from_bytes(hdr[5:8], "little"):
                    raise DecodeError(f"segment header CRC24 mismatch at {self.p}")
                plen, self_contained, hsize, compressed = h & MAX_SEGMENT_PAYLOAD, bool(h & (1 << 34)), 8, True
                if (h >> 17) & MAX_SEGMENT_PAYLOAD == 0:
                    compressed = False  # uncompressed length 0 => payload stored uncompressed
            start = self.p + hsize
            payload = self.data[start:start + plen]
            trailer = self.data[start + plen:start + plen + 4]
            if len(payload) < plen or len(trailer) < 4:
                raise DecodeError(f"truncated segment payload at {self.p}")
            if crc32(payload) != int.from_bytes(trailer, "little"):
                raise DecodeError(f"segment payload CRC32 mismatch at {self.p}")
            self.p = start + plen + 4
            nseg += 1
            if compressed:
                ncomp += 1
                self.frames.append((5, 0, 0, None, plen, f"<compressed segment, self_contained={self_contained}>"))
                continue
            if self_contained:
                q = 0
                while q < len(payload):
                    f = self.legacy_frame(payload, q)
                    if f is None:
                        raise DecodeError("partial envelope inside self-contained segment")
                    version_byte, flags, stream, opcode, length, body, q = f
                    self.add_frame(version_byte, flags, stream, opcode, length, body)
            else:
                pending += payload
                f = self.legacy_frame(pending, 0)
                if f is not None:
                    version_byte, flags, stream, opcode, length, body, q = f
                    self.add_frame(version_byte, flags, stream, opcode, length, body)
                    self.notes.append(f"envelope of {length} bytes reassembled from non-self-contained segments")
                    if q != len(pending):
                        raise DecodeError("trailing bytes after multi-segment envelope")
                    pending = b""
        if pending:
            raise DecodeError("stream ended inside a multi-segment envelope")
        self.notes.append(f"{nseg} segments ({ncomp} compressed), all CRCs valid")


def decode_connection(req_bytes, resp_bytes):
    resp = StreamDecoder(resp_bytes, True)
    # Response side switches after READY/AUTHENTICATE answering a v5 STARTUP.
    resp.decode_legacy_until_switch(lambda v, op: v >= 5 and op in (0x02, 0x03))
    switched = resp.modern
    if switched:
        resp.decode_segments()
    req = StreamDecoder(req_bytes, False)
    req.decode_legacy_until_switch(lambda v, op: switched and v >= 5 and op == 0x01)
    if req.modern:
        req.decode_segments()
    return req, resp


def fmt_frames(dec, tag):
    out = []
    for version, flags, stream, opcode, length, summary in dec.frames:
        fl = "".join(c for bit, c in ((FLAG_COMPRESSION, "C"), (FLAG_TRACING, "T"), (FLAG_CUSTOM_PAYLOAD, "P"),
                                      (FLAG_WARNING, "W"), (FLAG_BETA, "B")) if flags & bit) or "-"
        op = OPCODES.get(opcode, "SEGMENT" if opcode is None else f"0x{opcode:02x}")
        out.append(f"{tag} v{version} s={stream:>6} {op:<14} f={fl:<3} len={length:>7} {summary}".rstrip())
    return out


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    req_bytes = open(sys.argv[1], "rb").read()
    resp_bytes = open(sys.argv[2], "rb").read()
    ok = True
    try:
        req, resp = decode_connection(req_bytes, resp_bytes)
    except DecodeError as e:
        print(f"DECODE ERROR: {e}")
        sys.exit(1)
    lines = [f"# request bytes={len(req_bytes)} frames={len(req.frames)}"]
    lines += [f"# note: {n}" for n in req.notes]
    lines += fmt_frames(req, ">")
    lines += [f"# response bytes={len(resp_bytes)} frames={len(resp.frames)}"]
    lines += [f"# note: {n}" for n in resp.notes]
    lines += fmt_frames(resp, "<")
    # Every request stream id should be answered (responses can be out of order).
    req_streams = [f[2] for f in req.frames if f[3] is not None]
    resp_streams = [f[2] for f in resp.frames if f[3] is not None and f[2] >= 0]
    unanswered = len(req_streams) - len(resp_streams)
    if unanswered:
        lines.append(f"# note: {unanswered} request(s) without a response in capture (connection closed mid-flight)")
    print("\n".join(lines))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
