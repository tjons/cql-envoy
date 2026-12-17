#!/usr/bin/env python3
"""Build a libFuzzer seed corpus for decoder_fuzz from the captured fixtures.

    make_corpus.py <fixtures-dir> <corpus-dir>

Each seed is: mode byte, chunking seed byte, wire data (see fuzz/decoder_fuzz.cc).
For every connection this writes
  - the start of each direction as legacy frames (mode 0 / 1),
  - for v5 captures, the segment-framed part of each direction (mode 2 / 3, or 4 / 5 for
    LZ4 segments),
  - the start of the conversation as interleaved records for whole-connection mode (6),
  - for uncompressed v5 captures, small frames as records for the "harness wraps the
    segments" variant (mode bit 3),
  - stream bytes as plain input for the LZ4 compressor (mode bit 4).
Seeds are capped so they stay under the fuzzer's -max_len.
"""
import hashlib
import os
import re
import sys

CAP = 6000


def switch_offset(txt, tag):
    """Offset at which a direction switches to v5 segments, from the golden summary."""
    section = None
    for line in txt.splitlines():
        if line.startswith("# request"):
            section = ">"
        elif line.startswith("# response"):
            section = "<"
        m = re.search(r"switched to v5 segment framing after \w+ \(offset (\d+)\)", line)
        if m and section == tag:
            return int(m.group(1))
    return None


def records(direction_bit, data):
    out = bytearray()
    for i in range(0, len(data), 127):
        chunk = data[i:i + 127]
        out.append(direction_bit | len(chunk))
        out += chunk
    return bytes(out)


def main():
    fixtures, corpus = sys.argv[1], sys.argv[2]
    os.makedirs(corpus, exist_ok=True)
    n = 0

    def emit(mode, data, seed=7):
        nonlocal n
        seed = bytes([mode, seed]) + data[:CAP]
        with open(os.path.join(corpus, hashlib.sha1(seed).hexdigest()), "wb") as f:
            f.write(seed)
        n += 1

    for d in sorted(os.listdir(fixtures)):
        path = os.path.join(fixtures, d)
        if not os.path.isdir(path):
            continue
        for name in sorted(os.listdir(path)):
            if not name.endswith(".request.bin"):
                continue
            conn = name[:-len(".request.bin")]
            try:
                req = open(os.path.join(path, name), "rb").read()
                resp = open(os.path.join(path, conn + ".response.bin"), "rb").read()
                txt = open(os.path.join(path, conn + ".txt")).read()
            except OSError:
                continue
            # Compressor mode (mode bit 4): stream bytes as plain input, from two places,
            # once as they are and once repeated by the harness (chunking-seed bit 7).
            for stream in (req, resp):
                emit(0x10, stream[:CAP])
                emit(0x11, stream[len(stream) // 2:][:CAP // 8], seed=0x80 | 37)
            rq, rs = switch_offset(txt, ">"), switch_offset(txt, "<")
            lz4 = "COMPRESSION=lz4" in txt
            emit(0, req if rq is None else req[:rq])
            emit(1, resp if rs is None else resp[:rs])
            if rq is not None and rs is not None:
                seg = 4 if lz4 else 2
                emit(seg, req[rq:])
                emit(seg | 1, resp[rs:])
                # Conversation order: requests up to STARTUP, the server's replies up to
                # the switch, then the segment-framed remainder of each side.
                conv = records(0x00, req[:rq]) + records(0x80, resp[:rs])
                conv += records(0x00, req[rq:rq + 1500]) + records(0x80, resp[rs:rs + 3000])
                emit(6, conv)
            else:
                emit(6, records(0x00, req[:1500]) + records(0x80, resp[:3000]))
            # Mode bit 3: frames as self-contained segment payloads the harness wraps
            # itself (records of at most 127 bytes: one small frame each, cut otherwise).
            for bit, stream in ((0, req), (1, resp)):
                wrapped, pos = bytearray(), (rq if bit == 0 else rs) or 0
                if rq is not None and not lz4:
                    while pos + 6 <= len(stream) and len(wrapped) < CAP:
                        plen = int.from_bytes(stream[pos:pos + 3], "little") & 0x1FFFF
                        payload = stream[pos + 6:pos + 6 + plen]
                        pos += 6 + plen + 4
                        if plen <= 127:
                            wrapped += bytes([0x80 | plen]) + payload
                    emit(2 | 8 | bit, bytes(wrapped))
                    emit(4 | 8 | bit, bytes(wrapped))
    print(f"wrote {n} seeds to {corpus}")


if __name__ == "__main__":
    main()
