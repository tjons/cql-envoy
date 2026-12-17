#!/usr/bin/env python3
"""Writes the seed corpus for parser_fuzz: one file per line of the seeds file, plus a few
inputs for the value-parser mode (first byte 0x01, then type, literal kind, text)."""
import hashlib
import os
import sys


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: make_corpus.py <corpus-dir> <seeds.txt>", file=sys.stderr)
        return 2
    out, seeds = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    blobs = []
    with open(seeds, "rb") as f:
        for line in f:
            line = line.rstrip(b"\r\n")
            if line and not line.startswith(b"#"):
                # "\n" in a seed stands for a newline (line comments need one).
                blobs.append(line.replace(b"\\n", b"\n"))
    values = [b"acme", b"42", b"-129", b"12345678-9abc-def0-1234-56789abcdef0", b"true",
              b"2026-12-01", b"2026-12-01T10:20:30.456+02:00", b"::ffff:10.0.0.1",
              b"2001:db8::1", b"0xcafe", b"\x00\x00\x00\x02\x00\x00\x00\x01a\x00\x00\x00\x00"]
    for vtype in range(15):
        for kind in range(7):
            for v in values:
                blobs.append(bytes([1, vtype, kind]) + v)
    # JSON documents of INSERT ... JSON (first byte 0x02).
    docs = [rb'{}', rb'{"k": "acme", "v": 1}', rb'{"K": 42, "\"MyCol\"": true, "c": null}',
            rb'{"k": "a\u0041\ud83d\ude00\n", "v": [1, 2.5e3, {"x": [null, false]}], "w": {}}',
            rb'{"k": "acme", "K": "evil"}', rb'{"\"k\"": 1, "k": 2}', rb'{"\"\"k\"\"": 1, "\"K\"": 2}',
            rb'{"p\u212a": 1}', rb'{"k": "12345678-9abc-def0-1234-56789abcdef0", "t": 1796119200000}',
            rb'{"k": "0xcafe", "d": "2026-12-01", "i": "::ffff:10.0.0.1", "b": "TRUE", "n": "-42"}',
            rb'{"k": -0, "x": -9223372036854775808, "y": 123456789012345678901234567890}',
            b'{"k": "\xc3\xa9", "\\"gr\xc3\xb6\xc3\x9fe\\"": 1}', rb' { "k" : "x" } ', rb'{"": "", "\"\"": 1}',
            rb'{"k": [[[[[[1]]]]]]}', rb'[{"k": 1}]', rb'{"k": 1} x', rb'{"k": 01}', rb'{"k": "\ud800"}']
    for d in docs:
        blobs.append(b"\x02" + d)
        blobs.append(b"INSERT INTO t JSON '" + d.replace(b"'", b"''") + b"'")
    for b in blobs:
        with open(os.path.join(out, hashlib.sha1(b).hexdigest()[:16]), "wb") as f:
            f.write(b)
    print(f"{len(blobs)} seeds in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
