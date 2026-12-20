#!/usr/bin/env python3
"""Cross-check the codec's LZ4 output against the reference implementation (liblz4).

    CQL_CODEC_DUMP_DIR=<dump-dir> build/codec_test <fixtures-dir> fixtures_round_trip
    lz4_crosscheck.py <fixtures-dir> <dump-dir>

With CQL_CODEC_DUMP_DIR set, the fixture test writes what the library's encoder produced
from each capture:
  <fixture>.<conn>.<dir>.v5lz4.bin   the segment-framed part of a v5 stream, written again
                                     as LZ4-format segments
  <fixture>.<conn>.<dir>.v4lz4.bin   a v3/v4 stream written again with LZ4 bodies
This script reads those files without any code from the library: it parses the segments
and frames itself, checks CRC24 / CRC32 / length fields, decompresses with liblz4's
LZ4_decompress_safe, and compares the result with the capture (decoded the same way).
Exit status 77 means liblz4 could not be loaded.
"""
import ctypes
import ctypes.util
import os
import re
import sys
import zlib


def load_lz4():
    for name in (ctypes.util.find_library("lz4"), "liblz4.so.1", "liblz4.so"):
        if not name:
            continue
        try:
            lib = ctypes.CDLL(name)
            lib.LZ4_decompress_safe.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int,
                                                ctypes.c_int]
            lib.LZ4_decompress_safe.restype = ctypes.c_int
            lib.LZ4_versionString.restype = ctypes.c_char_p
            return lib
        except (OSError, AttributeError):
            continue
    return None


LZ4 = load_lz4()


def lz4_decompress(block, size):
    out = ctypes.create_string_buffer(max(size, 1))
    n = LZ4.LZ4_decompress_safe(bytes(block), out, len(block), size)
    if n != size:
        raise ValueError(f"LZ4_decompress_safe returned {n}, expected {size}")
    return out.raw[:size]


def crc24(data):
    crc = 0x875060
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1974F0B
    return crc & 0xFFFFFF


def crc32(data):
    return zlib.crc32(data, zlib.crc32(b"\xfa\x2d\x55\xca"))


def segments(data, lz4_format, strict=False):
    """Yields (self_contained, payload, compressed) for a run of v5 segments. `strict` also
    enforces the sender's rule that a payload which does not shrink is stored (gocql does
    not follow it, so it is applied to this library's output only)."""
    pos, hsize = 0, 8 if lz4_format else 6
    while pos < len(data):
        if pos + hsize > len(data):
            raise ValueError(f"truncated segment header at {pos}")
        dsize = hsize - 3
        if crc24(data[pos:pos + dsize]) != int.from_bytes(data[pos + dsize:pos + hsize], "little"):
            raise ValueError(f"segment header CRC24 mismatch at {pos}")
        h = int.from_bytes(data[pos:pos + dsize], "little")
        length = h & 0x1FFFF
        if lz4_format:
            ulen, flag, spare = (h >> 17) & 0x1FFFF, (h >> 34) & 1, h >> 35
        else:
            ulen, flag, spare = 0, (h >> 17) & 1, h >> 18
        if spare:
            raise ValueError(f"reserved header bits set at {pos}")
        body = data[pos + hsize:pos + hsize + length]
        trailer = data[pos + hsize + length:pos + hsize + length + 4]
        if len(body) != length or len(trailer) != 4:
            raise ValueError(f"truncated segment at {pos}")
        if crc32(body) != int.from_bytes(trailer, "little"):
            raise ValueError(f"segment payload CRC32 mismatch at {pos}")
        if ulen:
            if strict and length >= ulen:
                raise ValueError(f"segment at {pos} sent compressed although it did not shrink")
            yield bool(flag), lz4_decompress(body, ulen), True
        else:
            yield bool(flag), body, False
        pos += hsize + length + 4


def frames(data, lz4_bodies):
    """Yields (version byte, flags without compression, stream, opcode, plain body)."""
    pos = 0
    while pos < len(data):
        if pos + 9 > len(data):
            raise ValueError(f"truncated frame header at {pos}")
        ver, flags, stream, op = data[pos], data[pos + 1], data[pos + 2:pos + 4], data[pos + 4]
        length = int.from_bytes(data[pos + 5:pos + 9], "big")
        body = data[pos + 9:pos + 9 + length]
        if len(body) != length:
            raise ValueError(f"truncated frame body at {pos}")
        compressed = bool(flags & 1) and (ver & 0x7F) < 5
        if compressed:
            if not lz4_bodies:
                raise ValueError("compressed body in a stream that should have none")
            body = lz4_decompress(body[4:], int.from_bytes(body[:4], "big"))
        yield ver, flags & ~1 if (ver & 0x7F) < 5 else flags, bytes(stream), op, body, compressed
        pos += 9 + length


def switch_offset(txt, tag):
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


def main():
    fixtures, dump = sys.argv[1], sys.argv[2]
    if LZ4 is None:
        print("liblz4 not found: cross-check skipped")
        return 77
    stats = dict(files=0, segments=0, seg_compressed=0, seg_bytes=0, frames=0, frame_compressed=0,
                 frame_bytes=0)
    failures = 0
    for name in sorted(os.listdir(dump)):
        m = re.fullmatch(r"(.+)\.(conn\d+)\.(request|response)\.(v5lz4|v4lz4)\.bin", name)
        if not m:
            continue
        fixture, conn, direction, kind = m.groups()
        ours = open(os.path.join(dump, name), "rb").read()
        capture = open(os.path.join(fixtures, fixture, f"{conn}.{direction}.bin"), "rb").read()
        txt = open(os.path.join(fixtures, fixture, f"{conn}.txt")).read()
        captured_lz4 = "COMPRESSION=lz4" in txt
        try:
            if kind == "v5lz4":
                off = switch_offset(txt, ">" if direction == "request" else "<")
                want = list(segments(capture[off:], captured_lz4)) if off is not None else []
                got = list(segments(ours, True, strict=True))
                if [(f, p) for f, p, _ in got] != [(f, p) for f, p, _ in want]:
                    raise ValueError("segments differ from the capture after decompression")
                stats["segments"] += len(got)
                stats["seg_compressed"] += sum(1 for _, _, c in got if c)
                stats["seg_bytes"] += sum(len(p) for _, p, _ in got)
            else:
                want = [f[:5] for f in frames(capture, captured_lz4)]
                got = list(frames(ours, True))
                if [f[:5] for f in got] != want:
                    raise ValueError("frames differ from the capture after decompression")
                stats["frames"] += len(got)
                stats["frame_compressed"] += sum(1 for f in got if f[5])
                stats["frame_bytes"] += sum(len(f[4]) for f in got)
            stats["files"] += 1
        except ValueError as e:
            failures += 1
            print(f"FAIL {name}: {e}")
    print(f"liblz4 {LZ4.LZ4_versionString().decode()}: {stats['files']} streams; "
          f"{stats['segments']} v5 segments ({stats['seg_compressed']} compressed, "
          f"{stats['seg_bytes']} payload bytes); {stats['frames']} v3/v4 frames "
          f"({stats['frame_compressed']} compressed, {stats['frame_bytes']} body bytes); "
          f"{failures} failed")
    if stats["files"] == 0:
        print("no dump files found")
        return 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
