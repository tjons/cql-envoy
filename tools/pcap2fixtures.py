#!/usr/bin/env python3
"""Split a pcap of CQL traffic into per-connection, per-direction byte fixtures.

    pcap2fixtures.py <capture.pcap> <out_dir> [--port 9042]

For each TCP connection to the CQL port it writes:
    connNN.request.bin    client -> server bytes, reassembled in sequence order
    connNN.response.bin   server -> client bytes
    connNN.txt            decoded summary (tools/cqldump.py), the golden expectation
and a manifest.json describing every connection.

Needs `tshark` on PATH. Retransmissions are dropped and overlapping segments
are de-duplicated by TCP sequence number.
"""
import argparse
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cqldump  # noqa: E402


def read_segments(pcap, port):
    fields = ["frame.time_epoch", "tcp.stream", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport", "tcp.seq", "tcp.payload"]
    cmd = ["tshark", "-r", pcap, "-n",
           "-Y", f"tcp.port == {port} && tcp.len > 0 && !tcp.analysis.retransmission",
           "-T", "fields", "-E", "separator=\t"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    for line in out.splitlines():
        ts, stream, src, sport, dst, dport, seq, payload = line.split("\t")
        yield float(ts), int(stream), src, int(sport), dst, int(dport), int(seq), bytes.fromhex(payload.replace(":", ""))


def reassemble(segs):
    """segs: list of (seq, bytes) relative seq numbers -> contiguous bytes."""
    data = bytearray()
    base = None
    for seq, payload in sorted(segs, key=lambda s: s[0]):
        if base is None:
            base = seq
        off = seq - base
        if off > len(data):
            raise ValueError(f"gap in TCP stream at relative seq {seq} (capture dropped packets?)")
        data[off:off + len(payload)] = payload
    return bytes(data)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("out_dir")
    ap.add_argument("--port", type=int, default=9042)
    args = ap.parse_args()

    conns = {}
    for ts, stream, src, sport, dst, dport, seq, payload in read_segments(args.pcap, args.port):
        c = conns.setdefault(stream, {"first_ts": ts, "req": [], "resp": []})
        if dport == args.port:
            c["client"], c["server"] = f"{src}:{sport}", f"{dst}:{dport}"
            c["req"].append((seq, payload))
        else:
            c["client"], c["server"] = f"{dst}:{dport}", f"{src}:{sport}"
            c["resp"].append((seq, payload))

    os.makedirs(args.out_dir, exist_ok=True)
    manifest, failures = [], 0
    for i, (stream, c) in enumerate(sorted(conns.items(), key=lambda kv: kv[1]["first_ts"])):
        name = f"conn{i:02d}"
        req, resp = reassemble(c["req"]), reassemble(c["resp"])
        for suffix, blob in (("request", req), ("response", resp)):
            with open(os.path.join(args.out_dir, f"{name}.{suffix}.bin"), "wb") as f:
                f.write(blob)
        entry = {"name": name, "client": c["client"], "server": c["server"],
                 "request_bytes": len(req), "response_bytes": len(resp)}
        try:
            rq, rs = cqldump.decode_connection(req, resp)
            lines = [f"# request bytes={len(req)} frames={len(rq.frames)}"]
            lines += [f"# note: {n}" for n in rq.notes] + cqldump.fmt_frames(rq, ">")
            lines += [f"# response bytes={len(resp)} frames={len(rs.frames)}"]
            lines += [f"# note: {n}" for n in rs.notes] + cqldump.fmt_frames(rs, "<")
            entry["versions"] = sorted({f[0] for f in rq.frames})
            entry["v5_segments"] = rq.modern or rs.modern
            entry["request_frames"], entry["response_frames"] = len(rq.frames), len(rs.frames)
        except cqldump.DecodeError as e:
            lines = [f"DECODE ERROR: {e}"]
            entry["decode_error"] = str(e)
            failures += 1
        with open(os.path.join(args.out_dir, f"{name}.txt"), "w") as f:
            f.write("\n".join(lines) + "\n")
        manifest.append(entry)

    with open(os.path.join(args.out_dir, "manifest.json"), "w") as f:
        json.dump({"pcap": os.path.basename(args.pcap), "port": args.port, "connections": manifest}, f, indent=2)
        f.write("\n")
    print(f"{args.out_dir}: {len(manifest)} connections, {failures} decode failures")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
