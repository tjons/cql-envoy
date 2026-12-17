#!/usr/bin/env bash
# Capture the CQL traffic of one command into fixtures/<name>/.
#
#   scripts/capture.sh <name> -- <command> [args...]
#
# Runs tcpdump (testbed/capture image, host network) on the test bed bridge
# cqltb0 while <command> runs, then splits the pcap into per-connection
# fixtures with tools/pcap2fixtures.py. The pcap is streamed to the host so
# files are owned by the invoking user.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
name="${1:?usage: capture.sh <name> -- <command...>}"; shift
[[ "${1:-}" == "--" ]] && shift
(( $# > 0 )) || { echo "usage: capture.sh <name> -- <command...>" >&2; exit 2; }

out="$root/fixtures/$name"
rm -rf "$out"; mkdir -p "$out"
cname="cqltb-capture-$$"
errlog="$(mktemp)"

docker image inspect cqltb-capture >/dev/null 2>&1 || docker build -q -t cqltb-capture "$root/testbed/capture" >/dev/null

docker run --rm --name "$cname" --network host --cap-add NET_RAW --cap-add NET_ADMIN \
  cqltb-capture -i cqltb0 -U -s 0 -w - 'tcp port 9042' >"$out/capture.pcap" 2>"$errlog" &
cap_pid=$!
cleanup() { docker stop -t 2 "$cname" >/dev/null 2>&1 || true; wait "$cap_pid" 2>/dev/null || true; rm -f "$errlog"; }
trap cleanup EXIT

for _ in $(seq 50); do grep -q "listening on" "$errlog" && break; sleep 0.2; done
grep -q "listening on" "$errlog" || { cat "$errlog" >&2; echo "tcpdump did not start" >&2; exit 1; }

set +e
"$@"
rc=$?
set -e
sleep 1  # let trailing packets (connection close) land
cleanup; trap - EXIT

python3 "$root/tools/pcap2fixtures.py" "$out/capture.pcap" "$out"
exit $rc
