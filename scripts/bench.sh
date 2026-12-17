#!/usr/bin/env bash
# Run a fixed cassandra-stress workload and save the summary.
#
#   scripts/bench.sh <label> [target_host]
#
# <label>        e.g. "direct" or "envoy-mirrored"; results go to
#                bench/results/<date>-<label>.txt
# target_host    contact point (default 172.30.42.11, i.e. direct to the cluster)
#
# The same script is reused to measure Envoy later (point target_host at the
# proxy) so direct-vs-proxied numbers come from an identical workload.
# Numbers from a laptop test bed are only meaningful relative to each other.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
label="${1:?usage: bench.sh <label> [target_host]}"
target="${2:-172.30.42.11}"
image="${CASSANDRA_IMAGE:-cassandra:5.0}"
n="${BENCH_OPS:-200000}"
threads="${BENCH_THREADS:-32}"
out="$root/bench/results/$(date +%Y-%m-%d)-$label.txt"
mkdir -p "$(dirname "$out")"

stress() {
  docker run --rm --network cqltb -e MAX_HEAP_SIZE=512M -e HEAP_NEWSIZE=128M "$image" \
    /opt/cassandra/tools/bin/cassandra-stress "$@" \
      cl=LOCAL_QUORUM \
      -rate threads="$threads" \
      -node "$target" \
      -mode native cql3 user=cassandra password=cassandra \
      -schema "replication(strategy=NetworkTopologyStrategy,dc1=3)"
}

{
  echo "# label=$label target=$target image=$image ops=$n threads=$threads"
  echo "# host: $(uname -srm), $(nproc) cpus, $(free -g | awk '/Mem:/{print $2}')G RAM, page size $(getconf PAGESIZE)"
  for op in write read; do
    echo "## $op"
    stress "$op" n="$n" 2>&1 | sed -n '/^Results:/,$p'
  done
} | tee "$out"
echo "saved $out"
