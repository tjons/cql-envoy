#!/usr/bin/env bash
# Runs ON THE BUILD VM, as the build user, inside tmux, from a checkout of this
# repo (default ~/cql-e2e), after vm-session.sh has left an optimised binary at
# /srv/envoy-build/envoy-contrib-opt:
#
#   tmux new-session -d -s bench 'bash -l ~/cql-e2e/infra/vm-bench.sh'
#
# Benchmarks direct against proxied with the optimised binary (PLAN 6.1):
# the hop alone, the filter passing through, and the filter in mirrored mode.
# Results go to the cache volume.
set -u

repo="${REPO:-$HOME/cql-e2e}"
bin="${ENVOY_BIN:-/srv/envoy-build/envoy-contrib-opt}"
out="/srv/envoy-build/persist/logs/bench-$(date -u +%Y%m%dT%H%M%S)"
mkdir -p "$out"
status="$out/status"
ln -sfn "$out" /srv/envoy-build/persist/logs/bench-latest
cd "$repo" || exit 1

step() {
  local name=$1; shift
  echo "$(date -u +%T) START $name" >> "$status"
  local start=$SECONDS rc=0
  "$@" > "$out/$name.log" 2>&1 || rc=$?
  echo "$(date -u +%T) END   $name rc=$rc secs=$((SECONDS - start))" >> "$status"
  if [ -d bench/runs ]; then
    mkdir -p "$out/runs"
    rsync -a --prune-empty-dirs --include '*/' --include '*.json' --include '*.txt' \
      --include '*.yaml' --exclude '*' bench/runs/ "$out/runs/" 2>/dev/null
  fi
  return "$rc"
}

if [ ! -x "$bin" ]; then
  echo "$(date -u +%T) no optimised binary at $bin" >> "$status"
  echo "$(date -u +%T) ALL DONE" >> "$status"
  exit 1
fi

compose="docker compose -f testbed/docker-compose.yml"
mirrored="TOPOLOGY_MODE=mirrored TOPOLOGY_TEMPLATE=envoy/examples/proxied-topology.tmpl"
reps="${BENCH_REPS:-5}"

step testbed-up   $compose up -d --wait cassandra1 cassandra2 cassandra3
step testbed-init $compose run --rm init

step bench-nofilter env ENVOY_BIN="$bin" BENCH_REPS="$reps" CQL_FILTER=off scripts/proxied.sh bench
step bench-pass     env ENVOY_BIN="$bin" BENCH_REPS="$reps" scripts/proxied.sh bench
step bench-mirrored env ENVOY_BIN="$bin" BENCH_REPS="$reps" $mirrored BENCH_SCOPE=cluster scripts/proxied.sh bench

step testbed-stop $compose stop
echo "$(date -u +%T) ALL DONE" >> "$status"
