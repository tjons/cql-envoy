#!/usr/bin/env bash
# Runs ON THE BUILD VM, as the build user, inside tmux, from a checkout of this
# repo (default ~/cql-e2e):
#
#   tmux new-session -d -s e2e 'bash -l ~/cql-e2e/infra/vm-e2e.sh'
#
# End-to-end runs of the built Envoy (/srv/envoy-build/envoy-contrib, left
# there by vm-session.sh) against the Cassandra test bed with real drivers,
# through scripts/proxied.sh. Each step's output, a one-line status and the
# harness's result files go to the cache volume, so they survive the idle
# reaper deleting the server.
set -u

repo="${REPO:-$HOME/cql-e2e}"
out="/srv/envoy-build/persist/logs/e2e-$(date -u +%Y%m%dT%H%M%S)"
mkdir -p "$out"
status="$out/status"
ln -sfn "$out" /srv/envoy-build/persist/logs/e2e-latest
cd "$repo" || exit 1

step() {
  local name=$1; shift
  echo "$(date -u +%T) START $name" >> "$status"
  local start=$SECONDS rc=0
  "$@" > "$out/$name.log" 2>&1 || rc=$?
  echo "$(date -u +%T) END   $name rc=$rc secs=$((SECONDS - start))" >> "$status"
  # Keep the harness's summaries (not the bulky raw captures) next to the log.
  if [ -d bench/runs ]; then
    mkdir -p "$out/runs"
    rsync -a --prune-empty-dirs --include '*/' --include '*.json' --include '*.txt' \
      --include '*.yaml' --include 'access*.log' --include 'envoy*.log' --exclude '*' \
      bench/runs/ "$out/runs/" 2>/dev/null
  fi
  return "$rc"
}

compose="docker compose -f testbed/docker-compose.yml"
mirrored="TOPOLOGY_MODE=mirrored TOPOLOGY_TEMPLATE=envoy/examples/proxied-topology.tmpl"

step testbed-up   $compose up -d --wait cassandra1 cassandra2 cassandra3
step testbed-init $compose run --rm init
step pull-socat   docker pull alpine/socat

# 1. The harness itself on this machine, with plain forwarders.
step harness-socat    env PROXY_KIND=socat scripts/proxied.sh passthrough audit
# 2. The binary runs in the harness's container; hop only, no filter.
step envoy-nofilter   env CQL_FILTER=off scripts/proxied.sh passthrough
# 3. The filter in pass-through mode.
step filter-pass      scripts/proxied.sh passthrough audit stats
# 4. Mirrored mode, address-per-node: the main event.
step mirrored         env $mirrored scripts/proxied.sh mirrored passthrough audit stats
# 5. Failover, pass-through and mirrored.
step failover-pass    env FAILOVER_REPS=2 scripts/proxied.sh failover
step failover-mirror  env $mirrored FAILOVER_REPS=2 scripts/proxied.sh failover
# 6. Benchmarks: hop only, filter pass-through, filter mirrored.
step bench-nofilter   env CQL_FILTER=off scripts/proxied.sh bench
step bench-pass       scripts/proxied.sh bench
step bench-mirrored   env $mirrored BENCH_SCOPE=cluster scripts/proxied.sh bench

step testbed-stop $compose stop
echo "$(date -u +%T) ALL DONE" >> "$status"
