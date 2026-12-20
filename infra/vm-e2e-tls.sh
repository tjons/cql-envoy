#!/usr/bin/env bash
# Runs ON THE BUILD VM, as the build user, inside tmux, from a checkout of this
# repo (default ~/cql-e2e2):
#
#   tmux new-session -d -s tls 'bash -l ~/cql-e2e2/infra/vm-e2e-tls.sh'
#
# Second round of end-to-end runs with the real filter: mirrored mode with
# sticky contact routing, then transparent mTLS (both modes) with the filter in
# the chain, certificates from file-based SDS, and certificate rotation.
# WAIT_FOR names a status file to wait on first (another run still using the
# machine). Results go to the cache volume.
set -u

repo="${REPO:-$HOME/cql-e2e2}"
out="/srv/envoy-build/persist/logs/e2e-tls-$(date -u +%Y%m%dT%H%M%S)"
mkdir -p "$out"
status="$out/status"
ln -sfn "$out" /srv/envoy-build/persist/logs/e2e-tls-latest
cd "$repo" || exit 1

if [ -n "${WAIT_FOR:-}" ]; then
  echo "$(date -u +%T) waiting for $WAIT_FOR" >> "$status"
  until grep -q 'ALL DONE' "$WAIT_FOR" 2>/dev/null; do sleep 20; done
fi

step() {
  local name=$1; shift
  echo "$(date -u +%T) START $name" >> "$status"
  local start=$SECONDS rc=0
  "$@" > "$out/$name.log" 2>&1 || rc=$?
  echo "$(date -u +%T) END   $name rc=$rc secs=$((SECONDS - start))" >> "$status"
  if [ -d bench/runs ]; then
    mkdir -p "$out/runs"
    rsync -a --prune-empty-dirs --include '*/' --include '*.json' --include '*.txt' \
      --include '*.yaml' --exclude 'sds/**' --exclude '*' bench/runs/ "$out/runs/" 2>/dev/null
  fi
  return "$rc"
}

plain="docker compose -f testbed/docker-compose.yml"
tls="docker compose -f testbed/docker-compose.yml -f testbed/docker-compose.tls.yml"
nodes="cassandra1 cassandra2 cassandra3"
mirrored="TOPOLOGY_MODE=mirrored TOPOLOGY_TEMPLATE=envoy/examples/proxied-topology.tmpl"

# --- plain test bed: mirrored mode with sticky contact routing ---------------
step plain-up            $plain up -d --wait $nodes
step plain-init          $plain run --rm init
step mirrored-sticky     env $mirrored scripts/proxied.sh mirrored passthrough audit stats
step mirrored-roundrobin env $mirrored CONTACT_LB=round_robin scripts/proxied.sh mirrored
step failover-sticky     env $mirrored FAILOVER_REPS=2 scripts/proxied.sh failover

# --- TLS test bed ------------------------------------------------------------
step gen-certs           testbed/tls/gen-certs.sh
step tls-up              $tls up -d --wait $nodes
step tls-init            $tls run --rm init
step tls-upstream-pass   env TLS_MODE=upstream scripts/proxied.sh tls
step tls-both-pass       env TLS_MODE=both scripts/proxied.sh tls passthrough audit stats
step tls-upstream-mirror env TLS_MODE=upstream TLS_SECRETS=sds $mirrored scripts/proxied.sh mirrored tls rotation
step tls-both-mirror     env TLS_MODE=both TLS_SECRETS=sds $mirrored scripts/proxied.sh mirrored tls rotation
step tls-both-failover   env TLS_MODE=both $mirrored FAILOVER_REPS=2 scripts/proxied.sh failover

# --- back to the plain test bed, stopped -------------------------------------
step plain-again         $plain up -d --wait $nodes
step stop                $plain stop
echo "$(date -u +%T) ALL DONE" >> "$status"
