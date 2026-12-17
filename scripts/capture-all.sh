#!/usr/bin/env bash
# Regenerate driver fixture sets. Requires the test bed to be running:
#   docker compose -f testbed/docker-compose.yml up -d --wait && \
#   docker compose -f testbed/docker-compose.yml run --rm init
#
#   scripts/capture-all.sh                 # every driver
#   scripts/capture-all.sh python java     # only these drivers
#   scripts/capture-all.sh contact-alias   # python + java through a forwarder
#
# gocql runs on the host (needs go). The Python and Java workloads run as
# containers on the test bed network with fixed addresses, so they need only
# docker; their traffic crosses the same bridge (cqltb0) that capture.sh taps.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"

drivers=("$@")
(( ${#drivers[@]} )) || drivers=(gocql python java contact-alias)

cap() { "$root/scripts/capture.sh" "$@"; }

capture_gocql() {
  local bin
  bin="$(mktemp -d)/gocql-workload"
  (cd "$root/workloads/gocql" && go build -o "$bin" .)

  # Protocol versions, uncompressed.
  cap gocql-v3            -- "$bin" -proto 3
  cap gocql-v4            -- "$bin" -proto 4
  cap gocql-v5            -- "$bin" -proto 5
  cap gocql-negotiate     -- "$bin" -proto 0 -scenario handshake
  # Compression (v4: per-frame body compression; v5: compressed segments, LZ4 only).
  cap gocql-v4-snappy     -- "$bin" -proto 4 -compress snappy
  cap gocql-v4-lz4        -- "$bin" -proto 4 -compress lz4
  cap gocql-v5-lz4        -- "$bin" -proto 5 -compress lz4
  # Auth failure.
  cap gocql-v4-badcreds   -- "$bin" -proto 4 -scenario badcreds
  cap gocql-v5-badcreds   -- "$bin" -proto 5 -scenario badcreds
}

# Same matrix for a containerised workload: capture_container <driver> <client ip>.
# Driver versions are pinned in workloads/<driver>/ (requirements.txt, pom.xml).
capture_container() {
  local drv="$1" ip="$2" image="cqltb-workload-$1"
  docker build -q -t "$image" "$root/workloads/$drv" >/dev/null
  local run=(docker run --rm --network cqltb --ip "$ip" "$image")

  # Protocol versions, uncompressed.
  cap "$drv-v3"           -- "${run[@]}" --proto 3
  cap "$drv-v4"           -- "${run[@]}" --proto 4
  cap "$drv-v5"           -- "${run[@]}" --proto 5
  # Driver default: no version configured, the driver negotiates.
  cap "$drv-negotiate"    -- "${run[@]}" --proto 0 --scenario handshake
  # Compression (v4: per-frame body compression; v5: compressed segments, LZ4 only).
  cap "$drv-v4-snappy"    -- "${run[@]}" --proto 4 --compress snappy
  cap "$drv-v4-lz4"       -- "${run[@]}" --proto 4 --compress lz4
  cap "$drv-v5-lz4"       -- "${run[@]}" --proto 5 --compress lz4
  # Auth failure.
  cap "$drv-v4-badcreds"  -- "${run[@]}" --proto 4 --scenario badcreds
  cap "$drv-v5-badcreds"  -- "${run[@]}" --proto 5 --scenario badcreds
}

# Contact point that is not a node address: a TCP forwarder at 172.30.42.50
# relays to cassandra1 (172.30.42.11), so the address the driver dials differs
# from every address in system.local / system.peers_v2. Shows how each driver
# reconciles the two (driver compatibility matrix, PLAN 4.4). The forwarder's
# own leg to cassandra1 is captured too (client 172.30.42.50 in the manifest).
capture_contact_alias() {
  local fwd="cqltb-fwd-$$" drv
  docker run -d --rm --name "$fwd" --network cqltb --ip 172.30.42.50 alpine/socat \
    tcp-listen:9042,fork,reuseaddr tcp-connect:172.30.42.11:9042 >/dev/null
  trap "docker stop -t 1 '$fwd' >/dev/null 2>&1 || true" EXIT
  sleep 1
  for drv in python:172.30.42.21 java:172.30.42.22; do
    local image="cqltb-workload-${drv%%:*}"
    docker build -q -t "$image" "$root/workloads/${drv%%:*}" >/dev/null
    cap "${drv%%:*}-v5-contact-alias" -- docker run --rm --network cqltb --ip "${drv##*:}" "$image" \
      --hosts 172.30.42.50 --proto 5 --scenario handshake
  done
  docker stop -t 1 "$fwd" >/dev/null 2>&1 || true
  trap - EXIT
}

for d in "${drivers[@]}"; do
  case "$d" in
    gocql)  capture_gocql ;;
    python) capture_container python 172.30.42.21 ;;
    java)   capture_container java   172.30.42.22 ;;
    contact-alias) capture_contact_alias ;;
    *) echo "unknown driver '$d' (want: gocql python java contact-alias)" >&2; exit 2 ;;
  esac
done
