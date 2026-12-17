#!/usr/bin/env bash
# Regenerate driver fixture sets. Requires the test bed to be running:
#   docker compose -f testbed/docker-compose.yml up -d --wait && \
#   docker compose -f testbed/docker-compose.yml run --rm init
#
#   scripts/capture-all.sh                 # every driver
#   scripts/capture-all.sh python java     # only these drivers
#   scripts/capture-all.sh node            # Node.js driver (v3/v4 only)
#   scripts/capture-all.sh contact-alias   # every driver through a forwarder
#
# gocql runs on the host (needs go). The Python, Java and Node workloads run as
# containers on the test bed network with fixed addresses, so they need only
# docker; their traffic crosses the same bridge (cqltb0) that capture.sh taps.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"

drivers=("$@")
(( ${#drivers[@]} )) || drivers=(gocql python java node contact-alias)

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

# Node.js driver (cassandra-driver 4.10.0, pinned in workloads/node/package.json).
# It implements protocol v1-v4 and the DSE versions, with no v5 framing and no
# protocol compression, so there are no v5, snappy or lz4 sets: the workload
# refuses those flags before sending anything. With no version configured it
# starts at DSE v2 (0x42) and falls back to v4 (node-negotiate).
capture_node() {
  local image="cqltb-workload-node"
  docker build -q -t "$image" "$root/workloads/node" >/dev/null
  local run=(docker run --rm --network cqltb --ip 172.30.42.23 "$image")

  cap node-v3           -- "${run[@]}" --proto 3
  cap node-v4           -- "${run[@]}" --proto 4
  cap node-negotiate    -- "${run[@]}" --proto 0 --scenario handshake
  cap node-v4-badcreds  -- "${run[@]}" --proto 4 --scenario badcreds
}

# Contact point that is not a node address: a TCP forwarder at 172.30.42.50
# relays to cassandra1 (172.30.42.11), so the address the driver dials differs
# from every address in system.local / system.peers_v2. Shows how each driver
# reconciles the two (driver compatibility matrix, PLAN 4.4). The forwarder's
# own leg to cassandra1 is captured too (client 172.30.42.50 in the manifest).
capture_contact_alias() {
  local fwd="cqltb-fwd-$$" drv name ip ver
  docker run -d --rm --name "$fwd" --network cqltb --ip 172.30.42.50 alpine/socat \
    tcp-listen:9042,fork,reuseaddr tcp-connect:172.30.42.11:9042 >/dev/null
  trap "docker stop -t 1 '$fwd' >/dev/null 2>&1 || true" EXIT
  sleep 1
  # <driver>:<client ip>:<protocol version> (the Node driver has no v5).
  for drv in python:172.30.42.21:5 java:172.30.42.22:5 node:172.30.42.23:4; do
    IFS=: read -r name ip ver <<<"$drv"
    local image="cqltb-workload-$name"
    docker build -q -t "$image" "$root/workloads/$name" >/dev/null
    cap "$name-v$ver-contact-alias" -- docker run --rm --network cqltb --ip "$ip" "$image" \
      --hosts 172.30.42.50 --proto "$ver" --scenario handshake
  done
  # gocql runs on the host (client 172.30.42.1, the bridge gateway).
  local bin
  bin="$(mktemp -d)/gocql-workload"
  (cd "$root/workloads/gocql" && go build -o "$bin" .)
  cap gocql-v5-contact-alias -- "$bin" -hosts 172.30.42.50 -proto 5 -scenario handshake
  cap gocql-v4-contact-alias -- "$bin" -hosts 172.30.42.50 -proto 4 -scenario handshake
  docker stop -t 1 "$fwd" >/dev/null 2>&1 || true
  trap - EXIT
}

for d in "${drivers[@]}"; do
  case "$d" in
    gocql)  capture_gocql ;;
    python) capture_container python 172.30.42.21 ;;
    java)   capture_container java   172.30.42.22 ;;
    node)   capture_node ;;
    contact-alias) capture_contact_alias ;;
    *) echo "unknown driver '$d' (want: gocql python java node contact-alias)" >&2; exit 2 ;;
  esac
done
