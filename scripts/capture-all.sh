#!/usr/bin/env bash
# Regenerate every driver fixture set. Requires the test bed to be running:
#   docker compose -f testbed/docker-compose.yml up -d --wait && \
#   docker compose -f testbed/docker-compose.yml run --rm init
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
bin="$(mktemp -d)/gocql-workload"
(cd "$root/workloads/gocql" && go build -o "$bin" .)

cap() { "$root/scripts/capture.sh" "$@"; }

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
