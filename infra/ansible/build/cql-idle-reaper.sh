#!/usr/bin/env bash
# Installed by cql-envoy infra/ansible/build/build_node.yml; run every two
# minutes by cql-idle-reaper.timer.
#
# Hetzner bills a server for as long as it exists, powered on or off, so the
# only way to stop the bill is to delete it. This deletes THIS server through
# the Hetzner API once it has been idle for IDLE_MINUTES, or once it has been
# up for MAX_UPTIME_HOURS whatever it is doing. The cache volume is detached
# by the delete and kept.
#
# "Busy" means any of:
#   - an established SSH connection (interactive, ansible or rsync)
#   - 1-minute load average at or above LOAD_THRESHOLD (a build or benchmark)
#   - an unexpired keepalive (`cql-keepalive 3h`)
#
#   cql-idle-reaper            normal run
#   cql-idle-reaper --dry-run  report what it would do, delete nothing
set -euo pipefail

# HCLOUD_TOKEN IDLE_MINUTES MAX_UPTIME_HOURS LOAD_THRESHOLD SSH_PORT CACHE_MOUNT
# shellcheck disable=SC1091
. /etc/cql-idle-reaper.env

dry_run=0
[[ "${1:-}" == "--dry-run" ]] && dry_run=1

state=/run/cql-idle-reaper
keepalive=/var/lib/cql-idle-reaper/keepalive-until
mkdir -p "$state"

now=$(date +%s)
uptime_s=$(cut -d. -f1 /proc/uptime)
reason=""

if (( uptime_s >= MAX_UPTIME_HOURS * 3600 )); then
  reason="up $(( uptime_s / 3600 ))h, cap is ${MAX_UPTIME_HOURS}h"
else
  busy=""

  conns=$(ss -Htn state established "( sport = :${SSH_PORT} )" | wc -l)
  (( conns > 0 )) && busy+=" ssh=${conns}"

  load=$(cut -d' ' -f1 /proc/loadavg)
  if awk -v l="$load" -v t="$LOAD_THRESHOLD" 'BEGIN { exit !(l >= t) }'; then
    busy+=" load=${load}"
  fi

  until=$(cat "$keepalive" 2>/dev/null || true)
  [[ "$until" =~ ^[0-9]+$ ]] || until=0
  (( until > now )) && busy+=" keepalive=$(( (until - now) / 60 ))m"

  if [[ -n "$busy" ]]; then
    rm -f "$state/idle-since"
    echo "busy:${busy}"
    exit 0
  fi

  [[ -f "$state/idle-since" ]] || echo "$now" > "$state/idle-since"
  idle_min=$(( (now - $(cat "$state/idle-since")) / 60 ))
  if (( idle_min < IDLE_MINUTES )); then
    echo "idle ${idle_min}m of ${IDLE_MINUTES}m"
    exit 0
  fi
  reason="idle ${idle_min}m"
fi

server_id=$(curl -fsS --max-time 10 http://169.254.169.254/hetzner/v1/metadata/instance-id)
[[ "$server_id" =~ ^[0-9]+$ ]] || { echo "could not read this server's id from metadata" >&2; exit 1; }

if (( dry_run )); then
  echo "dry run: would delete server ${server_id} (${reason})"
  exit 0
fi

echo "deleting server ${server_id}: ${reason}"
# The journal dies with the server; leave a record on the cache volume.
mkdir -p "$CACHE_MOUNT/logs" 2>/dev/null &&
  echo "$(date -u +%FT%TZ) cql-idle-reaper deleting server ${server_id}: ${reason}" >> "$CACHE_MOUNT/logs/reaper.log" || true
wall "cql-idle-reaper: deleting this server now (${reason})" 2>/dev/null || true

# Leave the cache filesystem clean; the delete itself is a hard power-off.
containers=$(docker ps -q 2>/dev/null || true)
# shellcheck disable=SC2086
[[ -n "$containers" ]] && timeout 60 docker stop -t 20 $containers >/dev/null 2>&1 || true
sync
umount "$CACHE_MOUNT" 2>/dev/null || umount -l "$CACHE_MOUNT" 2>/dev/null || true

# If this fails (bad token, API down) the unit fails and the timer retries.
curl -fsS --max-time 30 -X DELETE \
  -H "Authorization: Bearer ${HCLOUD_TOKEN}" \
  "https://api.hetzner.cloud/v1/servers/${server_id}" >/dev/null
echo "delete accepted"
