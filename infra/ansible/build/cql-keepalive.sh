#!/usr/bin/env bash
# Hold off cql-idle-reaper for a while, e.g. while a quiet job runs with nobody
# logged in. The uptime cap still applies.
#
#   cql-keepalive 3h     keep the server for 3 hours from now (also 90m, 45)
#   cql-keepalive off    drop the keepalive
#   cql-keepalive        show the reaper's current view
set -euo pipefail

file=/var/lib/cql-idle-reaper/keepalive-until

case "${1:-}" in
  "")
    until=$(cat "$file" 2>/dev/null || echo 0)
    now=$(date +%s)
    if (( until > now )); then echo "keepalive: $(( (until - now) / 60 ))m left"; else echo "keepalive: none"; fi
    journalctl -u cql-idle-reaper.service -n 3 --no-pager -o cat 2>/dev/null || true
    ;;
  off)
    rm -f "$file"
    echo "keepalive dropped"
    ;;
  *)
    if [[ "$1" =~ ^([0-9]+)(h|m)?$ ]]; then
      n=${BASH_REMATCH[1]}
      [[ "${BASH_REMATCH[2]}" == "h" ]] && n=$(( n * 60 ))
      echo $(( $(date +%s) + n * 60 )) > "$file"
      echo "keepalive: ${n}m from now"
    else
      sed -n '5,7p' "$0" >&2
      exit 2
    fi
    ;;
esac
