#!/usr/bin/env bash
# Write one Envoy SDS secret file (file-based SDS, path_config_source) from PEM
# files, the way a certificate deploy hook does it.
#
#   testbed/tls/publish-sds-secret.sh <sds dir> <secret name> cert <chain.pem> <key.pem>
#   testbed/tls/publish-sds-secret.sh <sds dir> <secret name> ca   <ca.pem> [<ca.pem>...]
#
# Writes <sds dir>/<secret name>.yaml, holding the resource
# envoy.extensions.transport_sockets.tls.v3.Secret named <secret name>:
# tls_certificate (chain and key) or validation_context (trusted_ca, the given
# files concatenated: a CA bundle).
#
# Two things make Envoy pick the file up without a restart:
# - The file is written under a temporary name in the same directory and then
#   renamed over the target. Envoy watches the directory for the move; it does
#   not react to a file that is rewritten in place. The rename is also what
#   makes the replacement atomic: Envoy never reads half a file.
# - The PEM is inline in the secret. A secret that only names files
#   (filename: ...) is byte-for-byte the same after a renewal, and Envoy treats
#   an identical resource as no change.
# An Envoy in a container must have the directory mounted, not the single
# files: a bind-mounted file is pinned to its inode and never sees the rename.
#
# The file is readable by everyone (0644): test keys. A real hook restricts it
# to Envoy's user or group before the rename.
set -euo pipefail

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2; exit 2; }
(( $# >= 4 )) || usage
dir="$1" name="$2" kind="$3"; shift 3
[[ "$name" =~ ^[A-Za-z0-9_.-]+$ ]] || { echo "publish-sds-secret: bad secret name '$name'" >&2; exit 2; }
for f in "$@"; do [[ -r "$f" ]] || { echo "publish-sds-secret: $f is missing or unreadable" >&2; exit 1; }; done

mkdir -p "$dir"
tmp="$(mktemp "$dir/.$name.yaml.XXXXXX")"   # same directory: the rename stays on one filesystem
trap 'rm -f "$tmp"' EXIT
indent() { sed 's/^/        /' "$@"; }
{
  printf 'resources:\n'
  printf -- '- "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret\n'
  printf '  name: %s\n' "$name"
  case "$kind" in
    cert)
      (( $# == 2 )) || usage
      printf '  tls_certificate:\n    certificate_chain:\n      inline_string: |\n'; indent "$1"
      printf '    private_key:\n      inline_string: |\n'; indent "$2" ;;
    ca)
      printf '  validation_context:\n    trusted_ca:\n      inline_string: |\n'; indent "$@" ;;
    *) usage ;;
  esac
} >"$tmp"
chmod 0644 "$tmp"
mv -f "$tmp" "$dir/$name.yaml"
trap - EXIT
