#!/usr/bin/env bash
# Runs ON THE BUILD VM, as the build user, inside tmux:
#
#   tmux new-session -d -s session '~/cql-envoy/infra/vm-session.sh'
#
# Builds stock Envoy contrib and checks the binary, then overlays the cql_proxy
# extension and builds and tests it. Every step's output and a one-line status
# go to the cache volume, so the results survive the idle reaper deleting the
# server and do not depend on anyone staying connected.
set -u

out="/srv/envoy-build/persist/logs/session-$(date -u +%Y%m%dT%H%M%S)"
mkdir -p "$out"
status="$out/status"
ln -sfn "$out" /srv/envoy-build/persist/logs/session-latest

step() {
  local name=$1; shift
  echo "$(date -u +%T) START $name" >> "$status"
  local start=$SECONDS rc=0
  "$@" > "$out/$name.log" 2>&1 || rc=$?
  echo "$(date -u +%T) END   $name rc=$rc secs=$((SECONDS - start))" >> "$status"
  return "$rc"
}
in_container() { envoy-build run "$1"; }

t=//contrib/cql_proxy/filters/network/test

step base-build   in_container 'bazel build //contrib/exe:envoy-static'
step base-version in_container 'bazel-bin/contrib/exe/envoy-static --version'
step overlay      "$HOME/cql-envoy/envoy/overlay.sh" /srv/envoy
step cql-libs     in_container 'bazel build -k //third_party/cql/...'
step filter       in_container 'bazel build -k //contrib/cql_proxy/filters/network/source:config'
step tests-build  in_container "bazel build -k $t/..."
step unit-tests   in_container "bazel test --test_output=errors $t:cql_requests_test $t:cql_access_log_test $t:cql_topology_test $t:cql_filter_test $t:config_test"
step integration  in_container "bazel test --test_output=errors $t:cql_integration_test $t:cql_reject_integration_test $t:cql_topology_integration_test $t:cql_access_log_integration_test"
step binary       in_container 'bazel build //contrib/exe:envoy-static'
cp "$HOME/cql-envoy/envoy/examples/envoy.yaml" /srv/envoy/cql-example.yaml
step validate     in_container 'bazel-bin/contrib/exe/envoy-static --mode validate -c cql-example.yaml'
step test-counts  in_container "grep -a -H -e ran[.] -e PASSED -e FAILED bazel-testlogs/contrib/cql_proxy/filters/network/test/cql_requests_test/test.log bazel-testlogs/contrib/cql_proxy/filters/network/test/cql_access_log_test/test.log bazel-testlogs/contrib/cql_proxy/filters/network/test/cql_topology_test/test.log bazel-testlogs/contrib/cql_proxy/filters/network/test/cql_filter_test/test.log bazel-testlogs/contrib/cql_proxy/filters/network/test/config_test/test.log bazel-testlogs/contrib/cql_proxy/filters/network/test/cql_integration_test/test.log bazel-testlogs/contrib/cql_proxy/filters/network/test/cql_reject_integration_test/test.log bazel-testlogs/contrib/cql_proxy/filters/network/test/cql_topology_integration_test/test.log bazel-testlogs/contrib/cql_proxy/filters/network/test/cql_access_log_integration_test/test.log"
# Copy the binary out of Bazel's tree to where scripts/proxied.sh expects it.
step copy-binary  in_container 'cp -L bazel-bin/contrib/exe/envoy-static /build/envoy-contrib'
# An optimised binary for benchmarks; the default build is not optimised.
# OPT_BUILD=0 skips it (it is a separate, mostly uncached build).
if [ "${OPT_BUILD:-1}" = 1 ]; then
  step opt-binary   in_container 'bazel build -c opt //contrib/exe:envoy-static'
  step opt-version  in_container 'bazel-bin/contrib/exe/envoy-static --version'
  step opt-copy     in_container 'cp -L bazel-bin/contrib/exe/envoy-static /build/envoy-contrib-opt'
fi
echo "$(date -u +%T) ALL DONE" >> "$status"
