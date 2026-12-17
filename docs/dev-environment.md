# Envoy development environment

## Status (2026-12-03): blocked on disk space

`/home` has **~12 GB free (97% used)**. An Envoy build (source, Bazel output
base, toolchains and the `envoy-build` image) needs far more. Plan for roughly
60–100 GB; this is an estimate, so check it against current Envoy docs. Options:

1. Free space on `/home`.
2. Put the Envoy checkout and Bazel output base on another disk
   (`--output_base` / `ENVOY_DOCKER_BUILD_DIR`).
3. Build on a remote Linux arm64/x86_64 machine, or use Bazel remote
   execution/cache.

The test bed and fixture tooling in this repo need only about 2 GB (the
Cassandra image plus fixtures) and work today.

## Planned setup

```sh
git clone https://github.com/<you>/envoy.git   # fork of envoyproxy/envoy
cd envoy
export ENVOY_DOCKER_BUILD_DIR=/path/with/space/envoy-build
./ci/run_envoy_docker.sh './ci/do_ci.sh dev'           # sanity build
# contrib binary (where cassandra_proxy will live):
./ci/run_envoy_docker.sh 'bazel build //contrib/exe:envoy-static'
```

- The `envoy-build` image is published for arm64.
- **16K-page kernel (Asahi):** if Envoy binaries crash at startup, try
  `--define tcmalloc=disabled` or `--define tcmalloc=gperftools`. This is
  unverified on this machine; record what works here.
- Memory: only ~5–7 GB is free while the test bed runs. Stop the test bed during
  Envoy builds, or cap Bazel parallelism (`--jobs`, `--local_ram_resources`).
