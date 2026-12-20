# Handoff: state of cql-envoy on 2026-12-20

Written at a pause in the work. `PLAN.md` is the design and its decisions; this
file is where the work stands and what to do next. Delete or rewrite it when it
goes stale.

## How to resume

In this directory, start Claude Code and either continue the earlier session
(`claude --continue`, or `claude --resume` and pick it) or start fresh and say:
"read docs/HANDOFF.md and PLAN.md and carry on". A fresh session has
everything it needs in these two files plus the READMEs they point to.

## Standing rules

- Never post anything upstream (no issues, PRs or comments on Envoy or any
  other project). `docs/upstream-issue-draft.md` stays a local draft.
- Cassandra 5.0 and later only.
- Priorities: (1) proxying, (2) observability, (3) transparent mTLS.
  Query-level authorization is suspended: `analyzer/`, `authz/` and `schema/`
  are parked, tested, and not wired into the filter.
- Must work in every environment (Kubernetes and VMs): only standard Envoy
  configuration and discovery, nothing platform-specific in the filter.
- One actor at a time runs `tofu apply` or touches the build VM.

## What exists

| Path | What | State |
|---|---|---|
| `codec/` | CQL v3/v4/v5 frames, segments, typed bodies, LZ4 | 56 tests pass |
| `topology/` | Rewrites `system.local`/`peers`/`peers_v2` and node events; address-per-node; gocql internode mode | 55 tests pass |
| `envoy/` | The `cql_proxy` Envoy filter, overlay script, examples, docs | See "Filter" below |
| `scripts/proxied.sh`, `scripts/proxied/` | End-to-end harness: real drivers through the proxy | Last commit is unfinished work, see below |
| `testbed/` | 3-node Cassandra 5.0, plain and TLS variants, test PKI | Works |
| `workloads/` | gocql, Python, Java, Node driver workloads | Work |
| `observability/` | Prometheus rules, Grafana dashboard, Alloy snippets | Never run against the real filter; `promtool` never run |
| `infra/` | Hetzner build VM (OpenTofu + Ansible), idle reaper, VM scripts | Works |
| `analyzer/`, `authz/`, `schema/` | Statement analyzer, policy engine, schema cache | Parked |
| `bench/results/` | Benchmark and end-to-end result summaries | |
| `fixtures/` | Captured driver traffic, four drivers | |

### Filter (`envoy/`), built at Envoy `3509bdc5`

Verified on the VM (commit `b367dea` and earlier):
- Builds; pass-through, topology rewriting (address-per-node), observability
  (request records, histograms, access-log commands) compile.
- Tests passing on the VM: topology 13, filter 49, requests 16, pass-through
  integration 16, reject integration 20, topology integration 6, access-log
  integration. Two tests failed for a missing test-only link dependency
  (`cql_access_log_test`, `config_test`); the fix is in `f4e12f9`, not re-run.

**Not yet compiled** (commit `f4e12f9`): node map from service discovery
(`cluster` + endpoint metadata), proxy-sent STATUS/TOPOLOGY_CHANGE events on
health changes, `reset_until_upstream_responds`, the gocql internode address
mode, new stats, stats tag rule in the examples. The author expected a round
or two of compile fixes, mostly in `cql_topology_watcher.{h,cc}`, `config.cc`,
the proto, BUILD files, `cql_topology_watcher_test.cc` and
`cql_discovery_integration_test.cc`.

### Harness: the last commit is unfinished

Commit `36b9500` ("WIP harness") holds edits by a subagent that was cut off
mid-task. They pass `bash -n` and `py_compile` and nothing else. The task it
was doing is the list under "Next steps, 3". `78ecd25` is the last harness
commit that was run (locally with stock Envoy, and on the VM for the plain
scenarios).

## Results so far

All on the build VM with real drivers unless noted. Summaries are under
`bench/results/`.

- **Proxying works.** Pass-through and mirrored (address-per-node): all 31
  driver cases pass for gocql, Python, Java and Node; Cassandra's audit log
  shows the client's own role; 241 stats checks pass; no driver connects around
  the proxy (`2026-12-17-vm-e2e/`).
- **Sticky contact routing works** (`2026-12-18-vm-e2e-round2/`): with the
  contact address hashed by client source address, every client's contact
  connections reached one node. The scenario still printed FAIL because of a
  harness bug: the gocql host list is parsed with a stray `[` (`'[172.30.42.50:9042'`).
- **Failover:** all drivers stop using a dead node within about 0.2 s. Java,
  Python and Node mark it down as fast as direct. **gocql takes about 19.5 s
  through the proxy against 0.3 s direct** with the binary tested. The fix
  (internode address mode plus TCP reset plus proxy-sent events) is written
  and not yet compiled or measured.
- **Benchmark, optimised binary** (`2026-12-18-vm-bench-opt/`): p99 within the
  1 ms budget everywhere; p50 +0.17 to +0.33 ms against a 0.2 ms budget,
  including the bare Envoy hop with no filter. The filter adds at most about
  0.05 ms over the bare hop. Soft numbers: one 8-vCPU host runs everything.
- **mTLS** (both modes, file-based SDS, rotation): pass locally with stock
  Envoy and no filter. **With the filter: the VM run started on 2026-12-18
  at 19:56 UTC and its results were not collected** (the laptop slept and the
  VM deleted itself). They are on the cache volume under
  `/srv/envoy-build/persist/logs/e2e-tls-latest/`.
- Only `PasswordAuthenticator` keeps the client's role behind the proxy
  (PLAN §4.7).

## Infrastructure state

- **No build server exists; nothing is billing except the cache volume**
  (`cql-envoy-bazel-cache`, 100 GB, about EUR 5.72 a month) in the Hetzner
  project shared with the `inf` stack. `make destroy` in `infra/` removes it
  and the firewall.
- The OpenTofu state still lists the last server, which the idle reaper
  deleted. The next apply reconciles it.
- Bringing the VM up (from `infra/`; `make up` asks for confirmation):
  `make up && make configure`. Server type is pinned to `ccx33` (8 vCPU) in the
  git-ignored `terraform.tfvars`, because the project's dedicated-core limit
  is below 16. The reaper deletes the server after 30 idle minutes or 24 hours.
- The volume holds the Bazel caches (a fast-build rebuild takes about a
  minute, an optimised one about a minute when cached, 85 minutes cold) and
  all run logs under `persist/logs/`.
- VM scripts, run in tmux as the `build` user, results to the volume:
  `infra/vm-session.sh` (overlay, build, tests, binaries; needs its test
  target lists extended for the new tests in `f4e12f9`), `infra/vm-e2e.sh`,
  `infra/vm-bench.sh`, `infra/vm-e2e-tls.sh`.
- Ship the repo to the VM with `git archive HEAD | ssh ... tar -x`, not
  `make push-repo`, when the working tree has uncommitted edits.
- Local test bed containers (`cqltb-cassandra{1,2,3}-1`) are stopped, plain
  variant. Containers `cassandra-1/2/3` and `phillydata-site` belong to other
  projects.
- `infra/.venv` (git-ignored) holds ansible-core 2.22.1; `make venv` recreates it.

## Next steps, in order

1. **Collect the TLS results from the volume.** Bring the VM up and read
   `persist/logs/e2e-tls-latest/` (status, then `runs/*/summary.txt`). Expected
   steps: `tls-upstream-pass`, `tls-both-pass`, `tls-upstream-mirror`,
   `tls-both-mirror` (both with SDS and rotation), `tls-both-failover`. Known
   risk: Python failed after DDL in upstream-only TLS without rewriting.
2. **Compile `f4e12f9` on the VM.** Add the new targets to
   `infra/vm-session.sh` (`cql_node_events_test`, `cql_topology_watcher_test`,
   `cql_discovery_integration_test`), run it, fix compile errors, and validate
   `envoy/examples/envoy.yaml` and `envoy-eds.yaml`. Expected counts:
   node_events 17, watcher 6, requests 16, access_log 5, topology 13,
   config_test 15, discovery integration 2.
3. **Finish the harness work** left in `36b9500`: generate the new filter
   settings (`cluster:` in the topology block, `reset_until_upstream_responds`,
   0.25 s health checks, `stats_config` tag rule), switches for node events and
   reset; a per-request access log option with a `requestlog` scenario; run
   `observability/tools/check-metrics.py` in the `stats` scenario; failover
   timing of the proxy's DOWN/UP events against Cassandra's; an EDS layout
   with a `discovery` scenario; make the built-in template emit the current
   topology proto shape; fix the gocql host-list parsing bug.
4. **Measure the gocql fix** with the harness's failover scenario. Target:
   mark-down about 0.1 to 0.3 s through the proxy. Check that gocql sees a
   connection reset, that Java, Python and Node are unchanged, and that the
   proxy's DOWN arrives in well under a second with Cassandra's later one
   suppressed.
5. **Observability against the real filter:** request log fields checked
   against workloads, cost of logging on and off, `check-metrics.py` on a live
   `/stats/prometheus`, and `promtool test rules` on
   `observability/prometheus/rules/tests/`.
6. **TLS with everything on:** mirrored + SDS + rotation + EDS layout.
7. **Open items:** the Node driver not resuming a restarted node in one
   pass-through run (two repetitions; not seen in mirrored mode); a benchmark
   with the proxy on its own cores, v5, compression, TLS; Envoy's format,
   proto-format and clang-tidy checks, never run.
8. **Needs the owner:** merge `phase1-local` into `main`; move the build VM
   to its own Hetzner project (the reaper's API token on the VM can reach the
   whole shared project; see `infra/README.md`); a higher dedicated-core limit
   if builds feel slow.

## Things that bit us

- The laptop sleeping stops any local polling. The VM scripts write their
  status and results to the volume for that reason; read them there.
- An interrupted `tofu apply` can leave a server that is not in state. Check
  the Hetzner API for `cql-envoy-build-1` before applying if in doubt.
- Bazel's default build is not optimised; benchmarks need `-c opt`
  (`/srv/envoy-build/envoy-contrib-opt`).
- `bazel-bin` and `bazel-testlogs` only resolve inside the build container
  (`envoy-build run '...'`).
- Do not edit `scripts/proxied*` while a harness run is in progress; bash
  reads the script incrementally.
- This repository is public on GitHub.
