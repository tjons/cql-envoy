# infra: Hetzner build and test VM

One disposable Hetzner Cloud server that can build Envoy (the laptop can't: see
`docs/dev-environment.md`) and run the Cassandra test bed, captures and
benchmarks. OpenTofu creates it, Ansible configures it. Layout and conventions
follow the `inf` project (`../../inf`): `tofu` not `terraform`, the
`opentofu/hcloud` provider, state in the same Object Storage bucket under its
own key, sshd on port 39, a generated inventory, Fedora with `dnf5`.

First applied 2026-12-17; see "First run" at the bottom for what happened.

## What you need

- `tofu`, `ansible-playbook` (with the `ansible.posix` and `community.general`
  collections, which the full `ansible` package includes), `rsync`.
  ansible-core must be new enough for the image's Python: Fedora 45 ships
  Python 3.15, on which every module from ansible-core 2.21.3 crashes
  (`module 'dataclasses' has no attribute '_is_type'`, seen as "Wait for SSH"
  timing out). 2.22.1 works (verified 2026-12-17), e.g. from a venv:
  `python3 -m venv ~/.venvs/ansible && ~/.venvs/ansible/bin/pip install ansible-core==2.22.1`,
  then `PATH=~/.venvs/ansible/bin:$PATH ANSIBLE_COLLECTIONS_PATH=<dir holding ansible_collections> make configure`.
- An env file exporting `TF_VAR_hcloud_token`, `AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY` and `AWS_DEFAULT_REGION`. The Makefile sources
  `../../inf/hetzner/tf-spectra/.env` by default; use
  `make ENV_FILE=/path/.env <target>` for another one. No secret is stored in
  this repo and no vault is needed.
- `hetzner/tf-cql-build/terraform.tfvars` (gitignored) with `ssh_key_names`:
  the name of a key already in the Hetzner project. See
  `terraform.tfvars.example`.

## Commands

Run from `infra/`.

```sh
make lint            # fmt check, tofu validate, playbook syntax; no credentials used
make plan            # read-only
make up              # tofu apply (asks for confirmation), then writes the inventory
make configure       # ansible playbook; about 5-10 min, mostly the Envoy clone
make push-repo       # rsync this checkout to ~/cql-envoy on the VM
make build-dev       # tmux: ./ci/run_envoy_docker.sh './ci/do_ci.sh dev'
make build-contrib   # tmux: ./ci/run_envoy_docker.sh 'bazel build //contrib/exe:envoy-static'
make ssh             # shell as the `build` user
make down            # delete the server, keep the cache volume  (stops the big bill)
make destroy         # delete everything, cache volume included
```

Without make:

```sh
cd hetzner/tf-cql-build
source ../../../../inf/hetzner/tf-spectra/.env
tofu init -input=false
tofu plan
tofu apply
./gen-inventory.sh
cd ../..
ansible-playbook -i ansible/cql-build/cql-build.ini ansible/build/build_node.yml

ssh -p 39 build@<ip>
tmux new -s envoy
cd /srv/envoy
./ci/run_envoy_docker.sh './ci/do_ci.sh dev'                      # sanity build
./ci/run_envoy_docker.sh 'bazel build //contrib/exe:envoy-static' # contrib build

cd hetzner/tf-cql-build && tofu apply -var server_enabled=false   # down
cd hetzner/tf-cql-build && tofu destroy                           # everything
```

`build-dev` and `build-contrib` run `envoy-build dev|contrib` on the VM inside a
tmux session, so a dropped SSH connection doesn't kill the build; run the
target again to re-attach. Logs go to `/srv/envoy-build/persist/logs/` on the cache volume.
`./ci/do_ci.sh dev` builds the binary and then runs the whole test suite;
`envoy-build run './ci/do_ci.sh dev.server'` builds the binary only, and
`dev.contrib.server` is the `do_ci.sh` flavour of the contrib build.

To use a fork or branch:
`make configure ANSIBLE_ARGS='-e envoy_repo_url=https://github.com/<you>/envoy.git -e envoy_version=<branch>'`.
The clone is only made once; the playbook never updates or resets an existing
tree.

## On the VM

| Path | What |
|---|---|
| `/srv/envoy` | Envoy checkout (`/source` in the build container) |
| `/srv/envoy-build` | `ENVOY_DOCKER_BUILD_DIR` (`/build` in the container), on local NVMe. Set in `/etc/profile.d/cql-envoy.sh` |
| `/srv/envoy-build/persist` | The cache volume: `bazel-disk-cache/`, `bazel-repository-cache/` |
| `/srv/envoy/user.bazelrc` | `--disk_cache` and `--repository_cache` pointing at the volume |
| `~build/cql-envoy` | This repo, after `make push-repo` |

Also installed: Docker CE with the compose and buildx plugins, git, tshark,
Go (upstream tarball, version in the playbook), Python 3 + pip, JDK 21 + Maven,
tmux. `vm.max_map_count` is raised for Cassandra. The test bed then runs as in
the top-level README.

Only SSH (port 39) and ICMP are open. Reach anything else through a tunnel,
e.g. `ssh -p 39 -L 9901:127.0.0.1:9901 build@<ip>`.

## Sizing and cost

Prices are from hetzner.com, checked 2026-12-16, in EUR excluding VAT, and
include the IPv4 address:
<https://www.hetzner.com/cloud/general-purpose/> (dedicated vCPU),
<https://www.hetzner.com/cloud/cost-optimized/> (Arm64),
<https://www.hetzner.com/cloud/block-storage/> (volumes). The page shows one
hourly figure per type, which matches the `hel1` monthly cap; hourly rates in
other locations are higher in proportion and are not listed on the page.

| | Type | vCPU | RAM | NVMe | Hourly (hel1) | Monthly cap hel1 / nbg1 / ash, hil |
|---|---|---|---|---|---|---|
| cheaper | `ccx43` | 16 dedicated AMD | 64 GB | 360 GB | 0.3766 | 234.99 / 276.49 / 279.99 |
| middle | `ccx53` | 32 dedicated AMD | 128 GB | 600 GB | 0.7267 | 453.49 / 533.99 / 538.99 |
| **default** | `ccx63` | 48 dedicated AMD | 192 GB | 960 GB | 1.1626 | 725.49 / 853.99 / 860.49 |

Cache volume: 0.0572 per GB per month, so the default 100 GB is 5.72 a month.
It is billed while it exists, whether or not a server is attached.

Why these choices:

- **x86_64, not Arm64.** Hetzner's Arm64 types (`cax11`..`cax41`) are all
  shared-vCPU and stop at 16 vCPU / 32 GB (`cax41`, 0.0665/h, 41.49/month),
  which is below the ~2 GB per core plus headroom an Envoy build wants and
  would also have to host the test bed. There is no dedicated-vCPU Arm64 type.
  x86_64 is also Envoy's primary CI platform. `cax41` works as a budget option
  if you cap Bazel (`build --jobs=12` in `user.bazelrc`); the playbook handles
  both architectures.
- **`ccx63` as default.** The largest dedicated-vCPU type, chosen because the
  idle reaper (below) keeps the bill to the hours actually used. 4 GB of RAM
  per core means Bazel can run unconstrained (Envoy's `ci/README.md` asks for
  at least 2 GB per core), with room left for the three-node Cassandra test
  bed. At 1.16/h, an eight-hour working day costs about 9.30. Build times have
  not been measured on any type, so whether 48 cores beat 32 by enough to
  matter is unknown; `server_type = "ccx53"` is the step down.
- **`hel1` as default location.** It is the cheapest location for every CCX
  type (about 16% below `ash`) and includes far more traffic. inf runs in
  `ash`; set `location = "ash"` if latency to the box matters more. The volume
  lives in the same location, so decide before the first `make up`.
- **Volume for the cache only.** The Bazel output base stays on local NVMe
  because network block storage is much slower. The volume holds the disk and
  repository caches, so a recreated server refetches nothing and replays
  compile actions from cache instead of rebuilding from zero. It is mounted
  inside `ENVOY_DOCKER_BUILD_DIR` because the Envoy build container only sees
  that directory and the source tree.

Hetzner bills a server for as long as it exists, running or powered off
(<https://docs.hetzner.com/cloud/billing/faq/>), so the server has to be
deleted, not stopped. `make down` does that by hand and the idle reaper does it
automatically; `make up && make configure` starts the next session. If the disk cache outgrows the volume, raise `cache_volume_size`
(then `resize2fs` on the VM) or delete `bazel-disk-cache/`.

## Idle reaper

`make configure` installs a timer on the VM that deletes the server through
the Hetzner API when nobody is using it, so a forgotten `make down` costs at
most the idle window. The cache volume is detached by the delete and kept.

- **Idle** means all of: no established SSH connection, 1-minute load below
  `reaper_load_threshold` (1.0), and no keepalive. After `reaper_idle_minutes`
  (30) of that, the server is deleted.
- **Hard cap:** after `reaper_max_uptime_hours` (24) the server is deleted
  whatever it is doing, including mid-build.
- **A running build keeps it alive** through the load check, so you can
  detach from tmux and close the laptop. For a quiet job, run
  `cql-keepalive 3h` on the VM. `cql-keepalive` alone shows the reaper's view.
- **SSH sessions left open count as activity** until the uptime cap. Dead
  ones (laptop asleep) are dropped after about three minutes.
- **An idle test bed does not count** unless its load reaches the threshold;
  the reaper stops its containers before deleting.

The reaper needs a Hetzner API token on the VM. `make configure` uses
`CQL_REAPER_HCLOUD_TOKEN` if it is exported and otherwise the project token
from `ENV_FILE` (`TF_VAR_hcloud_token`), which today is the inf project's.
`ANSIBLE_ARGS='-e reaper_enabled=false'` opts out of the reaper.

**TODO: move this VM to its own Hetzner project.** Hetzner tokens are scoped
to a project, not to a server. The token sits in `/etc/cql-idle-reaper.env`
(root only), but the `build` user is in the `docker` group and so can become
root, and anyone who gets root on the VM can use the token against everything
in that project, including the inf stack. Accepted for now (decided
2026-12-16). To fix: create a project in the Hetzner Console, upload the SSH
key and generate a read/write token there, put that token in a separate env
file as `TF_VAR_hcloud_token`, set `ssh_key_names` in `terraform.tfvars`, and
run make with `ENV_FILE=` pointing at it. Do this while no server exists.

After the reaper deletes the server, the tofu state still lists it. `make up`
recreates it and `make down` clears it; either brings the state back in line.

## First run (2026-12-17) and what is still untested

One server was created, configured and built on, then deleted.

- **Server type:** only `ccx33` (8 vCPU) was accepted. `ccx63` and `ccx53`
  failed with `dedicated core limit exceeded`; the project's limit is below 16
  dedicated cores until Hetzner raises it. `terraform.tfvars` now pins `ccx33`.
- **Playbook:** ran clean on `fedora-45` with ansible-core 2.22.1 (see "What
  you need"); the system ansible-core 2.21.3 does not work against it.
- **SELinux** is permissive on the image, so the build container could write
  `/build`. The cache volume was visible in the container at `/build/persist`.
- **Idle reaper:** installed and verified busy (`--dry-run`, timer, journal).
  The server was later deleted and the volume survived, detached; the timing
  fits the reaper, but its journal went with the server, so this is not proven.
- **Build:** `envoy-build contrib` was healthy 44 minutes in (16,510 of 17,430
  actions on 8 cores). Its result is unknown because the log was on the
  server's disk. Logs now go to the cache volume.
- **A stray apply:** an interrupted `tofu apply` left a server that was not in
  state; it was adopted with `tofu import`. The S3 backend has no locking, so
  never run two applies at once.

Still untested: a confirmed successful build and working binary, the load
threshold against an idle test bed, and `make up` after a reaper deletion
(expected to recreate the server).
