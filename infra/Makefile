# Hetzner build/test VM for cql-envoy. Same shape as the inf project's Makefile.
#
# `up`, `down`, `destroy` and `configure` touch real, billed infrastructure.
# `lint` and `plan` do not change anything.

SHELL := /bin/bash
.DEFAULT_GOAL := help
.ONESHELL:
.SHELLFLAGS := -eu -o pipefail -c

TF_DIR     := hetzner/tf-cql-build
INVENTORY  := ansible/cql-build/cql-build.ini
PLAYBOOK   := ansible/build/build_node.yml
# ansible comes from .venv (`make venv`): Fedora 45's Python needs ansible-core
# >= 2.22.1, newer than this laptop's system package.
VENV       := $(abspath .venv)
PLAYBOOK_BIN := $(VENV)/bin/ansible-playbook
export ANSIBLE_COLLECTIONS_PATH := $(VENV)/collections
ANSIBLE    := $(PLAYBOOK_BIN) -i $(INVENTORY) --ssh-common-args='-o StrictHostKeyChecking=accept-new'

# Exports TF_VAR_hcloud_token and the AWS_* keys for the state bucket. Defaults
# to the inf project's file; override with `make ENV_FILE=/path/to/.env ...`.
ENV_FILE   ?= $(abspath ../../inf/hetzner/tf-spectra/.env)

BUILD_USER ?= build
REPO_ROOT  := $(abspath ..)

# Host and port come from the generated inventory, so no tofu call is needed.
HOST     = $(shell awk '/^\[build_nodes\]/{getline; print; exit}' $(INVENTORY) 2>/dev/null)
SSH_PORT = $(shell sed -n 's/^ansible_port=//p' $(INVENTORY) 2>/dev/null)
SSH      = ssh -p $(SSH_PORT) -o StrictHostKeyChecking=accept-new

.PHONY: help venv fmt lint plan up inventory configure ssh ssh-root push-repo \
        build-dev build-contrib sessions down destroy

help: ## Show this help
	@grep -hE '^[a-z-]+:.*##' $(MAKEFILE_LIST) \
	  | sed -E 's/:.*## /\t/' \
	  | awk -F'\t' '{printf "  \033[1m%-14s\033[0m %s\n", $$1, $$2}'

venv: ## Create .venv with ansible-core and the collections the playbook uses
	python3 -m venv $(VENV)
	$(VENV)/bin/pip -q install 'ansible-core==2.22.1'
	$(VENV)/bin/ansible-galaxy collection install ansible.posix community.general -p $(VENV)/collections

fmt: ## Format the tofu files in place
	tofu -chdir=$(TF_DIR) fmt -list=true

lint: ## fmt check, tofu validate, playbook syntax (no credentials, no side effects)
	@echo "==> tofu fmt (check only)"
	tofu -chdir=$(TF_DIR) fmt -check -diff
	@echo "==> tofu validate"
	[ -d $(TF_DIR)/.terraform ] || tofu -chdir=$(TF_DIR) init -backend=false -input=false >/dev/null
	tofu -chdir=$(TF_DIR) validate
	@echo "==> ansible syntax"
	$(PLAYBOOK_BIN) -i localhost, --syntax-check $(PLAYBOOK)
	@echo "==> shell syntax"
	bash -n $(TF_DIR)/gen-inventory.sh
	if command -v ansible-lint >/dev/null 2>&1; then ansible-lint $(PLAYBOOK); else echo "    ansible-lint not installed, skipped"; fi
	if command -v shellcheck >/dev/null 2>&1; then shellcheck $(TF_DIR)/gen-inventory.sh; else echo "    shellcheck not installed, skipped"; fi

plan: ## Show what tofu would change (read-only)
	cd $(TF_DIR) && source $(ENV_FILE) && tofu init -input=false && tofu plan

up: ## Create (or re-create) the server, attach the cache volume, write the inventory
	cd $(TF_DIR) && source $(ENV_FILE) && tofu init -input=false && tofu apply -var server_enabled=true
	cd $(TF_DIR) && source $(ENV_FILE) && ./gen-inventory.sh
	# A recreated server has new host keys; Hetzner also reuses addresses.
	ip="$$(awk '/^\[build_nodes\]/{getline; print; exit}' $(INVENTORY))"
	port="$$(sed -n 's/^ansible_port=//p' $(INVENTORY))"
	ssh-keygen -R "[$$ip]:$$port" >/dev/null 2>&1 || true
	@echo "next: make configure"

inventory: ## Regenerate the ansible inventory from tofu outputs
	cd $(TF_DIR) && source $(ENV_FILE) && ./gen-inventory.sh

# The idle reaper's token defaults to the project token from ENV_FILE. That
# puts a project-wide token on the VM; see the TODO in README.md.
configure: ## Run the playbook: docker, toolchains, Envoy checkout, caches, idle reaper
	source $(ENV_FILE)
	export CQL_REAPER_HCLOUD_TOKEN="$${CQL_REAPER_HCLOUD_TOKEN:-$$TF_VAR_hcloud_token}"
	$(ANSIBLE) $(PLAYBOOK) $(ANSIBLE_ARGS)

ssh: ## Shell on the VM as the build user
	$(SSH) -t $(BUILD_USER)@$(HOST)

ssh-root: ## Shell on the VM as root
	$(SSH) -t root@$(HOST)

push-repo: ## rsync this checkout to ~/cql-envoy on the VM (for the test bed, captures, benchmarks)
	rsync -az --delete --exclude 'infra/hetzner/*/.terraform' --exclude '*.tfvars' --exclude '.env' --exclude '__pycache__' --exclude 'bench/runs' --exclude 'infra/.venv' --exclude '*/build/' \
	  -e "$(SSH)" $(REPO_ROOT)/ $(BUILD_USER)@$(HOST):cql-envoy/

build-dev: ## Sanity build in tmux: ./ci/run_envoy_docker.sh './ci/do_ci.sh dev'
	$(SSH) -t $(BUILD_USER)@$(HOST) "tmux new-session -A -s envoy-dev 'envoy-build dev; exec bash -l'"

build-contrib: ## Contrib build in tmux: bazel build //contrib/exe:envoy-static
	$(SSH) -t $(BUILD_USER)@$(HOST) "tmux new-session -A -s envoy-contrib 'envoy-build contrib; exec bash -l'"

sessions: ## List the tmux sessions on the VM (re-run build-dev / build-contrib to re-attach)
	$(SSH) $(BUILD_USER)@$(HOST) tmux ls

down: ## Delete the server (stops its billing); keep the cache volume and firewall
	cd $(TF_DIR) && source $(ENV_FILE) && tofu init -input=false && tofu apply -var server_enabled=false
	rm -f $(INVENTORY)

destroy: ## Delete everything, including the cache volume
	cd $(TF_DIR) && source $(ENV_FILE) && tofu init -input=false && tofu destroy
	rm -f $(INVENTORY)
