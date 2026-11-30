.DEFAULT_GOAL := help
SHELL := /bin/bash

UV := $(shell command -v uv 2>/dev/null || echo uv)
SOCKET ?= /tmp/auth-core/daemon.sock
TIER ?= standard
FACTOR ?= any

# ===========================================================================
# auth-core: does this operator prove this tier, right now?
#
#   make sync     the env (uv), runtime + dev
#   make status   what this host can actually do: adapters, tiers, daemon
#   make daemon   own the sensor and the microphone on the local socket
#   make verify   ask for a proof (TIER=... FACTOR=...)
#   make check    lint + the whole hermetic suite, with coverage
#
# Nothing here elevates anything: no sudo, no setuid, no password in argv.
# The password leg is answered by PAM, on the terminal or on stdin.
# ===========================================================================

.PHONY: help sync status daemon verify test cover lint check build clean

help:  ## Show every target and the order to use them
	@echo "auth-core: sync -> status -> daemon (optional) -> verify"
	@echo
	@grep -E '^[a-zA-Z_-]+:.*?##' $(MAKEFILE_LIST) | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "  %-10s %s\n", $$1, $$2}'

sync:  ## Resolve the environment with uv
	$(UV) sync

status:  ## What is reachable here, and what each tier demands
	$(UV) run auth-core status --socket $(SOCKET)

daemon:  ## Own the providers on the local socket (foreground)
	$(UV) run auth-core daemon --socket $(SOCKET)

verify:  ## Ask for a proof: make verify TIER=critical FACTOR=fingerprint
	$(UV) run auth-core verify --tier $(TIER) --factor $(FACTOR) --socket $(SOCKET)

test:  ## The hermetic suite (no host access)
	$(UV) run pytest

cover:  ## The suite with branch coverage, 100% required
	$(UV) run pytest --cov=auth_core --cov-report=term-missing

lint:  ## Ruff, over source and tests
	$(UV) run ruff check .

check: lint cover  ## Lint plus the covered suite

build:  ## sdist and wheel
	$(UV) build

clean:  ## Remove build products and caches
	rm -rf dist build .pytest_cache .coverage htmlcov
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
