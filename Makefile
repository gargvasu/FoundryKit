# FoundryKit developer entry points (GNU Make 3.81+ compatible).
.DEFAULT_GOAL := help

PNPM := pnpm --dir web-template
CARGO_LOCKED := --locked
RUST_VERSION := $(shell sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
NODE_MAJOR := $(shell tr -d '[:space:]' < .node-version)
IMAGE ?= foundrykit:dev

WEB_DEPS := web-template/node_modules/.stamp
WEB_DIST := web-template/dist/index.html

.PHONY: help setup dev dev-backend dev-frontend fmt fmt-check lint test check web-build build docker secrets-check clean

help: ## Show this help
	@awk -F ':.*## ' '/^[a-zA-Z0-9_-]+:.*## /{printf "  %-14s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

$(WEB_DEPS): web-template/package.json web-template/pnpm-lock.yaml
	$(PNPM) install --frozen-lockfile
	@touch $@

setup: $(WEB_DEPS) ## Install frontend dependencies (idempotent)

dev: $(WEB_DEPS) ## Run backend + Vite dev server together
	$(MAKE) -j2 dev-backend dev-frontend

dev-backend: ## Run server on 127.0.0.1:8080
	FOUNDRY_BIND=127.0.0.1:8080 cargo run -p foundry-server

dev-frontend: $(WEB_DEPS) ## Run Vite dev server (proxies /api and /healthz to :8080)
	$(PNPM) dev

fmt: $(WEB_DEPS) ## Format Rust and frontend code
	cargo fmt --all
	$(PNPM) format

fmt-check: $(WEB_DEPS) ## Check formatting
	cargo fmt --all --check
	$(PNPM) format:check

lint: $(WEB_DEPS) ## Run clippy (-D warnings), eslint, and tsc
	cargo clippy --workspace --all-targets $(CARGO_LOCKED) -- -D warnings
	$(PNPM) lint
	$(PNPM) typecheck

test: $(WEB_DEPS) ## Run Rust and frontend tests
	cargo test --workspace $(CARGO_LOCKED)
	$(PNPM) test

secrets-check: ## Scan staged/tracked files, history, and .dockerignore (redacted)
	scripts/secrets-check.sh

check: fmt-check lint test secrets-check ## Full local verification gate

web-build: $(WEB_DEPS) ## Build web-template into web-template/dist
	$(PNPM) build
	@touch $(WEB_DIST)

build: web-build ## Build release binary with embedded UI
	cargo build --release $(CARGO_LOCKED) -p foundry-server

docker: ## Build the portable multi-stage container image (ARM64/AMD64)
	DOCKER_BUILDKIT=1 docker build -f deploy/Dockerfile \
		--build-arg RUST_VERSION=$(RUST_VERSION) \
		--build-arg NODE_MAJOR=$(NODE_MAJOR) \
		-t $(IMAGE) .

deploy: ## Deploy using private FOUNDRY_DEPLOY_ENV
	scripts/deploy.sh deploy

update: ## Update deployment using private FOUNDRY_DEPLOY_ENV
	scripts/deploy.sh update

status: ## Check deployment status
	scripts/deploy.sh status

logs: ## Show deployment logs
	scripts/deploy.sh logs

backup: ## Run encrypted Git backup (requires env vars; see docs/backups-and-secrets.md)
	scripts/backup.sh

restore: ## Decrypt, verify, and restore backup (requires env vars)
	scripts/restore.sh

rollback: ## Show/perform rollback instructions
	scripts/deploy.sh rollback

clean: ## Remove build artifacts
	cargo clean
	rm -rf web-template/dist web-template/node_modules/.stamp
