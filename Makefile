.PHONY: help install fmt lint test-rust test-php conformance conformance-v2 conformance-all fuzz verify-blueprint pg19 hygiene ci

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z0-9_-]+:.*?## / {printf "  %-18s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

install: ## Install PHP workspace dependencies
	composer update --no-interaction --no-progress

fmt: ## Format Rust and PHP code
	cargo fmt --all
	vendor/bin/pint

lint: ## Run formatting, Clippy, rustdoc, PHPStan, Pint, and workflow linters
	cargo fmt --all -- --check
	cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
	RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
	vendor/bin/pint --test
	vendor/bin/phpstan analyse --no-progress
	shellcheck bin/*.sh bin/paritone-conformance
	actionlint
	zizmor --offline --min-severity medium .github

test-rust: ## Run Rust workspace tests and migrate feature matrix
	cargo test --locked --workspace --all-targets
	cargo check --locked -p axioma-paritone-migrate --no-default-features
	cargo check --locked -p axioma-paritone-migrate --no-default-features --features pg19
	cargo check --locked -p axioma-paritone-migrate --no-default-features --features bundled-sqlite

test-php: ## Run PHPUnit test suites
	vendor/bin/phpunit

conformance: ## Run frozen v1 3-way conformance (175 cases)
	bin/paritone-conformance run --offline

conformance-v2: ## Run v2 3-way conformance (680 cases)
	bin/paritone-conformance run --offline --v2

conformance-all: ## Run v1 + v2 3-way conformance (855 cases)
	bin/paritone-conformance run --offline --all

fuzz: ## Run 10,000-case deterministic differential PHP vs Rust fuzzing
	bin/paritone-conformance fuzz --count 10000 --seed 20261226

verify-blueprint: ## Verify the dual-language AzGuard blueprint (offline)
	bin/paritone-conformance verify-package examples/azguard-blueprint

pg19: ## Verify the dual-language AzGuard blueprint against live PG19
	bin/paritone-conformance verify-package examples/azguard-blueprint --pg19

hygiene: ## Run zero-Laravel / zero-SQLite negative install gate
	bash bin/negative-install-gate.sh

ci: lint test-rust test-php hygiene conformance-all fuzz verify-blueprint pg19 ## Run full local CI
