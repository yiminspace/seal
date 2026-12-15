.PHONY: lint fmt test build install clean

fmt:
	cargo fmt --all

lint:
	python3 scripts/lint_no_comments.py
	cargo fmt --all --check
	cargo clippy --workspace --all-targets -- -D warnings

test: lint
	cargo test --workspace --all-targets

build:
	cargo build --release -p seal

install: build
	mkdir -p "$$HOME/.local/bin"
	cp target/release/seal "$$HOME/.local/bin/.seal.new"
	chmod +x "$$HOME/.local/bin/.seal.new"
	mv -f "$$HOME/.local/bin/.seal.new" "$$HOME/.local/bin/seal"
	"$$HOME/.local/bin/seal" self-update --source "$$PWD" --install-hook
	@echo "Installed $$HOME/.local/bin/seal"

clean:
	cargo clean
