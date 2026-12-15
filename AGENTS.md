# AGENTS.md

## Project Overview

`seal` is a single-binary Rust + SQLite black-box verification recorder and deterministic red-flag gate.

## Engineering Rules

- **Zero code comments**: Do not write comments in `.rs`, `.sql`, `.py`, or `.sh` files (only line-1 `#!` shebangs are permitted in executable scripts). This rule is enforced by `scripts/lint_no_comments.py` and `crates/seal-core/tests/no_comments.rs`.
- **Service-agnostic core**: Keep `seal` completely decoupled from company-specific or domain-specific tools, endpoints, or internal red-flag taxonomies.
- **Verification before commit**: Always run `make test` (`lint_no_comments.py`, `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace --all-targets`).
