# Changelog

All notable changes to `seal` will be documented in this file.

## [0.1.0] - 2026-12-15

### Added
- Rust workspace (`seal-core`, `seal-store`, `seal-runner`, `seal` CLI) with SQLite WAL storage and `sha256` + `gzip` content-addressed blob deduplication.
- Two-tier verification contracts (`quick` and `strict`) with hard rejection of placeholders, reserved generic IDs, and invalid `--repo` paths.
- Deterministic Red-Flag Gate blocking `seal finish --status passed` when unallowed blockers exist, plus `--auto` status resolution.
- Language-agnostic `@@SEAL {...}` streaming stdout/stderr protocol for real-time progress heartbeats, flags, artifacts, links, env summaries, and auto-assertions.
- One-screen Markdown Verdict Cards, secret-scrubbed external reports (`--external` + `--redact` / `SEAL_REDACT_TERMS`), and on-demand self-contained single-file HTML export (`seal export --html`).
- Managed GitHub Release installer (`install.sh` + `seal update`) and local checkout self-updater (`seal self-update` + `post-merge` hook + `.seal.prev` rollback).
- Bundled English and Chinese agent skill templates (`skills/seal/SKILL.md`, `skills/seal/SKILL.zh-CN.md`).
- Zero-comment repository lint enforcement (`scripts/lint_no_comments.py` + `no_comments` Rust test).
