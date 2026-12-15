# Changelog

All notable changes to `seal` will be documented in this file.

## [0.2.0] - 2026-12-15

### Changed (breaking)
- The gate never resolves `passed` without at least one passed assertion; quick runs with no evidence now resolve to `incomplete`. Failed assertions on criteria outside the spec now fail the run.
- `seal finish --auto` exit code reflects the verdict (`0` passed, `1` failed, `2` needs_review, `3` incomplete/aborted); usage and storage errors exit `4`.
- `@@SEAL` assert directives must carry the per-step `SEAL_STEP_TOKEN` (`@@SEAL:<token> {...}`); untokened asserts are ignored and flagged `protocol_untrusted_assert`. `seal assert --evaluator auto` outside an authenticated step is recorded as `agent`.
- `--mode` is now a free-form validated label instead of `local|dev`.
- `seal exec` runs steps in their own process group with stdin closed by default (`--interactive` restores the old behavior).

### Added
- Failed, timed-out, interrupted or unspawnable `seal exec` steps record `exec_failed` / `exec_timeout` / `exec_interrupted` / `exec_spawn_failed` blockers (`--expect-exit`, `--allow-fail`).
- Finished runs are sealed: writes are rejected, dangling steps are marked aborted, and a canonical `sha256` digest is stored; `seal verify` recomputes it and re-hashes every referenced blob.
- Append-only assertion history (latest record per criterion drives the gate) with step linkage; optional per-criterion `required_evaluator`.
- Baseline drift detection: `--repo` fingerprints `HEAD`, the tracked diff and untracked files (small file contents captured, symlinks never followed); `finish` re-captures and records `baseline_drift` / `baseline_untracked_changed` (`--skip-baseline-check`).
- Broader external redaction (authorization headers, `key=value` secrets, AWS keys, private keys, more local path roots, non-public URLs) applied to service and mode too.
- Automatic in-place SQLite migration from the 0.1 schema (`PRAGMA user_version = 2`).

### Fixed
- Timeouts no longer hang when grandchildren keep stdout/stderr open; output is streamed to disk instead of buffered in memory.
- HTML export only renders `http(s)` links as anchors.
- Step sequence allocation is transactional and blob temp files are unique per writer.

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
