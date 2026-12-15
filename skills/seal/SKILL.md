---
name: seal
description: >
  Record real-chain verification runs in SQLite with lossless, sealed black-box evidence and a
  deterministic red-flag gate using `seal`. Supports quick and strict contracts, token-authenticated
  `@@SEAL` streaming, exec failure/timeout gating, baseline drift detection, tamper-evident run
  digests, compact Verdict Cards, secret-scrubbed external reports, and on-demand single-file HTML.
  Use when verifying code changes end-to-end and producing auditable proof.
---

# seal

`seal` is a service-agnostic verification black-box recorder and deterministic red-flag gate.
It freezes the contract and code baseline before execution, records what actually ran, refuses to
call a run `passed` without evidence, and seals the run with a digest that `seal verify` can check.

## CLI Quick Reference

```bash
# Quick tier (fast iterative debugging; no manual JSON spec needed)
export SEAL_RUN_ID=$(seal start "<run title>" --service <service> --mode <local|dev|staging|ci|...> \
  --repo "$PWD" --hot-group "$HOT_GROUP" --expect "<observable outcome>" \
  --label key=val --id-only)

# Strict tier (formal acceptance; rejects placeholders and requires every criterion)
seal spec init /tmp/<case-id>.spec.json --id <case-id> --service <service> --criteria <N>
seal spec validate /tmp/<case-id>.spec.json
export SEAL_RUN_ID=$(seal start "<run title>" --strict --spec /tmp/<case-id>.spec.json --repo "$PWD" --id-only)

# Run a step; non-matching exit / timeout / interrupt become blocker flags automatically
seal exec --name <step> [--timeout 300] [--expect-exit 0] [--allow-fail] [--interactive] -- <cmd...>

# Record flags, assertions (append-only history), artifacts, links, env summary
seal flag <code> --severity blocker|warning --msg "<details>" [--evidence '<json|text>']
seal assert <criterion_id> --status passed|failed|skipped --actual "<observed>" [--evaluator agent|judge]
seal artifact <file> [--name <name>] [--kind snapshot|screenshot|log|diff|file]
seal link <kind> "<label>" "<URL>"
seal env "<one-line environment summary>"

# Gate, seal, verify, report
seal finish --auto --summary "<one-line conclusion>"   # recommended; exit code reflects the verdict
seal finish --status passed|failed|needs_review|aborted|incomplete --summary "<conclusion>"
seal verify [run_id] [--json]                          # recompute digest and re-hash stored blobs
seal verdict [run_id] [--json]
seal report [run_id] --external [--redact <term>...]
seal export [run_id] --html /tmp/seal-report.html
seal show [run_id] [--steps] [--flags] [--events] [--blob <sha>] [--json]
seal list [--service <svc>] [--status <st>] [--mode <mode>] [--hot-group <id>] [--json]
seal prune --older-than 14d [--dry-run]
```

## Gate Rules

| Situation | `finish --auto` result |
|---|---|
| Any latest assertion `failed` (spec or extra criterion) | `failed` (exit 1) |
| Unallowed `blocker` flag (probe, `exec_failed`, `exec_timeout`, `baseline_drift`, ...) | `needs_review` (exit 2) |
| No passed assertion at all, missing/skipped criterion, or weaker evaluator than `required_evaluator` | `incomplete` (exit 3) |
| Otherwise | `passed` (exit 0) |

- `finish --status passed` is refused (exit 2, run stays open) whenever `--auto` would not resolve to `passed`.
- Quick tier with a single `main` criterion (zero or one `--expect`) is satisfied by any passed assertion; with several `--expect` values (`c1..cN`) every criterion must pass.
- A finished run is **sealed**: further `exec`, `flag`, `assert`, `artifact`, `link`, `env` or `finish` calls fail (exit 4). Start a new run instead.
- `--repo` freezes `HEAD`, the tracked diff and untracked files at start; `finish` re-captures them and records `baseline_drift` (blocker) or `baseline_untracked_changed` (warning). Use `--skip-baseline-check` only deliberately.
- Exit codes: `0` passed · `1` failed · `2` needs_review / gate refused · `3` incomplete / aborted · `4` usage or storage error. `seal exec` returns `0` when the step matched `--expect-exit`, the child's code otherwise, and `128+N` when interrupted.

## `@@SEAL` Streaming Protocol

Commands under `seal exec` receive `SEAL_RUN_ID`, `SEAL_STEP_ID` and a per-step secret `SEAL_STEP_TOKEN`.
Print one JSON object per line, prefixed with the token so seal can tell your probe apart from echoed logs:

```bash
echo "@@SEAL:$SEAL_STEP_TOKEN {\"type\":\"progress\",\"msg\":\"[+5s] request sent\"}"
echo "@@SEAL:$SEAL_STEP_TOKEN {\"type\":\"flag\",\"code\":\"http_5xx\",\"severity\":\"blocker\",\"msg\":\"upstream returned 502\"}"
echo "@@SEAL:$SEAL_STEP_TOKEN {\"type\":\"assert\",\"criterion\":\"main\",\"status\":\"passed\",\"actual\":\"status=200\"}"
```

Supported `type`s: `progress`, `env`, `flag`, `artifact`, `link`, `assert`, `event`.
Untokened `@@SEAL {...}` lines are still accepted for everything except `assert`; an untokened assert is
ignored and recorded as a `protocol_untrusted_assert` warning. Token-authenticated asserts default to
evaluator `auto` and are linked to their step. `seal assert --evaluator auto` outside a step is recorded as `agent`.

## Verification Discipline

1. **Respect the gate**: never bypass an unallowed blocker to force `passed`. Allow a code upfront with `--allow-flag <code>` or `spec.allowed_red_flags` only when the test intentionally triggers it.
2. **Evidence before verdict**: record at least one observed assertion; HTTP 200 is not proof of downstream state. Distinguish environment failures from product bugs.
3. **Prefer machine evidence**: let probes emit tokened `assert` lines; mark critical strict criteria with `"required_evaluator": "auto"` (or `"judge"`) so self-attested agent asserts cannot satisfy them.
4. **Avoid polling bloat**: stream `progress` heartbeats and attach snapshots only on state transitions, terminal states or timeouts.
5. **Share sanitized results**: use `seal report --external` (plus `--redact` / `SEAL_REDACT_TERMS`) and quote the seal digest so others can `seal verify`.
