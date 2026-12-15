---
name: seal
description: >
  Record real-chain verification runs in SQLite with lossless black-box evidence and a deterministic
  red-flag gate using `seal`. Supports quick and strict contracts, language-agnostic `@@SEAL`
  streaming progress and flags, compact Verdict Cards, secret-scrubbed external reports, and
  on-demand single-file HTML export. Use when verifying code changes end-to-end and producing
  auditable proof.
---

# seal

`seal` is a service-agnostic verification black-box recorder and deterministic red-flag gate.
It records what actually ran, blocks false `passed` verdicts when automated checks emit unallowed
blockers, and outputs compact summaries instead of noisy logs.

## CLI Quick Reference

```bash
# Quick tier (default for fast iterative debugging; no manual JSON spec needed)
export SEAL_RUN_ID=$(seal start "<run title>" --service <service> --mode local|dev \
  --repo "$PWD" --hot-group "$HOT_GROUP" --expect "<observable outcome>" \
  --label key=val --id-only)

# Strict tier (formal acceptance; rejects placeholders and requires full criterion coverage)
seal spec init /tmp/<case-id>.spec.json --id <case-id> --service <service> --criteria <N>
seal spec validate /tmp/<case-id>.spec.json
export SEAL_RUN_ID=$(seal start "<run title>" --strict --spec /tmp/<case-id>.spec.json --repo "$PWD" --id-only)

# Run any command and ingest @@SEAL protocol lines in real time
seal exec --name <step> [--timeout 300] -- <cmd...>

# Record flags, assertions (--actual accepts JSON or plain text), artifacts, links, env summary
seal flag <code> --severity blocker|warning --msg "<details>" [--evidence '<json|text>']
seal assert <criterion_id> --status passed|failed|skipped --actual "<observed>" [--evaluator auto|agent|judge]
seal artifact <file> [--name <name>] [--kind snapshot|screenshot|log|diff|file]
seal link <kind> "<label>" "<url>"
seal env "<one-line environment summary>"

# Finalize through the red-flag gate and print Verdict Card
seal finish --auto --summary "<concise conclusion>"
seal report --external [--redact <term>...]
seal export --html /tmp/seal-report.html
seal list [--service <svc>] [--status <st>] [--json]
seal show [run_id] [--steps] [--flags] [--events] [--blob <sha>] [--json]
seal prune --older-than 14d [--dry-run]
```

## Streaming `@@SEAL` Protocol

Any script (Bash, Python, Node, Go, Rust) running inside `seal exec` can emit single-line JSON directives prefixed with `@@SEAL `:

```json
@@SEAL {"type":"progress","msg":"[+5s] request sent, awaiting callback"}
@@SEAL {"type":"env","summary":"local@abc1234 · postgres ready"}
@@SEAL {"type":"flag","code":"http_5xx","severity":"blocker","msg":"upstream returned 502","evidence":{"status":502}}
@@SEAL {"type":"artifact","path":"/tmp/result.json","kind":"snapshot"}
@@SEAL {"type":"link","kind":"pr","label":"PR #42","url":"https://github.com/org/repo/pull/42"}
@@SEAL {"type":"assert","criterion":"main","status":"passed","evaluator":"auto","actual":"order_id=ord_42"}
```

## Verification Discipline

1. **Respect the Red-Flag Gate**: never bypass an unallowed `blocker` flag to force `passed`. Only allow a red flag upfront via `--allow-flag <code>` or `spec.allowed_red_flags` when the test intentionally triggers that condition.
2. **Match Evidence Layer to Claim**: HTTP 200 is not proof of downstream state or terminal completion. Distinguish environment/dependency failures from product bugs.
3. **Avoid Polling Bloat**: poll lightly in-process, stream `progress` heartbeats, and attach snapshots only on state transitions, terminal completion, or timeout.
4. **Sanitize External Summaries**: use `seal report --external` (with `--redact` or `SEAL_REDACT_TERMS` as needed) before sharing results in PRs, issues, or chat.
