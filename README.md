# seal

[中文说明](README.zh-CN.md)

A single-binary Rust + SQLite black-box verification recorder and deterministic red-flag gate for real-chain testing.

Built for people and AI coding agents when unit tests are not enough and self-reported "it works" claims need auditable, non-rubber-stamped proof.

## Why `seal`

- **Contract before execution**: supports both `quick` (one-line expectation for fast debugging loops) and `strict` (validated JSON spec that rejects unfilled `<...>`/`TODO` placeholders, generic IDs like `spec`, and incomplete criterion coverage).
- **Deterministic Red-Flag Gate**: probes emit machine-detected anomalies (`blocker` / `warning`); failed or timed-out `seal exec` steps and code changed mid-run (`baseline_drift`) become blockers automatically. A run with zero passed assertions can never be `passed`, and `seal finish --auto` maps the verdict to the exit code (`0` passed, `1` failed, `2` needs review, `3` incomplete).
- **Sealed, tamper-evident evidence**: assertions are append-only, a finished run becomes read-only, and its canonical content digest (`sha256:...`) can be re-checked at any time with `seal verify`, which also re-hashes every stored blob.
- **Language-agnostic `@@SEAL` protocol**: any Bash, Python, Node, Go, or Rust command running under `seal exec` streams live progress heartbeats, red flags, artifacts, links, and assertions by printing a single JSON line. Assertions must carry the per-step `SEAL_STEP_TOKEN`, so echoed service logs cannot forge a pass.
- **SQLite WAL + Content-Addressed Blobs**: structured metadata lives in `~/.local/share/seal/seal.sqlite3`; command outputs, git diffs, and artifacts are `sha256`-deduplicated and `gzip`-compressed in `~/.local/share/seal/blobs/`, with transactional `seal prune`.
- **Zero daemon / zero web server**: prints a 1-screen Markdown **Verdict Card** on finish, renders secret-scrubbed external reports (`seal report --external`), and exports self-contained single-file HTML (`seal export --html`) on demand.

## Install

### Prebuilt native binary (macOS / Linux)

```sh
curl -fsSL https://raw.githubusercontent.com/yiminspace/seal/main/install.sh | sh
```

Upgrade a managed release install:

```sh
seal update
```

### Build from source

```sh
git clone https://github.com/yiminspace/seal.git
cd seal
make install
```

Update from a local checkout (and manage the git `post-merge` auto-update hook or `.seal.prev` rollback):

```sh
seal self-update --force
seal self-update --install-hook
seal self-update --rollback
```

## Quick Start

```sh
export SEAL_RUN_ID=$(seal start "Checkout retry idempotency" \
  --service orders-api --mode local --repo "$PWD" \
  --expect "duplicate POST returns same order_id" --id-only)

seal exec --name retry-probe --timeout 120 -- ./examples/probe.sh
seal finish --auto --summary "Verified idempotent checkout retries locally"

seal verify
seal report --external
seal export --html /tmp/checkout-retry.html
```

`--mode` is a free-form environment label (`local`, `dev`, `staging`, `ci`, ...).

### Gate and exit codes

| Situation | `seal finish --auto` |
|---|---|
| Any latest assertion failed | `failed` · exit `1` |
| Unallowed blocker flag (probe, `exec_failed`, `exec_timeout`, `exec_interrupted`, `baseline_drift`, ...) | `needs_review` · exit `2` |
| No passed assertion, missing/skipped criterion, or evaluator weaker than `required_evaluator` | `incomplete` · exit `3` |
| Otherwise | `passed` · exit `0` |

`seal finish --status passed` is refused with exit `2` (run stays open) unless the gate would resolve to `passed`. After finish, every write command fails with exit `4`. `seal exec` exits `0` when the step matched `--expect-exit` (default `0`), otherwise with the child's code; `--allow-fail` downgrades the automatic flag to a warning. Steps run in their own process group with stdin closed so timeouts and Ctrl-C stop the whole tree; pass `--interactive` to keep the terminal.

## `@@SEAL` Streaming Protocol

Inside `seal exec`, each step receives `SEAL_RUN_ID`, `SEAL_STEP_ID`, and a secret `SEAL_STEP_TOKEN`. Any stdout/stderr line of the form `@@SEAL:<token> {json}` is ingested in real time:

```sh
echo "@@SEAL:$SEAL_STEP_TOKEN {\"type\":\"progress\",\"msg\":\"[+4s] waiting for webhook callback\"}"
echo "@@SEAL:$SEAL_STEP_TOKEN {\"type\":\"flag\",\"code\":\"http_5xx\",\"severity\":\"blocker\",\"msg\":\"upstream returned 502\"}"
echo "@@SEAL:$SEAL_STEP_TOKEN {\"type\":\"assert\",\"criterion\":\"main\",\"status\":\"passed\",\"actual\":\"order_id=ord_42\"}"
```

Supported types: `progress`, `env`, `flag`, `artifact`, `link`, `assert`, `event`. Untokened `@@SEAL {json}` lines still work for everything except `assert`, which is ignored and recorded as a `protocol_untrusted_assert` warning. Token-authenticated asserts default to evaluator `auto` and link to their step; strict specs can require `"required_evaluator": "auto"` per criterion.

## Agent Skill Templates

Ready-to-use skill templates are bundled in:

- English: [skills/seal/SKILL.md](skills/seal/SKILL.md)
- Chinese: [skills/seal/SKILL.zh-CN.md](skills/seal/SKILL.zh-CN.md)

## Development

```sh
make lint   # enforces zero code comments + rustfmt + clippy -D warnings
make test   # lint + full Rust unit & CLI integration tests
```

## License

MIT — see [LICENSE](LICENSE).
