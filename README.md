# seal

[中文说明](README.zh-CN.md)

A single-binary Rust + SQLite black-box verification recorder and deterministic red-flag gate for real-chain testing.

Built for people and AI coding agents when unit tests are not enough and self-reported "it works" claims need auditable, non-rubber-stamped proof.

## Why `seal`

- **Contract before execution**: supports both `quick` (one-line expectation for fast debugging loops) and `strict` (validated JSON spec that rejects unfilled `<...>`/`TODO` placeholders, generic IDs like `spec`, and incomplete criterion coverage).
- **Deterministic Red-Flag Gate**: probes emit machine-detected anomalies (`blocker` / `warning`). Unallowed blockers **hard-reject** `seal finish --status passed` (exit code `2`) so failures cannot be rationalized away.
- **Language-agnostic `@@SEAL` protocol**: any Bash, Python, Node, Go, or Rust command running under `seal exec` streams live progress heartbeats, red flags, artifacts, links, and auto-assertions by printing a single `@@SEAL {...}` JSON line.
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
seal assert main --status passed --actual "same order_id returned across retries"
seal finish --auto --summary "Verified idempotent checkout retries locally"

seal report --external
seal export --html /tmp/checkout-retry.html
```

## `@@SEAL` Streaming Protocol

Inside `seal exec`, any single line on stdout or stderr prefixed with `@@SEAL ` followed by JSON is ingested in real time:

```json
@@SEAL {"type":"progress","msg":"[+4s] waiting for webhook callback"}
@@SEAL {"type":"env","summary":"local@abc1234 · postgres 16"}
@@SEAL {"type":"flag","code":"http_5xx","severity":"blocker","msg":"upstream returned 502","evidence":{"status":502}}
@@SEAL {"type":"artifact","path":"/tmp/response.json","kind":"snapshot"}
@@SEAL {"type":"link","kind":"pr","label":"PR #42","url":"https://github.com/org/repo/pull/42"}
@@SEAL {"type":"assert","criterion":"main","status":"passed","evaluator":"auto","actual":"order_id=ord_42"}
```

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
