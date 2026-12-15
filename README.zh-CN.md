# seal

[English](README.md)

基于 Rust + SQLite 的单二进制真实链路验证黑匣子与确定性红灯门禁。

面向开发者与 AI Coding Agent：当单测不足以证明真实链路生效、口头汇报“测过了”不可信时，`seal` 负责在执行前锁定目标与代码基线、无损记录原始证据、用机器红灯硬门禁拦住假通过，并以一屏 Verdict 卡片呈现结论。

## 核心特性

- **两档契约（`quick` / `strict`）**：日常调试用 `quick` 一行开跑；正式验收用 `strict` 强校验 JSON 规格，硬拒未替换的 `<...>`/`TODO` 占位符、`spec` 保留 ID 与未覆盖判据。
- **确定性红灯硬门禁**：探针上报未事前豁免的 `blocker` 级红灯时，`seal finish --status passed` 会被**硬拒绝（exit code 2）**，避免确认偏差导致的假通过。
- **语言无关 `@@SEAL` 流式协议**：任何运行在 `seal exec` 下的 Bash / Python / Node / Go / Rust 脚本，只需打印单行 `@@SEAL {...}` JSON，即可实时上报进度心跳、红灯、产物、链接与自动断言，零 SDK 锁定。
- **SQLite WAL + 内容寻址去重**：结构化索引存入 `~/.local/share/seal/seal.sqlite3`，命令输出、Git diff 与产物按 `sha256` 去重并自动 `gzip` 压缩存于 `~/.local/share/seal/blobs/`，支持 `seal prune` 事务级回收。
- **零常驻服务 / 零 GUI 端口**：结束时直接打印一屏 Markdown Verdict 卡片；支持 `--external` 脱敏对外报告与 `seal export --html` 按需导出单文件 HTML。

## 安装与升级

### 预编译二进制（macOS / Linux）

```sh
curl -fsSL https://raw.githubusercontent.com/yiminspace/seal/main/install.sh | sh
```

升级托管发行版：

```sh
seal update
```

### 源码构建安装

```sh
git clone https://github.com/yiminspace/seal.git
cd seal
make install
```

本地源码自升级（支持 `post-merge` 自动更新钩子与 `.seal.prev` 一键回滚）：

```sh
seal self-update --force
seal self-update --install-hook
seal self-update --rollback
```

## 快速上手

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

## Agent Skill 模板

仓库内置中英文通用 Skill 模板，可直接拷贝或软链至 Agent 技能目录：

- 中文模板：[skills/seal/SKILL.zh-CN.md](skills/seal/SKILL.zh-CN.md)
- 英文模板：[skills/seal/SKILL.md](skills/seal/SKILL.md)

## 开发与检查

```sh
make lint   # 零代码注释检查 + rustfmt + clippy -D warnings
make test   # lint + 全量 Rust 单元与 CLI 集成测试
```

## 许可证

MIT — 详见 [LICENSE](LICENSE)。
