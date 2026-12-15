# seal

[English](README.md)

基于 Rust + SQLite 的单二进制真实链路验证黑匣子与确定性红灯门禁。

面向开发者与 AI Coding Agent：当单测不足以证明真实链路生效、口头汇报“测过了”不可信时，`seal` 负责在执行前锁定目标与代码基线、无损记录原始证据、用机器红灯硬门禁拦住假通过，并以一屏 Verdict 卡片呈现结论。

## 核心特性

- **两档契约（`quick` / `strict`）**：日常调试用 `quick` 一行开跑；正式验收用 `strict` 强校验 JSON 规格，硬拒未替换的 `<...>`/`TODO` 占位符、`spec` 保留 ID 与未覆盖判据。
- **确定性红灯硬门禁**：探针上报的阻断红灯、`seal exec` 失败或超时、验证途中代码改动（`baseline_drift`）都会自动拦截；一条通过的断言都没有时绝不判通过；`seal finish --auto` 的退出码即结论（`0` 通过、`1` 失败、`2` 待复核、`3` 未完成）。
- **封存且可校验的证据**：断言只追加、保留历史，结束后整次验证只读，并生成规范化内容摘要（`sha256:...`），随时可用 `seal verify` 复核摘要并逐个校验留存文件。
- **语言无关 `@@SEAL` 流式协议**：任何运行在 `seal exec` 下的脚本打印单行 JSON 即可上报进度、红灯、产物、链接与断言；断言必须带上每步独立的 `SEAL_STEP_TOKEN`，被测服务回显的日志无法伪造通过。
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
seal finish --auto --summary "Verified idempotent checkout retries locally"

seal verify
seal report --external
seal export --html /tmp/checkout-retry.html
```

`--mode` 是自由填写的环境标签（`local`、`dev`、`staging`、`ci` 等）。

### 门禁与退出码

| 情况 | `seal finish --auto` |
|---|---|
| 任一判据最新断言失败 | `failed` · 退出码 `1` |
| 存在未豁免阻断红灯（探针、`exec_failed`、`exec_timeout`、`exec_interrupted`、`baseline_drift` 等） | `needs_review` · 退出码 `2` |
| 没有通过的断言、判据缺失或跳过、判定来源弱于 `required_evaluator` | `incomplete` · 退出码 `3` |
| 其他 | `passed` · 退出码 `0` |

只要门禁判不出 `passed`，`seal finish --status passed` 就会以退出码 `2` 拒绝（验证保持未结束）。结束后任何写入命令都以退出码 `4` 失败。`seal exec` 在退出码符合 `--expect-exit`（默认 `0`）时返回 `0`，否则返回子进程退出码；`--allow-fail` 会把自动红灯降级为警告。步骤默认运行在独立进程组并关闭 stdin，超时与 Ctrl-C 会结束整棵进程树；需要交互时加 `--interactive`。

## `@@SEAL` 流式协议

`seal exec` 会为每个步骤注入 `SEAL_RUN_ID`、`SEAL_STEP_ID` 和密钥 `SEAL_STEP_TOKEN`。形如 `@@SEAL:<token> {json}` 的 stdout/stderr 行会被实时采集：

```sh
echo "@@SEAL:$SEAL_STEP_TOKEN {\"type\":\"progress\",\"msg\":\"[+4s] 等待回调\"}"
echo "@@SEAL:$SEAL_STEP_TOKEN {\"type\":\"assert\",\"criterion\":\"main\",\"status\":\"passed\",\"actual\":\"order_id=ord_42\"}"
```

支持 `progress`、`env`、`flag`、`artifact`、`link`、`assert`、`event`。不带令牌的 `@@SEAL {json}` 行除 `assert` 外仍可用；不带令牌的断言会被忽略并记一条 `protocol_untrusted_assert` 警告。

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
