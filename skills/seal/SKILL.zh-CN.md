---
name: seal
description: >
  使用 `seal`（Rust + SQLite）执行真实链路验证、无损封存黑匣子留证与自动红灯硬门禁裁决。
  支持快速调试（quick）与正式验收（strict）两档契约、带令牌的 `@@SEAL` 流式协议、命令失败/超时自动拦截、
  代码基线漂移检测、可校验的封存摘要（seal verify）、一屏 Verdict 结论卡、对外脱敏报告与按需单文件 HTML 导出。
  Use when 用户说 /seal，或需要对代码改动做真实链路验收、留存可审计证据与输出验证结论。
---

# seal

`seal` 是业务无关的真实链路验证黑匣子与确定性红灯门禁：执行前冻结契约与代码基线，无损记录实际执行，
没有证据绝不判通过，结束后以摘要封存整次验证，任何人都能用 `seal verify` 复核。

## CLI 速查

```bash
# 快速调试（quick 档：无需手写 JSON spec）
export SEAL_RUN_ID=$(seal start "<验证标题>" --service <service> --mode <local|dev|staging|ci|...> \
  --repo "$PWD" --hot-group "$HOT_GROUP" --expect "<可观测预期>" \
  --label key=val --id-only)

# 正式验收（strict 档：硬拒占位符，所有判据必须核销）
seal spec init /tmp/<case-id>.spec.json --id <case-id> --service <service> --criteria <N>
seal spec validate /tmp/<case-id>.spec.json
export SEAL_RUN_ID=$(seal start "<验证标题>" --strict --spec /tmp/<case-id>.spec.json --repo "$PWD" --id-only)

# 运行步骤：退出码不符、超时、被中断都会自动记阻断红灯
seal exec --name <step> [--timeout 300] [--expect-exit 0] [--allow-fail] [--interactive] -- <cmd...>

# 记录红灯 / 断言（只追加、保留历史）/ 产物 / 链接 / 环境摘要
seal flag <code> --severity blocker|warning --msg "<说明>" [--evidence '<json|text>']
seal assert <criterion_id> --status passed|failed|skipped --actual "<实测结果>" [--evaluator agent|judge]
seal artifact <file> [--name <name>] [--kind snapshot|screenshot|log|diff|file]
seal link <kind> "<标签>" "<URL>"
seal env "<一行环境摘要>"

# 裁决、封存、复核与报告
seal finish --auto --summary "<一句话结论>"            # 推荐；退出码即结论
seal finish --status passed|failed|needs_review|aborted|incomplete --summary "<结论>"
seal verify [run_id] [--json]                          # 重算摘要并逐个校验留存文件
seal verdict [run_id] [--json]
seal report [run_id] --external [--redact <term>...]
seal export [run_id] --html /tmp/seal-report.html
seal show [run_id] [--steps] [--flags] [--events] [--blob <sha>] [--json]
seal list [--service <svc>] [--status <st>] [--mode <mode>] [--hot-group <id>] [--json]
seal prune --older-than 14d [--dry-run]
```

## 门禁规则

| 情况 | `finish --auto` 结果 |
|---|---|
| 任一判据（含契约外判据）最新断言为 `failed` | `failed`（退出码 1） |
| 存在未豁免的阻断红灯（探针、`exec_failed`、`exec_timeout`、`baseline_drift` 等） | `needs_review`（退出码 2） |
| 没有任何通过的断言、判据缺失或跳过、判定来源弱于 `required_evaluator` | `incomplete`（退出码 3） |
| 其他 | `passed`（退出码 0） |

- 只要 `--auto` 判不出 `passed`，`finish --status passed` 就会被拒（退出码 2，验证保持未结束）。
- 快速档只有一个 `main` 判据（不传或只传一个 `--expect`）时，任意一条通过的断言即可满足；传多个 `--expect`（生成 `c1..cN`）时每条都要通过。
- 结束后的验证即被**封存**：再执行 `exec`、`flag`、`assert`、`artifact`、`link`、`env`、`finish` 都会失败（退出码 4），请新开一次验证。
- `--repo` 会在开始时冻结 `HEAD`、已跟踪改动与未跟踪文件；`finish` 时重新采集，变化则记 `baseline_drift`（阻断）或 `baseline_untracked_changed`（警告）。只有明确需要时才用 `--skip-baseline-check`。
- 退出码：`0` 通过 · `1` 失败 · `2` 待复核或门禁拒绝 · `3` 未完成或中止 · `4` 用法或存储错误。`seal exec` 在退出码符合 `--expect-exit` 时返回 `0`，否则返回子进程退出码，被中断时返回 `128+N`。

## `@@SEAL` 流式协议

`seal exec` 会给子进程注入 `SEAL_RUN_ID`、`SEAL_STEP_ID` 和每步独立的密钥 `SEAL_STEP_TOKEN`。
每行打印一个 JSON，并带上令牌前缀，以便区分你的探针与被测服务原样回显的日志：

```bash
echo "@@SEAL:$SEAL_STEP_TOKEN {\"type\":\"progress\",\"msg\":\"[+5s] 已发出请求\"}"
echo "@@SEAL:$SEAL_STEP_TOKEN {\"type\":\"flag\",\"code\":\"http_5xx\",\"severity\":\"blocker\",\"msg\":\"上游返回 502\"}"
echo "@@SEAL:$SEAL_STEP_TOKEN {\"type\":\"assert\",\"criterion\":\"main\",\"status\":\"passed\",\"actual\":\"status=200\"}"
```

支持的 `type`：`progress`、`env`、`flag`、`artifact`、`link`、`assert`、`event`。
不带令牌的 `@@SEAL {...}` 行除 `assert` 外仍可使用；不带令牌的断言会被忽略，并记一条 `protocol_untrusted_assert` 警告。
带令牌的断言默认判定来源为 `auto` 并关联到所在步骤；在步骤外执行 `seal assert --evaluator auto` 会被记为 `agent`。

## 验证原则

1. **红灯门禁不可绕过**：禁止为强行标 `passed` 而绕过未豁免的阻断红灯；只有测试刻意触发某信号时，才事前用 `--allow-flag <code>` 或 `spec.allowed_red_flags` 声明。
2. **先有证据再下结论**：至少记录一条实测断言；HTTP 200 不等于下游状态成功；区分环境故障与产品缺陷。
3. **优先机器证据**：让探针输出带令牌的 `assert`；正式档的关键判据设置 `"required_evaluator": "auto"`（或 `"judge"`），避免 Agent 自报通过。
4. **避免轮询膨胀**：过程只发 `progress` 心跳，仅在状态跃迁、终态或超时时落盘快照。
5. **对外输出脱敏**：分享时使用 `seal report --external`（按需配 `--redact` 或 `SEAL_REDACT_TERMS`），并附上封存摘要供他人 `seal verify`。
