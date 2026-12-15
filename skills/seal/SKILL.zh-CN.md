---
name: seal
description: >
  使用 `seal`（Rust + SQLite）执行真实链路验证、无损黑匣子留证与自动红灯硬门禁裁决。
  支持快速调试（quick）与正式验收（strict）两档契约、语言无关 `@@SEAL` 流式心跳与红灯上报、
  一屏 Verdict 结论卡、对外脱敏报告（--external）与按需单文件 HTML 导出。
  Use when 用户说 /seal，或需要对代码改动做真实链路验收、留存可审计证据与输出验证结论。
---

# seal

`seal` 是业务无关的真实链路验证黑匣子与确定性红灯门禁：在执行前锁定目标与代码基线，无损留存原始证据，在机器探针发现未豁免红灯时硬拒绝假通过，并用一屏 Verdict 卡片替代冗长日志。

## CLI 速查

```bash
# 快速调试（quick 档，默认：无需手写 JSON spec，一行开跑）
export SEAL_RUN_ID=$(seal start "<验证标题>" --service <service> --mode local|dev \
  --repo "$PWD" --hot-group "$HOT_GROUP" --expect "<可观测预期>" \
  --label key=val --id-only)

# 正式验收（strict 档：硬拒占位符与泛化 ID，强制全判据核销）
seal spec init /tmp/<case-id>.spec.json --id <case-id> --service <service> --criteria <N>
seal spec validate /tmp/<case-id>.spec.json
export SEAL_RUN_ID=$(seal start "<验证标题>" --strict --spec /tmp/<case-id>.spec.json --repo "$PWD" --id-only)

# 运行验证命令（自动采集输出并实时解析 @@SEAL 协议行）
seal exec --name <step> [--timeout 300] -- <cmd...>

# 记录红灯 / 断言（--actual 支持纯文本或 JSON）/ 产物 / 链接 / 环境摘要
seal flag <code> --severity blocker|warning --msg "<说明>" [--evidence '<json|text>']
seal assert <criterion_id> --status passed|failed|skipped --actual "<实测结果>" [--evaluator auto|agent|judge]
seal artifact <file> [--name <name>] [--kind snapshot|screenshot|log|diff|file]
seal link <kind> "<标签>" "<URL>"
seal env "<一行环境摘要>"

# 门禁裁决、脱敏报告、按需单文件 HTML 与清理
seal finish --auto --summary "<一句话结论>"
seal report --external [--redact <term>...]
seal export --html /tmp/seal-report.html
seal list [--service <svc>] [--status <st>] [--json]
seal show [run_id] [--steps] [--flags] [--events] [--blob <sha>] [--json]
seal prune --older-than 14d [--dry-run]
```

## 语言无关 `@@SEAL` 流式协议

任意语言脚本（Bash / Python / Node / Go / Rust）在 `seal exec` 中只需向 stdout/stderr 打印以 `@@SEAL ` 开头的单行 JSON，即可实时入库并透传进度：

```json
@@SEAL {"type":"progress","msg":"[+5s] 已发出请求，等待终态"}
@@SEAL {"type":"env","summary":"local@abc1234 · postgres ready"}
@@SEAL {"type":"flag","code":"http_5xx","severity":"blocker","msg":"上游返回 502","evidence":{"status":502}}
@@SEAL {"type":"artifact","path":"/tmp/result.json","kind":"snapshot"}
@@SEAL {"type":"link","kind":"pr","label":"PR #42","url":"https://github.com/org/repo/pull/42"}
@@SEAL {"type":"assert","criterion":"main","status":"passed","evaluator":"auto","actual":"order_id=ord_42"}
```

## 验证原则

1. **红灯硬门禁不可绕过**：探针上报未豁免的 `blocker` 红灯时禁止强行标 `passed`；只有事前通过 `--allow-flag <code>` 或 `spec.allowed_red_flags` 明确声明刻意触发该信号时才放行。
2. **证据与判据同层**：HTTP 200 不等于下游状态或业务终态成功；明确区分环境/依赖故障与产品缺陷。
3. **避免轮询膨胀**：轮询在进程内轻量完成，过程发 `progress` 心跳，仅在状态跃迁、终态或超时落盘快照。
4. **对外输出脱敏**：对外分享（PR / 工单 / 群消息）使用 `seal report --external`（按需配 `--redact` 或 `SEAL_REDACT_TERMS`），不暴露敏感凭据、本机路径或内部工具名。
