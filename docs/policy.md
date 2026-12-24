# 策略（allowlist）参考

broker 是**默认拒绝**的：`allowlist.json` 里没有的别名，一律 `alias_not_in_allowlist`。

## 条目字段

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `alias` | string | 必填 | 调用方使用的名字，形如 `api/demo-token`（`[A-Za-z0-9._/@-]{1,128}`） |
| `item_id` | string | 必填 | provider 侧的条目 id（Vaultwarden 用 `bw list items` 查） |
| `tier` | string | `read` | 分级标签，`vb list --tier` 可筛；`sign` 留给 v0.2 的签名路径 |
| `agent_only` | bool | `false` | `true` = 永不导出明文（v0.1 一律拒绝） |
| `allowed_fields` | string[] | 全部字段 | 允许读取的字段名白名单 |
| `rotate_days` | int | — | 配合 `last_rotated` 计算 `rotation_overdue` 提醒（只提示，不阻断） |
| `last_rotated` | date | — | `YYYY-MM-DD` 或 ISO 时间戳 |
| `expires_at` | date | — | 到期后前检直接拒绝；只写日期表示当天结束（UTC）为止有效 |
| `note` | string | `""` | 人类可读备注，`vb search` 会搜它 |

## 拒绝原因码（写进审计 `reason` 字段）

| reason | 含义 |
|---|---|
| `alias_not_in_allowlist` | 别名不在白名单（默认拒绝） |
| `invalid_alias` | 别名字符集不合法 |
| `alias_expired` | 超过 `expires_at` |
| `agent_only_requires_in_memory_agent` | `agent_only: true`，v0.1 拒绝明文导出 |
| `ssh_plaintext_export_forbidden` | `ssh/*` 别名，或条目 type 5 |
| `blocked_item_type` | 条目类型命中 `BLOCKED_TYPES`（硬编码 `{3, 4}`，可并集追加） |
| `blocked_folder` | 条目位于 `policy.blocked_folder_ids` |
| `field_not_allowed` | 字段不在 `allowed_fields` |
| `secret_too_short_to_scrub` | 值短于 8 字符，无法安全擦除 |
| `provider_error` | provider 取密失败（`bw` 挂了、id 不存在等） |

## 配置项（`config.json`）

| 键 | 默认 | 说明 |
|---|---|---|
| `provider` | `mock` | `mock` \| `vaultwarden_bw` |
| `allowlist` | `allowlist.json` | 相对 `config.json` 所在目录 |
| `audit_log` | `state/audit.jsonl` | 追加写 JSONL |
| `mock_vault` | `null` | 指定一个 mock 库 JSON；空则用内置假库 |
| `policy.blocked_folder_ids` | `[]` | 屏蔽目录 id |
| `policy.blocked_types` | `[]` | **追加**到硬编码 `{3, 4}`，不能移除 |
| `audit.burst_threshold` | `20` | 15 分钟窗口内的拒绝次数阈值 |
| `audit.burst_window_minutes` | `15` | 窗口 |
| `audit.webhook_url` | `null` | 通用 JSON webhook（只发聚合摘要，不含值） |
| `audit.webhook_cooldown_seconds` | `900` | 去重冷却 |
| `vaultwarden.bw_path` | `bw` | `bw` 可执行文件 |
| `vaultwarden.sync_ttl_seconds` | `30` | `bw sync` 最小间隔 |
| `run.timeout_seconds` | `60` | 子进程超时（超时返回 124） |

环境变量 `VAULTBROKER_CONFIG` 可替代 `--config`；`--provider` 可临时覆盖 provider。
