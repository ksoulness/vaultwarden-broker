# MCP 服务器（`vb mcp`）

零依赖的 JSON-RPC 2.0 服务器，走 stdio（newline-delimited JSON，MCP stdio transport）。

```bash
vb mcp
```

## 支持的方法

| method | 说明 |
|---|---|
| `initialize` | 返回 `protocolVersion`（`2024-11-05`）、`capabilities.tools`、`serverInfo` |
| `notifications/initialized` | 通知，不回包 |
| `ping` | 返回 `{}` |
| `tools/list` | 返回 5 个工具定义 |
| `tools/call` | 执行工具 |

未知方法返回 `-32601`，未知工具返回 `-32602`，JSON 解析失败返回 `-32700`。

## 工具（全部零明文）

### `vault_status`
`{}` → provider 状态、allowlist 条目数、`blocked_types`、审计路径与 24h 记录数。

### `vault_list`
`{"tier": "read"}`（`tier` 可选）→

```json
{"count": 6, "aliases": [{"alias": "api/demo-token", "tier": "read", "agent_only": false,
  "allowed_fields": ["password", "token"], "rotate_days": 90,
  "item": {"type": 1, "name": "api/demo-token", "fields": ["token", "password"]}}]}
```

只有**字段名**，没有字段值。

### `vault_search`
`{"query": "demo-token"}` → 与 `vault_list` 同形的命中列表。

### `vault_run`

```json
{"argv": ["sh", "-c", "mycli --token \"$T\" | wc -c"],
 "env": {"T": "api/demo-token"},
 "timeout_seconds": 30}
```

返回：

```json
{"exit_code": 0, "stdout": "43\n", "stderr": "", "aliases": ["api/demo-token"],
 "redactions": 0, "denied": false, "denied_reason": "", "timed_out": false}
```

`env` 的值是**引用**（`alias` 或 `alias#field`），不是秘密。
被策略拒绝时 `isError: true`，正文是
`{"error": "denied", "reason": "agent_only_requires_in_memory_agent", "alias": "ssh/demo-host", "message": "..."}`。

### `vault_audit_summary`
`{"hours": 24}` → `total / ok / deny / error / by_action / by_reason / by_caller / top_aliases / burst_detected`。

## 没有的东西

没有 `get_plaintext`、没有 `reveal`、没有 `export_item`、没有 `read_secret`。
`tests/test_mcp.py` 会断言 `tools/list` 里不含这类名字，防止有人顺手加回来。

## 接入示例（任意 MCP 客户端）

```json
{
  "mcpServers": {
    "vaultwarden-broker": {
      "command": "vb",
      "args": ["mcp"],
      "env": { "VAULTBROKER_CONFIG": "REPLACE_WITH_PATH_TO_config.json" }
    }
  }
}
```

调试时可设 `VAULTBROKER_MCP_DEBUG=1`，日志只走 stderr（stdout 只允许 JSON-RPC）。
