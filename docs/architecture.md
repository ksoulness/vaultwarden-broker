# 架构

## 分层

```
调用方（模型 / MCP 客户端 / 脚本）
        │  只有 alias
        ▼
cli.py / mcp_server.py          ← 两个门面，共用同一套 policy / audit
        ▼
broker.py                        ← 编排：前检 → 取密 → 后检 → 审计
        ├── policy.py            ← allowlist、默认拒绝、BLOCKED_TYPES、屏蔽目录
        ├── providers/           ← mock.py | vaultwarden_bw.py（base.py 定义接口）
        ├── inject/runner.py     ← 子进程 env 注入（唯一调用 reveal 的地方）
        ├── inject/scrub.py      ← 四变体擦除
        └── audit.py             ← JSONL + burst + webhook
```

## 一次 `vb run` 的完整时序

```mermaid
sequenceDiagram
    participant C as 调用方
    participant B as broker
    participant P as provider
    participant S as 子进程

    C->>B: vb run --env T=api/demo-token -- cmd
    B->>B: policy.get(alias)        默认拒绝
    B->>B: check_pre                过期 / agent_only / ssh/*
    B->>B: resolve_field + check_field
    B->>P: get_item(item_id)
    P-->>B: Item(type, folder_id, fields)
    B->>B: check_post               3/4/5 类型、屏蔽目录
    B->>B: 值长度 < 8 ? 拒绝
    B->>B: audit.write(get, ok)
    B->>S: Popen(env=T=值)
    S-->>B: stdout / stderr
    B->>B: scrub(原文/URL/Base64/JSON)
    B->>B: audit.write(run, ok)
    B-->>C: 擦除后的输出 + 子进程退出码
```

## 关键设计

**1. 双检（pre + post）**

- 前检只看 allowlist 与别名本身：存在性、是否过期、是否 `agent_only`、是否 `ssh/*`。
- 后检看 provider **真实返回**的条目：类型、所在目录。allowlist 写错条目时，后检兜底。
- `BLOCKED_TYPES = {3, 4}` 写在代码里（`config.HARD_BLOCKED_TYPES`），配置只能并集追加。

**2. 唯一明文出口**

`Broker.reveal()` 是全仓唯一返回明文的函数。它只被 `inject/runner.py` 调用。
`cli.py` / `mcp_server.py` 没有任何把它的返回值直接写给调用方的代码路径。

**3. 擦除四变体**

`scrub.py` 为每个 secret 生成：原文、`quote`、`quote_plus`、Base64（标准/URL-safe，含/不含 padding）、
JSON 转义（`ensure_ascii` 两种），按长度倒序替换成 `***REDACTED***`。
短于 8 字符的 secret 无法安全擦除，broker 直接拒绝解析。

**4. 审计**

每条记录固定 8 个字段：`ts / action / alias / tier / result / reason / caller / duration_ms`。
没有存放值的字段，也没有写入值的代码路径（`tests/test_no_plaintext_leak.py` 会逐条断言）。

**5. MCP 零明文**

5 个工具，全部只返回别名、元数据或**已擦除**的子进程输出。
`tests/test_mcp.py` 对 `tools/list` 断言：工具名不得包含 `get / reveal / plaintext / export / secret`。

## 模块清单

| 文件 | 职责 |
|---|---|
| `config.py` | 读 `config.json`（`VAULTBROKER_CONFIG` 可覆盖），失败即关闭 |
| `policy.py` | allowlist 解析、默认拒绝、前检/后检、轮换到期提示 |
| `audit.py` | JSONL 追加写、聚合、burst 检测、webhook（带去重冷却） |
| `broker.py` | 编排；`status/list/search/audit_summary/reveal/run` |
| `inject/scrub.py` | 四变体擦除 |
| `inject/runner.py` | env 注入、env 模板、子进程、退出码 |
| `providers/base.py` | `Item` / `SecretProvider` 抽象 |
| `providers/mock.py` | 内置假库（`@random:N` 运行时生成） |
| `providers/vaultwarden_bw.py` | `bw` CLI 适配器（`BW_SESSION`、30s sync TTL） |
| `mcp_server.py` | JSON-RPC 2.0 stdio，5 个零明文工具 |
| `cli.py` | `vb` 子命令 |
| `demo.py` | 30 秒 mock 演示 |
