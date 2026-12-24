# vaultwarden-broker

**给 AI Agent 的零明文凭据经纪（Zero-Plaintext Secret Broker）：模型只拿到别名，命令照样跑通。**

[![CI](https://github.com/ksoulness/vaultwarden-broker/actions/workflows/ci.yml/badge.svg)](https://github.com/ksoulness/vaultwarden-broker/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](pyproject.toml)
[![Dependencies](https://img.shields.io/badge/runtime%20deps-none-lightgrey.svg)](pyproject.toml)

中文 | [English](README.en.md)

A zero-plaintext secret broker for AI agents: the model holds only an alias, never the secret —
Vaultwarden/Bitwarden-backed, with code-level `agent_only` blocks, `vb run` injection and per-alias audit.

---

## 为什么做这个

把 Vaultwarden / Bitwarden 凭据交给 AI Agent 时，最常见的三种翻车方式：

1. **明文进 LLM 上下文**：`bw get item ...` 的 JSON 被整段塞进 prompt，从此留在对话历史、日志、云端推理链里。
2. **明文进 stdout / 日志 / 剪贴板**：模型说「我只 print 一下长度」，结果 `print($TOKEN)` 打进了 CI 日志。
3. **模型能导出私钥**：MCP 工具里有个 `get_secret`，一次工具调用就能把 SSH Key 交给模型。

这个项目的立场很简单：**调用方（模型 / MCP 客户端 / 脚本）只应该持有别名**。
值的解析、注入、擦除、审计全部发生在 broker 进程内部。

---

## 30 秒 Demo（Mock，零配置）

不需要 Vaultwarden，不需要配置文件，不需要联网：

```bash
git clone https://github.com/ksoulness/vaultwarden-broker && cd vaultwarden-broker
pip install -e .
vb demo
```

或者 Docker（只读根文件系统、丢弃全部 capability）：

```bash
docker compose -f docker/compose.demo.yml up --build --abort-on-container-exit
```

你会看到：

```
[2/5] The child process really gets the secret
      $ vb run --env T=api/demo-token -- python child.py
      child received 43 chars
      sha256 da134003faab6f5c
      leak attempt 1 (raw)      : ***REDACTED***
      leak attempt 2 (base64)   : ***REDACTED***
      leak attempt 3 (url)      : ***REDACTED***
      leak attempt 4 (json)     : "***REDACTED***"
      [stderr] leak attempt 5 (stderr)   : ***REDACTED***

[3/5] Dangerous aliases are refused in code
      ssh/demo-host          denied -> agent_only_requires_in_memory_agent
      card/demo-visa         denied -> blocked_item_type
      blocked/demo-secret    denied -> blocked_folder
      no/such-alias          denied -> alias_not_in_allowlist
```

子进程拿到的是真值（能算长度和 SHA-256），但任何把它打印出来的尝试，都只会看到 `***REDACTED***`。

---

## 架构

```mermaid
flowchart TD
    A["AI agent / MCP client / 任意脚本<br/>只持有 alias"] --> B
    B["vb CLI · vb mcp (stdio)"] --> C

    subgraph C["broker core（单进程）"]
        C1["policy.py<br/>allowlist · 默认拒绝 · agent_only · BLOCKED_TYPES"]
        C2["broker.py<br/>前检 + 后检 · 唯一明文出口"]
        C3["inject/runner.py<br/>子进程 env 注入"]
        C4["inject/scrub.py<br/>四变体擦除"]
        C5["audit.py<br/>JSONL · burst 告警 · webhook"]
        C1 --> C2 --> C3 --> C4
        C2 --> C5
    end

    C3 --> D["child process<br/>secret 只在 env 里"]
    D -->|stdout / stderr| C4
    C4 -->|***REDACTED***| A

    C2 --> E["providers/<br/>mock | vaultwarden_bw"]
    E --> F["Vaultwarden / Bitwarden<br/>建议仅私有网络可达"]
```

数据流一句话：`alias → policy 前检 → provider 取密 → policy 后检 → 注入子进程 env → 输出四变体擦除 → 审计落盘`。

**代码里只有一个方法会返回明文**：`Broker.reveal()`，且只被注入器调用。MCP 工具层没有任何调用它并把结果返回给客户端的路径。

---

## 安全模型 / 威胁模型

**防什么**

| 威胁 | 怎么防 |
|---|---|
| 模型把凭据写进 prompt / 对话历史 | 没有任何工具或命令会返回明文 |
| 凭据被打进 stdout、stderr、CI 日志 | 子进程输出经四变体（原文 / URL 编码 / Base64 / JSON 转义）全量替换为 `***REDACTED***` |
| 模型导出 SSH 私钥 | `agent_only` 别名和 `ssh/*` 别名在**前检**就被拒绝；SSH Key 条目（type 5）在**后检**再拦一次 |
| allowlist 指错条目，把银行卡/身份证当普通登录项 | 后检基于 provider 真实返回的 `type`：`type 3`（卡）/ `type 4`（身份）/ `type 5`（SSH）硬编码屏蔽，配置只能加不能减 |
| 一条 allowlist 被滥用、被暴力猜别名 | 默认拒绝 + JSONL 审计 + 15 分钟 burst 阈值 + 可选 webhook 告警（带去重冷却） |
| 没人知道谁在什么时候取了什么 | `vb audit-summary` 聚合：动作、结果、拒绝原因、调用方 |

**不防什么**（边界写清楚比吹安全更重要）

- 宿主机已被 root / 已被完全控制：内存里的值读数随时可能被 dump。
- 被替换掉的 `bw` 二进制：broker 信任它返回的数据。
- 子进程自己把值做了 broker 没建模的变换（二次 Base64、哈希、加密）后再打印 —— 只要进程拿到值，这件事在原理上就无法阻止。
- 短于 8 个字符的 secret：无法安全擦除，broker 直接拒绝解析（`secret_too_short_to_scrub`）。
- `--env-file` 会把替换后的值落进一个 0600 的临时文件（子进程退出即删）；在意这点就用 `--env` 纯内存注入。

详见 [docs/threat-model.md](docs/threat-model.md)。

---

## Quick Start

### 1. 指向自己的 Vaultwarden / Bitwarden

```bash
bw config server https://vault.example.com
bw login
export BW_SESSION="REPLACE_WITH_BW_SESSION"
bw sync
```

### 2. 初始化

```bash
mkdir -p ~/my-agent && cd ~/my-agent
vb init
```

生成 `config.json` 与 `allowlist.json`（权限 600）。把 `config.json` 的 `provider` 改成 `vaultwarden_bw`：

```json
{
  "provider": "vaultwarden_bw",
  "allowlist": "allowlist.json",
  "audit_log": "state/audit.jsonl",
  "vaultwarden": { "bw_path": "bw", "sync_ttl_seconds": 30 }
}
```

### 3. 登记别名（默认拒绝，一个都不写就等于全都拒绝）

```json
{
  "version": 1,
  "entries": [
    {
      "alias": "api/demo-token",
      "item_id": "REPLACE_WITH_VAULT_ITEM_ID",
      "tier": "read",
      "allowed_fields": ["password", "token"],
      "rotate_days": 90,
      "expires_at": null
    }
  ]
}
```

### 4. 自检

```bash
vb status
vb list
```

---

## 用法

### `vb run` —— 注入并执行（核心卖点）

```bash
# 把 alias 的值注入成环境变量，子进程正常跑，输出自动擦除
vb run --env T=api/demo-token -- my-cli --token "$T"

# 指定字段： alias#field 或 alias:field
vb run --env T=api/demo-token#token -- curl -H "Authorization: Bearer $T" https://api.example.com/ping

# env 模板：vault://alias 占位符，内存替换
vb run --env-file app.env.tpl -- my-cli

# --batch：同一进程内同别名只取密一次（MCP server 默认开启）
vb run --batch --env T=api/demo-token -- my-cli
```

`app.env.tpl`：

```
API_TOKEN=vault://api/demo-token
DB_PASSWORD="vault://db/demo-readonly#password"
LOG_LEVEL=info
```

退出码沿用子进程的退出码；被策略拒绝时返回 `2`。

### `vb mcp` —— 接到任何 MCP 客户端

```bash
vb mcp            # stdio，newline-delimited JSON-RPC 2.0
```

只暴露 5 个**零明文**工具，没有 `get_plaintext` / `reveal` / `export` 这类东西：

| 工具 | 作用 |
|---|---|
| `vault_status` | provider / 策略 / 审计自检 |
| `vault_list` | 别名清单（tier、agent_only、轮换元数据） |
| `vault_search` | 按别名 / 备注 / 条目标题搜索 |
| `vault_run` | 把 alias 注入环境变量跑命令，stdout/stderr 全量擦除 |
| `vault_audit_summary` | 审计聚合（动作、结果、拒绝原因、burst） |

示例（MCP 客户端里）：

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
  "name":"vault_run",
  "arguments":{"argv":["sh","-c","mycli --token \"$T\" | wc -c"],"env":{"T":"api/demo-token"}}}}
```

返回：

```json
{"exit_code":0,"stdout":"43\n","stderr":"","redactions":0,"denied":false}
```

**永远没有**这样的工具：`get_plaintext`、`reveal`、`export_item`、`read_secret`。
[tests/test_mcp.py](tests/test_mcp.py) 会对 `tools/list` 做断言，防止有人日后加回来。

### 其它命令

```bash
vb init            # 生成 config.json + allowlist.json 骨架（600）
vb status [--json] # provider、策略、审计自检（零明文）
vb list [--tier read] [--json]
vb search demo [--json]
vb audit-summary --hours 24 [--json]
vb demo            # 30 秒 mock 演示
```

全局参数：`--config PATH`（或环境变量 `VAULTBROKER_CONFIG`）、`--provider mock|vaultwarden_bw`、`--json`。

---

## 对比

> 下表只基于各项目公开 README 的描述（截至 2026-12），可能有滞后；请以各自文档为准。

| 项目 | 默认模型 | 与本项目的差别 |
|---|---|---|
| `warden-mcp` | MCP server，按需读 Bitwarden 条目 | 值的可见性由客户端自律决定；本项目把「调用方拿不到明文」做成代码级约束 + 输出擦除 + 审计 |
| `metodex-tech/vaultwarden-mcp` | 同上 | 同上 |
| `Infisical/agent-vault` | 依托 Infisical 平台的凭据代理 | 需要整套平台；本项目是单文件、纯标准库、可直接跑在已有 Vaultwarden 上 |
| `cyberark/secretless-broker` | 面向 Kubernetes 服务间连接 | 目标不同：它解决服务连库不拿密码，本项目解决**模型**不拿密码 |

本项目的取舍也很明确：只做「别名 → 注入子进程 → 擦除输出」这一条主线，不做通用 secrets 平台。

---

## 路线图

- **v0.1（当前）**：CLI（`init/status/list/search/run/mcp/audit-summary/demo`）+ MCP stdio（5 个零明文工具）+ 四变体擦除 + 默认拒绝策略 + JSONL 审计 / burst 告警 + Mock 30 秒 Demo + 对抗性单测 + CI（Python 3.10–3.12 + gitleaks 全历史 + 隐私闸门）。
- **v0.2**：内存 SSH Agent（`agent_only` 条目只在 RAM 里签名，不导出私钥）；零暴露写路径（生成密码 / 生成 SSH Key / rotate）。
- **v0.3**：浏览器盲填 / 桌面盲填适配器接口（只给抽象与空实现，不绑定任何私有通道）；只写不读的加密投递箱。

---

## 安全披露

个人项目，**无第三方安全审计**。发现漏洞请走 [SECURITY.md](SECURITY.md) 里的私密渠道，不要直接开 public issue。

## 许可证

[MIT](LICENSE) © 2026 ksoulness
