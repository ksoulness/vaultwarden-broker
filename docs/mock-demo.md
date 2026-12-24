# 30 秒 Mock Demo

目标：让别人 **30 秒内**看懂「代理拿不到值，但活干完了」。

## 三种跑法

```bash
# 1) 本地（零配置，零网络）
pip install -e . && vb demo

# 2) 仓库脚本
sh examples/demo-30s.sh          # Windows: pwsh examples/demo-30s.ps1

# 3) Docker（只读根文件系统 + 丢弃全部 capability）
docker compose -f docker/compose.demo.yml up --build --abort-on-container-exit
```

## 演示了什么

1. **调用方只看到别名**：`vb list` 只有别名、tier、`agent_only`。
2. **子进程真的拿到了值**：打印长度与 SHA-256 前缀（可核对）。
3. **五种打印尝试全部被擦除**：原文、Base64、URL 编码、JSON 转义、stderr。
4. **危险别名在代码里被拒**：`ssh/demo-host`（`agent_only`）、`card/demo-visa`（type 3）、
   `blocked/demo-secret`（屏蔽目录）、`no/such-alias`（默认拒绝）。
5. **审计只有元数据**：`total/ok/deny` 与拒绝原因分布，JSONL 一行一条。

## 内置假库

`mock` provider 用 `providers/mock.py` 里的内置假库（结构同 `examples/mock-vault.example.json`）。
所有值用 `@random:N` 在**运行时**生成（`secrets.token_urlsafe`），仓库里没有任何真密钥。

| id | 名字 | type | 目录 | 演示用途 |
|---|---|---|---|---|
| `mock-item-0001` | `api/demo-token` | 1 | `folder-demo` | 正常注入 |
| `mock-item-0002` | `db/demo-readonly` | 1 | `folder-demo` | 指定字段 / `--env-file` |
| `mock-item-0003` | `ssh/demo-host` | 5 | `folder-demo` | `agent_only` + type 5 双重拦截 |
| `mock-item-0004` | `card/demo-visa` | 3 | `folder-demo` | 后检 `blocked_item_type` |
| `mock-item-0005` | `identity/demo-passport` | 4 | `folder-demo` | 后检 `blocked_item_type` |
| `mock-item-0006` | `blocked/demo-secret` | 1 | `blocked-folder` | 后检 `blocked_folder` |

## 换成真库

```bash
export BW_SESSION="REPLACE_WITH_BW_SESSION"
# config.json: "provider": "vaultwarden_bw"
vb status         # → provider: vaultwarden_bw, status: unlocked
```

`vb demo` 永远只用 mock，不会碰你的真库。
