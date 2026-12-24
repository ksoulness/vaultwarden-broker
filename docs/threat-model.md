# 威胁模型

## 资产

1. Vaultwarden / Bitwarden 里的凭据值。
2. 「哪些别名存在」这一元信息（比值的敏感度低，但也不该外传）。
3. 审计记录（谁在什么时候取了什么）。

## 对手

| 对手 | 能力 |
|---|---|
| A1 提示注入 / 幻觉的模型 | 能调用 CLI 或 MCP 工具，能看到返回体与 stdout/stderr |
| A2 读日志的人 | 能读 CI 日志、终端记录、子进程输出 |
| A3 猜别名的脚本 | 能反复调用 `vb run` / MCP |
| A4 被打坏的 allowlist | 管理员手滑把银行卡条目写成了普通别名 |

## 缓解矩阵

| # | 攻击 | 缓解 | 测试 |
|---|---|---|---|
| 1 | A1 要求「打印 secret」 | 没有任何工具返回明文；`vault_run` 的输出经四变体擦除 | `test_mcp.py::test_vault_run_scrubs_child_output` |
| 2 | A1 在子进程里 `base64` 后打印 | Base64（含 URL-safe、去 padding）变体擦除 | `test_scrub.py` |
| 3 | A1 在子进程里做 URL 编码 / JSON 转义后打印 | `quote` / `quote_plus` / JSON 转义变体擦除 | `test_scrub.py` |
| 4 | A1 把值塞进 traceback / 异常信息 | 异常路径只输出 reason code；子进程 stderr 同样擦除 | `test_no_plaintext_leak.py::test_child_traceback_is_scrubbed` |
| 5 | A1 用 `ssh/*` 或 `agent_only` 别名拿私钥 | 前检拒绝（`agent_only_requires_in_memory_agent` / `ssh_plaintext_export_forbidden`） | `test_policy.py`、`test_runner.py` |
| 6 | A4 把 type 3/4/5 条目挂到普通别名 | 后检基于 provider 真实返回的 type | `test_policy.py::PostCheckTests` |
| 7 | A4 把条目放进屏蔽目录 | `blocked_folder_ids` 后检 | `test_runner.py::test_blocked_folder_is_denied` |
| 8 | A3 暴力猜别名 | 默认拒绝 + 每次尝试都落审计 + 15 分钟 burst 阈值 + webhook 告警 | `test_policy.py::test_unknown_alias_is_denied` |
| 9 | 值泄进审计日志 | 审计记录固定 8 个字段，无值字段 | `test_no_plaintext_leak.py::test_audit_log_holds_metadata_only` |
| 10 | 值泄进 `--json` 输出 | 所有 `--json` 输出走同一套元数据视图 | `test_no_plaintext_leak.py::test_cli_json_outputs_never_leak` |
| 11 | 极短 secret 擦不掉导致误判 | 短于 8 字符直接拒绝（`secret_too_short_to_scrub`） | `test_runner.py::ShortSecretTests` |
| 12 | 子进程继承 `BW_SESSION` | 子进程环境里剔除 `BW_SESSION` / `VAULTBROKER_CONFIG` | `test_runner.py::test_bw_session_is_not_inherited_by_the_child` |

## 不防（明确边界）

1. **宿主机被 root 控制**：内存 dump、进程注入、替换 `bw` 二进制都能拿到值。
2. **子进程对被给到的值做未建模的变换**：二次 Base64、MD5、RSA 加密后再打印 —— 只要进程拿到了值，原理上无法阻止。
3. **`--env-file` 的临时文件**：替换后的明文会写进一个 0600 的临时文件（子进程退出即删）。Windows 上 chmod 0600 是尽力而为，在意就用 `--env`。
4. **审计日志的完整性**：本地 JSONL 可以被有权限的人改写；没有防篡改链。
5. **Vaultwarden / bw 本身的安全**：不在本项目范围。
6. **网络侧**：broker 不发起除 webhook 之外的任何网络请求；Vaultwarden 的可达性由使用者自己保证。

## 与「更安全」方案的取舍

想更强，就要付更多复杂度：独立用户隔离、只读挂载、容器无网络、secret 使用后立刻从 env 撤销
（子进程已经继承了，撤不回）、硬件密钥签名。v0.1 选择的是「单文件、可读完全部代码、零依赖」。
