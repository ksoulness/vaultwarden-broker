# FAQ

**Q：为什么不用环境变量直接放 secret？**
A：因为那样 secret 会被写进 `.env`、被提交、被 CI 打印、被模型读到。`vb run` 让 secret 只在
子进程的内存里存在，输出还被擦除。

**Q：为什么没有 `get_secret` 工具？这不是不方便吗？**
A：那正是这个项目的全部意义。要「用」凭据，就跑命令；要「看」凭据，就别用这个项目。

**Q：擦除能覆盖 `echo $T | base64` 吗？**
A：能覆盖单层 Base64（标准 / URL-safe / 有无 padding）、URL 编码、JSON 转义、原文。
覆盖不了二次编码、哈希、加密 —— 见 [threat-model.md](threat-model.md)。

**Q：值很短（比如 6 位验证码）怎么办？**
A：直接拒绝（`secret_too_short_to_scrub`）。短字符串无法在输出里安全擦除。

**Q：`agent_only` 在 v0.1 里完全不能用吗？**
A：是。v0.1 一律拒绝，v0.2 通过内存 SSH Agent 提供「能签名、不给私钥」的路径。

**Q：支持 1Password / Bitwarden 官方云吗？**
A：`vaultwarden_bw` 走官方 `bw` CLI，所以理论上有 `bw` 的地方都能用；但本项目只在自建
Vaultwarden 场景下使用和验证。

**Q：怎么接 Claude Code / 其它 MCP 客户端？**
A：见 [mcp.md](mcp.md)，一条 `command: vb, args: ["mcp"]` 的配置即可。

**Q：审计日志能防篡改吗？**
A：不能。它是本地 JSONL，有文件权限的人可以改。需要的话自己往外发（webhook）。

**Q：为什么零依赖？**
A：安全工具的供应链越短越好。整个核心只用 Python 3.10+ 标准库，`dependencies = []`。

**Q：跟直接用 `bw get` 比，慢吗？**
A：每次注入多一次 policy 检查与 `bw get item`（`bw sync` 有 30 秒 TTL，`--batch` 同进程内只取一次）。
