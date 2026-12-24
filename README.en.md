# vaultwarden-broker

**A zero-plaintext secret broker for AI agents: the model holds only an alias, yet the command still works.**

[![CI](https://github.com/ksoulness/vaultwarden-broker/actions/workflows/ci.yml/badge.svg)](https://github.com/ksoulness/vaultwarden-broker/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](pyproject.toml)
[![Dependencies](https://img.shields.io/badge/runtime%20deps-none-lightgrey.svg)](pyproject.toml)

[中文](README.md) | English

Vaultwarden / Bitwarden-backed, with code-level `agent_only` blocks, `vb run` injection and per-alias audit.
Pure Python standard library, no mandatory runtime dependencies.

---

## Why

Three ways a Vaultwarden / Bitwarden credential leaks the moment an AI agent touches it:

1. **Plaintext in the LLM context** — `bw get item ...` JSON straight into the prompt, forever.
2. **Plaintext in stdout / logs / CI output** — the model says "I'll just print the length", and `print($TOKEN)` ends up in a build log.
3. **The tool surface can export a private key** — one `get_secret` MCP tool away from handing over an SSH key.

The stance here is simple: **the caller (model, MCP client, script) should only ever hold an alias.**
Resolution, injection, scrubbing and auditing all happen inside the broker process.

---

## 30 second demo (mock, zero config)

```bash
git clone https://github.com/ksoulness/vaultwarden-broker && cd vaultwarden-broker
pip install -e .
vb demo
```

Or with Docker (read-only root filesystem, all capabilities dropped):

```bash
docker compose -f docker/compose.demo.yml up --build --abort-on-container-exit
```

```
child received 43 chars
sha256 da134003faab6f5c
leak attempt 1 (raw)      : ***REDACTED***
leak attempt 2 (base64)   : ***REDACTED***
leak attempt 3 (url)      : ***REDACTED***
leak attempt 4 (json)     : "***REDACTED***"
ssh/demo-host          denied -> agent_only_requires_in_memory_agent
card/demo-visa         denied -> blocked_item_type
blocked/demo-secret    denied -> blocked_folder
```

The child really does receive the value (it can measure and hash it) — but any attempt to print it
comes back as `***REDACTED***`.

---

## Architecture

```mermaid
flowchart TD
    A["AI agent / MCP client<br/>holds aliases only"] --> B
    B["vb CLI · vb mcp (stdio)"] --> C

    subgraph C["broker core (single process)"]
        C1["policy.py<br/>allowlist · default deny · agent_only · BLOCKED_TYPES"]
        C2["broker.py<br/>pre-check + post-check · the only plaintext path"]
        C3["inject/runner.py<br/>child env injection"]
        C4["inject/scrub.py<br/>four-variant scrubbing"]
        C5["audit.py<br/>JSONL · burst detection · webhook"]
        C1 --> C2 --> C3 --> C4
        C2 --> C5
    end

    C3 --> D["child process<br/>secret lives in env only"]
    D -->|stdout / stderr| C4
    C4 -->|***REDACTED***| A

    C2 --> E["providers/<br/>mock | vaultwarden_bw"]
    E --> F["Vaultwarden / Bitwarden<br/>keep it on a private network"]
```

`alias → policy pre-check → provider fetch → policy post-check → child env → four-variant scrub → audit`.

**Exactly one method returns plaintext** (`Broker.reveal()`), and only the injector calls it.

---

## Security model

**Protected against**

| Threat | Control |
|---|---|
| Credential pasted into the prompt / history | No tool and no command ever returns a value |
| Credential printed to stdout, stderr or a CI log | Child output is scrubbed for raw, URL-encoded, Base64 and JSON-escaped variants |
| Model exporting an SSH key | `agent_only` and `ssh/*` aliases are refused in the pre-check; item type 5 is refused again in the post-check |
| Allowlist pointing at a card / identity item | `BLOCKED_TYPES = {3, 4}` is hard-coded; config can only add types, never remove them |
| Alias guessing / runaway loops | Default deny + JSONL audit + 15-minute burst threshold + optional webhook with a cooldown |
| "Who read what, when?" | `vb audit-summary` aggregates actions, results, deny reasons, callers |

**Not protected against**

- A root-compromised host (anyone who can dump the broker's memory wins).
- A replaced `bw` binary — the broker trusts what it returns.
- A child process transforming the value in a way the scrubber does not model (double Base64, hashing, encryption).
- Secrets shorter than 8 characters — they cannot be scrubbed safely, so the broker refuses them (`secret_too_short_to_scrub`).
- `--env-file` materialises the substituted values in a 0600 temp file that is deleted when the child exits; use `--env` if you want pure in-memory injection.

See [docs/threat-model.md](docs/threat-model.md).

---

## Quick start

```bash
bw config server https://vault.example.com
bw login
export BW_SESSION="REPLACE_WITH_BW_SESSION"
bw sync

mkdir -p ~/my-agent && cd ~/my-agent
vb init                      # writes config.json + allowlist.json (mode 600)
```

Set `"provider": "vaultwarden_bw"` in `config.json`, add one entry per alias to `allowlist.json`
(`item_id` is the vault item id), then:

```bash
vb status
vb run --env T=api/demo-token -- my-cli --token "$T"
```

---

## Usage

```bash
vb run --env T=api/demo-token -- my-cli --token "$T"
vb run --env T=api/demo-token#token -- curl -H "Authorization: Bearer $T" https://api.example.com/ping
vb run --env-file app.env.tpl -- my-cli
vb run --batch --env T=api/demo-token -- my-cli
vb mcp                        # MCP over stdio
vb list --json ; vb search demo ; vb audit-summary --hours 24
```

`app.env.tpl`:

```
API_TOKEN=vault://api/demo-token
DB_PASSWORD="vault://db/demo-readonly#password"
LOG_LEVEL=info
```

The child's exit code is preserved; a policy denial returns `2`.

### MCP tool surface (all zero-plaintext)

`vault_status`, `vault_list`, `vault_search`, `vault_run`, `vault_audit_summary`.
There is **no** `get_plaintext`, `reveal` or `export` tool — and
[tests/test_mcp.py](tests/test_mcp.py) asserts that, so nobody can add one back silently.

---

## Comparison

> Based on each project's public README as of 2026-12; it may be outdated — check their docs.

| Project | Default model | Difference |
|---|---|---|
| `warden-mcp` | MCP server that reads Bitwarden items on demand | Value visibility relies on client discipline; here "the caller cannot see plaintext" is a code-level constraint plus output scrubbing and audit |
| `metodex-tech/vaultwarden-mcp` | Same | Same |
| `Infisical/agent-vault` | Credential broker on the Infisical platform | Needs the whole platform; this is a single package, stdlib only, on top of an existing Vaultwarden |
| `cyberark/secretless-broker` | Kubernetes service-to-database connections | Different problem: it keeps the *service* from holding a password; this keeps the *model* from holding one |

---

## Roadmap

- **v0.1** — CLI + MCP stdio (5 zero-plaintext tools), four-variant scrubbing, default-deny policy, JSONL audit + burst alerting, 30s mock demo, adversarial tests, CI (Python 3.10–3.12 + full-history gitleaks + privacy gate).
- **v0.2** — in-memory SSH agent (sign without exporting), zero-exposure write paths (generate password / generate SSH key / rotate).
- **v0.3** — browser-fill / desktop-fill adapter interfaces, write-only encrypted drop box.

## Security disclosure

Personal project, **no third-party security audit**. Report vulnerabilities privately — see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 ksoulness
