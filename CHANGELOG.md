# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-24

First public release: the zero-plaintext MVP.

### Added

- `vb` CLI: `init`, `status`, `list`, `search`, `run`, `mcp`, `audit-summary`, `demo`.
- `vb run`: secret injection into a child process through `--env VAR=alias[:field]` and
  `--env-file app.env.tpl` (`vault://alias[#field]` placeholders), `--batch` caching,
  preserved exit codes, `BW_SESSION` stripped from the child environment.
- Four-variant output scrubbing: raw, URL-encoded (`quote` / `quote_plus`), Base64
  (standard + URL-safe, padded and unpadded) and JSON-escaped, all replaced with `***REDACTED***`.
- Policy engine: default deny, `agent_only`, `ssh/*` refusal, `expires_at`, `allowed_fields`,
  `rotate_days` bookkeeping, hard-coded `BLOCKED_TYPES = {3, 4}`, `blocked_folder_ids`, and an
  independent post-check on what the provider actually returned (types 3 / 4 / 5).
- `Broker.reveal()` as the single plaintext path; a secret shorter than 8 characters is refused
  (`secret_too_short_to_scrub`).
- Auditing: append-only JSONL (metadata only), `vb audit-summary`, 15-minute burst detection,
  optional generic webhook alert with a cooldown.
- Providers: built-in `mock` vault (zero config, secrets generated at runtime) and
  `vaultwarden_bw` (official `bw` CLI adapter, `BW_SESSION` from the environment, TTL-limited
  `bw sync`, account identifiers stripped from `status`).
- `vb mcp`: zero-dependency JSON-RPC 2.0 stdio server exposing five zero-plaintext tools
  (`vault_status`, `vault_list`, `vault_search`, `vault_run`, `vault_audit_summary`).
- 30 second mock demo (`vb demo`, `examples/demo-30s.sh`, `examples/demo-30s.ps1`),
  `docker/Dockerfile` + `docker/compose.demo.yml`.
- Adversarial test-suite (`unittest`, no external test dependency): policy, scrubber, runner,
  live MCP stdio subprocess, and end-to-end no-plaintext-leak assertions.
- CI: Python 3.10–3.12 matrix, `vb demo` / `vb mcp` smoke tests, full-history `gitleaks`,
  and a generic privacy regex gate (`tools/privacy_gate.py`).

### Not included (roadmap)

- In-memory SSH agent: `agent_only` aliases are refused in v0.1, signing lands in v0.2.
- Zero-exposure write paths (generate / rotate) — v0.2.
- Browser-fill / desktop-fill adapters — v0.3.

[0.1.0]: https://github.com/ksoulness/vaultwarden-broker/releases/tag/v0.1.0
