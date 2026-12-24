# Security Policy

## Status

`vaultwarden-broker` is a **personal open-source project with no third-party security audit**.
It is a thin, auditable layer (~1.5k lines of pure standard-library Python) that is meant to
*reduce* how often a credential reaches a model context — it is not a hardened secret manager.

Read [docs/threat-model.md](docs/threat-model.md) before trusting it with anything important.

## Reporting a vulnerability

Please **do not** open a public issue for anything that could leak a secret.

1. Use GitHub's private vulnerability reporting:
   *Security* tab → *Report a vulnerability*
   (<https://github.com/ksoulness/vaultwarden-broker/security/advisories/new>).
2. Include: affected version / commit, a minimal reproduction, and what an attacker gains.
3. Please **never** paste a real credential — replace it with `REPLACE_WITH_DUMMY_VALUE` or a
   freshly generated throw-away token.

Best-effort response window: 7 days for an initial reply, 30 days for a fix or a public note.
This is a hobby project, so no SLA is offered.

## In scope

- Any way to make the broker return a secret value to the caller (CLI, MCP, JSON output, error text).
- Any path where a secret survives scrubbing in child stdout/stderr (raw, URL-encoded, Base64,
  JSON-escaped variants).
- Policy bypasses: `agent_only`, `ssh/*`, blocked item types (3 / 4 / 5), blocked folders,
  expiry, `allowed_fields`, default deny.
- Audit-log leakage (a secret written into `state/audit.jsonl`).
- Anything in the MCP tool surface that exposes a value.

## Out of scope

- A host that is already root-compromised (memory dumps), or a replaced `bw` binary.
- Transformations of the secret performed by the child that the scrubber does not model
  (double Base64, hashing, encryption) — see the threat model.
- Denial of service against your own broker process.
- Vulnerabilities in Vaultwarden / Bitwarden themselves — report those upstream.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | ✅ |
