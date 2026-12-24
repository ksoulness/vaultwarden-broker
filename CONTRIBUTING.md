# Contributing

Thanks for taking a look. This project is small on purpose — the whole broker core is meant to
stay readable in one sitting.

## Ground rules

1. **No new runtime dependencies.** The broker is pure Python 3.10+ standard library.
   `pyproject.toml` has `dependencies = []` and it should stay that way.
2. **No tool or command may return a plaintext secret.** If a change adds one, it will not be merged.
   `tests/test_mcp.py` asserts the tool surface.
3. **Default deny.** New policy behaviour must fail closed.
4. **Never commit a credential, a real domain, an internal IP, a personal path or a screenshot with
   real data.** Use `vault.example.com`, `100.x.y.z`, `api/demo-token`, `REPLACE_WITH_...`.
5. Tests must not embed literal secrets — generate them at runtime with `secrets` (see
   `tests/_support.py`).

## Development

```bash
git clone https://github.com/ksoulness/vaultwarden-broker
cd vaultwarden-broker
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\Activate.ps1
pip install -e .
python -m unittest discover -s tests -v
vb demo
python tools/privacy_gate.py --repo .
```

## What CI checks

- `python -m unittest discover -s tests -v` on Python 3.10 / 3.11 / 3.12
- `vb demo` and a `vb mcp` stdio smoke test
- `gitleaks` over the **full** git history (`fetch-depth: 0`)
- `tools/privacy_gate.py` over the worktree and the full history

## Adding an adversarial test

A leak test is worth more than a feature. The pattern used across `tests/`:

1. generate a throw-away secret at runtime;
2. drive the surface under test (CLI / MCP / exception / audit log);
3. assert the secret — **and its URL, Base64 and JSON variants** — appears nowhere in the output.

## Commit messages

Plain sentences, no secrets, no personal hostnames.

## License

By contributing you agree your work is licensed under the MIT License.
