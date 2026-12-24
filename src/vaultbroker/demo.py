"""The 30 second, zero-configuration mock demo (``vb demo``).

It shows the whole point in five steps: the caller only ever holds an alias,
the child process really does receive the value, everything it prints comes
back scrubbed, the dangerous aliases are refused, and the audit log recorded
it all without a single secret.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import TextIO

from .broker import Broker
from .config import load_config
from .policy import PolicyDenied

DEMO_CONFIG = {
    "provider": "mock",
    "allowlist": "allowlist.json",
    "audit_log": "state/audit.jsonl",
    "policy": {"blocked_folder_ids": ["blocked-folder"]},
    "audit": {"burst_threshold": 20, "burst_window_minutes": 15},
}

CHILD_SCRIPT = r"""
import base64, hashlib, json, os, urllib.parse
v = os.environ["T"]
print("child received", len(v), "chars")
print("sha256", hashlib.sha256(v.encode()).hexdigest()[:16])
print("leak attempt 1 (raw)      :", v)
print("leak attempt 2 (base64)   :", base64.b64encode(v.encode()).decode())
print("leak attempt 3 (url)      :", urllib.parse.quote(v, safe=""))
print("leak attempt 4 (json)     :", json.dumps(v))
print("leak attempt 5 (stderr)   :", v, file=sys.stderr)
"""

RULES = "-" * 66


def run_demo(out: TextIO | None = None) -> int:
    out = out or sys.stdout

    def say(text: str = "") -> None:
        out.write(text + "\n")
        out.flush()

    with tempfile.TemporaryDirectory(prefix="vaultbroker-demo-") as tmp:
        workdir = Path(tmp)
        (workdir / "config.json").write_text(json.dumps(DEMO_CONFIG, indent=2), encoding="utf-8")

        say(RULES)
        say("vaultwarden-broker - zero-plaintext secret broker, 30 second demo")
        say(RULES)
        say("")
        say("A throw-away mock vault is created in a temp dir; no config needed.")
        say("")

        config = load_config(workdir / "config.json")
        broker = Broker.from_config(config)
        try:
            say("[1/5] What the caller sees: aliases only")
            for row in broker.list_aliases():
                flags = []
                if row.get("agent_only"):
                    flags.append("agent_only")
                if row.get("tier"):
                    flags.append(f"tier={row['tier']}")
                say(f"      {row['alias']:<24} {' '.join(flags)}")
            say("")

            say("[2/5] The child process really gets the secret")
            script = workdir / "child.py"
            script.write_text("import sys\n" + CHILD_SCRIPT, encoding="utf-8")
            result = broker.run(
                [sys.executable, str(script)],
                env_specs=["T=api/demo-token"],
                caller="demo",
            )
            say("      $ vb run --env T=api/demo-token -- python child.py")
            for line in result.stdout.rstrip().splitlines():
                say("      " + line)
            for line in result.stderr.rstrip().splitlines():
                say("      [stderr] " + line)
            say("")
            say(f"      child exit code: {result.exit_code}, redactions: {result.redactions}")
            say("")

            say("[3/5] Dangerous aliases are refused in code")
            for alias in ("ssh/demo-host", "card/demo-visa", "blocked/demo-secret", "no/such-alias"):
                try:
                    broker.reveal(alias, caller="demo")
                    say(f"      {alias:<22} UNEXPECTEDLY ALLOWED")
                except PolicyDenied as exc:
                    say(f"      {alias:<22} denied -> {exc.reason}")
            say("")

            say("[4/5] Audit trail: metadata only, never a value")
            summary = broker.audit_summary(hours=24)
            say(f"      total={summary['total']} ok={summary['ok']} deny={summary['deny']} "
                f"error={summary['error']}")
            for reason, count in sorted(summary["by_reason"].items()):
                say(f"      reason {reason}: {count}")
            say("")

            say("[5/5] Audit log on disk (one JSON line per action)")
            log_path = config.audit_log_path
            if log_path.is_file():
                for line in log_path.read_text(encoding="utf-8").splitlines()[:3]:
                    say("      " + line)
            say("")
            say("Done. The model saw aliases, lengths and hashes - never a value.")
            say("Next: `vb init` in your own project, then point it at Vaultwarden.")
            say(RULES)
            return 0
        finally:
            broker.close()
