"""End-to-end adversarial leak assertions.

Nothing an outsider can observe - stdout, stderr, exception text, JSON output
or the audit log - may ever contain a secret value in any of its encodings.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _support import cli_env, make_broker  # noqa: E402
from vaultbroker.audit import RECORD_FIELDS  # noqa: E402
from vaultbroker.inject.scrub import REDACTED, build_variants  # noqa: E402
from vaultbroker.policy import PolicyDenied  # noqa: E402

NOISY_CHILD = (
    "import base64,json,os,sys,urllib.parse\n"
    "v = os.environ['T']\n"
    "print(v)\n"
    "print(base64.b64encode(v.encode()).decode())\n"
    "print(urllib.parse.quote(v, safe=''))\n"
    "print(json.dumps(v))\n"
    "print(v, file=sys.stderr)\n"
    "sys.stderr.write('token=' + v + '\\n')\n"
)


class LeakTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="vb-leak-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.broker, self.secrets, self.config_path = make_broker(self.tmp)
        self.variants = []
        for value in self.secrets.values():
            self.variants.extend(build_variants([value]))
        self.assertGreater(len(self.variants), 20)

    # -- helpers -----------------------------------------------------------
    def assert_clean(self, text: str, where: str = "") -> None:
        for variant in self.variants:
            self.assertNotIn(variant, text, msg=f"secret leaked ({where})")

    def cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-m", "vaultbroker.cli", *args],
            capture_output=True,
            text=True,
            timeout=300,
            env=cli_env(),
            cwd=str(self.tmp),
        )

    # -- in-process surfaces ----------------------------------------------
    def test_metadata_surfaces_never_contain_a_secret(self) -> None:
        blob = json.dumps(
            {
                "status": self.broker.status(),
                "aliases": self.broker.list_aliases(),
                "search": self.broker.search("demo"),
                "summary": self.broker.audit_summary(24),
            },
            ensure_ascii=False,
            default=str,
        )
        self.assert_clean(blob, "metadata")

    def test_exception_text_never_contains_a_secret(self) -> None:
        for alias in ("api/unknown", "ssh/demo-host", "card/demo-visa", "blocked/demo-secret"):
            with self.assertRaises(PolicyDenied) as ctx:
                self.broker.reveal(alias)
            self.assert_clean(str(ctx.exception), f"exception {alias}")
            self.assert_clean(repr(ctx.exception), f"exception repr {alias}")
            self.assert_clean(ctx.exception.reason, f"reason {alias}")

    def test_run_output_is_scrubbed_in_every_encoding(self) -> None:
        result = self.broker.run([sys.executable, "-c", NOISY_CHILD], env_specs=["T=api/demo-token"])
        self.assertEqual(result.exit_code, 0)
        self.assert_clean(result.stdout, "run stdout")
        self.assert_clean(result.stderr, "run stderr")
        self.assertIn(REDACTED, result.stdout)
        self.assertIn(REDACTED, result.stderr)
        self.assert_clean(json.dumps(result.public_dict()), "run json")

    def test_child_traceback_is_scrubbed(self) -> None:
        code = (
            "import os\n"
            "raise SystemExit('boom: ' + os.environ['T'])\n"
        )
        result = self.broker.run([sys.executable, "-c", code], env_specs=["T=api/demo-token"])
        self.assertNotEqual(result.exit_code, 0)
        self.assert_clean(result.stdout, "traceback stdout")
        self.assert_clean(result.stderr, "traceback stderr")

    def test_audit_log_holds_metadata_only(self) -> None:
        self.broker.run([sys.executable, "-c", NOISY_CHILD], env_specs=["T=api/demo-token"])
        with self.assertRaises(PolicyDenied):
            self.broker.reveal("card/demo-visa")
        self.broker.audit_summary(24)

        log_path = self.broker.audit.path
        self.assertTrue(log_path.is_file())
        raw = log_path.read_text(encoding="utf-8")
        self.assert_clean(raw, "audit log")
        for line in raw.splitlines():
            record = json.loads(line)
            self.assertTrue(
                set(record).issubset(set(RECORD_FIELDS)),
                msg=f"unexpected audit field: {sorted(set(record) - set(RECORD_FIELDS))}",
            )

    # -- CLI surfaces ------------------------------------------------------
    def test_cli_json_outputs_never_leak(self) -> None:
        config = str(self.config_path)
        for args in (
            ["status", "--json", "--config", config],
            ["list", "--json", "--config", config],
            ["search", "demo", "--json", "--config", config],
            ["audit-summary", "--json", "--config", config],
        ):
            proc = self.cli(*args)
            self.assertEqual(proc.returncode, 0, msg=f"{args}: {proc.stderr}")
            self.assert_clean(proc.stdout, " ".join(args))
            self.assert_clean(proc.stderr, " ".join(args))

    def test_cli_run_json_never_leaks(self) -> None:
        proc = self.cli(
            "run",
            "--json",
            "--config",
            str(self.config_path),
            "--env",
            "T=api/demo-token",
            "--",
            sys.executable,
            "-c",
            NOISY_CHILD,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assert_clean(proc.stdout, "cli run --json")
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["exit_code"], 0)
        self.assertIn(REDACTED, payload["stdout"])

    def test_cli_run_plain_output_never_leaks(self) -> None:
        proc = self.cli(
            "run",
            "--config",
            str(self.config_path),
            "--env",
            "T=api/demo-token",
            "--",
            sys.executable,
            "-c",
            NOISY_CHILD,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assert_clean(proc.stdout, "cli run stdout")
        self.assert_clean(proc.stderr, "cli run stderr")

    def test_cli_denied_run_returns_code_2_and_never_leaks(self) -> None:
        proc = self.cli(
            "run",
            "--config",
            str(self.config_path),
            "--env",
            "K=ssh/demo-host",
            "--",
            sys.executable,
            "-c",
            "print('nope')",
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("agent_only", proc.stderr)
        self.assert_clean(proc.stdout, "cli denied stdout")
        self.assert_clean(proc.stderr, "cli denied stderr")

    def test_cli_status_without_config_does_not_crash(self) -> None:
        proc = self.cli("status", "--provider", "mock")
        self.assertIn(proc.returncode, (0, 3))
        self.assert_clean(proc.stdout + proc.stderr, "cli status mock")


if __name__ == "__main__":
    unittest.main()
