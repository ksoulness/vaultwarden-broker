"""``vb run`` tests.

The child really does receive the secret (it can hash and measure it) - and
nothing it prints comes back in a usable form.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _support import make_broker  # noqa: E402
from vaultbroker.inject.runner import (  # noqa: E402
    ENV_FILE_VAR,
    InjectionError,
    parse_alias_ref,
    parse_env_file,
    parse_env_spec,
)
from vaultbroker.inject.scrub import REDACTED  # noqa: E402
from vaultbroker.policy import PolicyDenied  # noqa: E402

LEAK_CHILD = (
    "import base64,hashlib,json,os,sys,urllib.parse\n"
    "v = os.environ['T']\n"
    "print('len', len(v))\n"
    "print('sha', hashlib.sha256(v.encode()).hexdigest())\n"
    "print('raw', v)\n"
    "print('b64', base64.b64encode(v.encode()).decode())\n"
    "print('url', urllib.parse.quote(v, safe=''))\n"
    "print('plus', urllib.parse.quote_plus(v, safe=''))\n"
    "print('json', json.dumps(v))\n"
    "print('err', v, file=sys.stderr)\n"
)


class RunnerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="vb-runner-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.broker, self.secrets, self.config_path = make_broker(self.tmp)
        self.secret = self.secrets["api_token"]

    def _write_child(self, body: str, name: str = "child.py") -> Path:
        path = self.tmp / name
        path.write_text(body, encoding="utf-8")
        return path


class InjectionTests(RunnerTestCase):
    def test_child_receives_the_real_secret_and_leaks_nothing(self) -> None:
        result = self.broker.run([sys.executable, "-c", LEAK_CHILD], env_specs=["T=api/demo-token"])

        self.assertEqual(result.exit_code, 0)
        self.assertIn(f"len {len(self.secret)}", result.stdout)
        self.assertIn(hashlib.sha256(self.secret.encode()).hexdigest(), result.stdout)

        variants = [
            self.secret,
            base64.b64encode(self.secret.encode()).decode(),
            urllib.parse.quote(self.secret, safe=""),
            json.dumps(self.secret),
        ]
        for variant in variants:
            self.assertNotIn(variant, result.stdout)
            self.assertNotIn(variant, result.stderr)
        self.assertIn(REDACTED, result.stdout)
        self.assertIn(REDACTED, result.stderr)
        self.assertGreaterEqual(result.redactions, 5)
        self.assertEqual(result.aliases, ["api/demo-token"])

    def test_explicit_field_selection(self) -> None:
        second = self.secrets["api_second_field"]
        result = self.broker.run(
            [sys.executable, "-c", "import os; print('len', len(os.environ['T']))"],
            env_specs=["T=api/demo-token:token"],
        )
        self.assertIn(f"len {len(second)}", result.stdout)

    def test_hash_form_field_separator(self) -> None:
        result = self.broker.run(
            [sys.executable, "-c", "import os; print('ok' if os.environ.get('T') else 'empty')"],
            env_specs=["T=api/demo-token#token"],
        )
        self.assertIn("ok", result.stdout)

    def test_unknown_alias_is_denied_and_the_child_never_starts(self) -> None:
        marker = self.tmp / "marker-unknown.txt"
        child = self._write_child(f"open(r'{marker}', 'w').write('started')\n")
        with self.assertRaises(PolicyDenied) as ctx:
            self.broker.run([sys.executable, str(child)], env_specs=["T=api/no-such-alias"])
        self.assertEqual(ctx.exception.reason, "alias_not_in_allowlist")
        self.assertFalse(marker.exists())

    def test_agent_only_is_blocked_before_the_child_starts(self) -> None:
        marker = self.tmp / "marker-agent-only.txt"
        child = self._write_child(f"open(r'{marker}', 'w').write('started')\n")
        with self.assertRaises(PolicyDenied) as ctx:
            self.broker.run([sys.executable, str(child)], env_specs=["K=ssh/demo-host"])
        self.assertEqual(ctx.exception.reason, "agent_only_requires_in_memory_agent")
        self.assertFalse(marker.exists())

    def test_blocked_item_type_is_denied(self) -> None:
        with self.assertRaises(PolicyDenied) as ctx:
            self.broker.run([sys.executable, "-c", "pass"], env_specs=["K=card/demo-visa"])
        self.assertEqual(ctx.exception.reason, "blocked_item_type")

    def test_blocked_identity_type_is_denied(self) -> None:
        with self.assertRaises(PolicyDenied) as ctx:
            self.broker.run([sys.executable, "-c", "pass"], env_specs=["K=identity/demo-passport"])
        self.assertEqual(ctx.exception.reason, "blocked_item_type")

    def test_blocked_folder_is_denied(self) -> None:
        with self.assertRaises(PolicyDenied) as ctx:
            self.broker.run([sys.executable, "-c", "pass"], env_specs=["K=blocked/demo-secret"])
        self.assertEqual(ctx.exception.reason, "blocked_folder")

    def test_exit_code_is_preserved(self) -> None:
        result = self.broker.run(
            [sys.executable, "-c", "import sys; print('bye'); sys.exit(7)"],
            env_specs=["T=api/demo-token"],
        )
        self.assertEqual(result.exit_code, 7)
        self.assertIn("bye", result.stdout)

    def test_bw_session_is_not_inherited_by_the_child(self) -> None:
        os.environ["BW_SESSION"] = "unit-test-session-must-not-leak"
        self.addCleanup(os.environ.pop, "BW_SESSION", None)
        result = self.broker.run(
            [
                sys.executable,
                "-c",
                "import os; print('present' if os.environ.get('BW_SESSION') else 'absent')",
            ],
            env_specs=["T=api/demo-token"],
        )
        self.assertIn("absent", result.stdout)

    def test_same_alias_twice_in_one_run_is_fetched_once(self) -> None:
        self.broker.run(
            [sys.executable, "-c", "import os; print(len(os.environ['A']) == len(os.environ['B']))"],
            env_specs=["A=api/demo-token", "B=api/demo-token"],
        )
        records = [r for r in self.broker.audit.read() if r["action"] == "get" and r["result"] == "ok"]
        self.assertEqual(len(records), 1)

    def test_batch_reuses_the_value_across_runs(self) -> None:
        code = "import os; print('len', len(os.environ['T']))"
        self.broker.run([sys.executable, "-c", code], env_specs=["T=db/demo-readonly"], batch=True)
        self.broker.run([sys.executable, "-c", code], env_specs=["T=db/demo-readonly"], batch=True)
        cached = [
            r
            for r in self.broker.audit.read()
            if r["action"] == "get" and r["alias"] == "db/demo-readonly" and r["result"] == "ok"
        ]
        self.assertEqual(len(cached), 1)

        self.broker.run([sys.executable, "-c", code], env_specs=["T=db/demo-readonly"])
        self.broker.run([sys.executable, "-c", code], env_specs=["T=db/demo-readonly"])
        records = [
            r
            for r in self.broker.audit.read()
            if r["action"] == "get" and r["alias"] == "db/demo-readonly" and r["result"] == "ok"
        ]
        self.assertEqual(len(records), 3)


class EnvFileTests(RunnerTestCase):
    def test_env_file_placeholders_are_injected_and_the_temp_file_is_removed(self) -> None:
        template = self.tmp / "app.env.tpl"
        template.write_text(
            "# a comment\n"
            "\n"
            "T=vault://api/demo-token\n"
            'DB="vault://db/demo-readonly#password"\n'
            "LITERAL=hello-world\n",
            encoding="utf-8",
        )
        child = self._write_child(
            "import os\n"
            "print('lenT', len(os.environ['T']))\n"
            "print('lenDB', len(os.environ['DB']))\n"
            "print('literal', os.environ['LITERAL'])\n"
            "p = os.environ['VAULTBROKER_ENV_FILE']\n"
            "print('path', p)\n"
            "print('mode', oct(os.stat(p).st_mode & 0o777))\n"
        )
        result = self.broker.run([sys.executable, str(child)], env_file=template)

        self.assertEqual(result.exit_code, 0)
        self.assertIn(f"lenT {len(self.secrets['api_token'])}", result.stdout)
        self.assertIn(f"lenDB {len(self.secrets['db_password'])}", result.stdout)
        self.assertIn("literal hello-world", result.stdout)

        # the template on disk still holds only the placeholder
        self.assertNotIn(self.secrets["api_token"], template.read_text(encoding="utf-8"))
        self.assertIn("vault://api/demo-token", template.read_text(encoding="utf-8"))

        # the 0600 materialised file is gone once the child has exited
        reported = [line.split(" ", 1)[1] for line in result.stdout.splitlines() if line.startswith("path ")][0]
        self.assertFalse(Path(reported).exists())
        if os.name == "posix":
            self.assertIn("mode 0o600", result.stdout)

    def test_env_file_and_env_flag_can_be_combined(self) -> None:
        template = self.tmp / "app.env.tpl"
        template.write_text("A=vault://api/demo-token\n", encoding="utf-8")
        result = self.broker.run(
            [sys.executable, "-c", "import os; print('len', len(os.environ['A']) + len(os.environ['B']))"],
            env_specs=["B=db/demo-readonly"],
            env_file=template,
        )
        expected = len(self.secrets["api_token"]) + len(self.secrets["db_password"])
        self.assertIn(f"len {expected}", result.stdout)

    def test_env_file_reports_the_env_file_variable(self) -> None:
        template = self.tmp / "app.env.tpl"
        template.write_text("A=vault://api/demo-token\n", encoding="utf-8")
        result = self.broker.run(
            [sys.executable, "-c", "import os; print('set' if os.environ.get('%s') else 'unset')" % ENV_FILE_VAR],
            env_file=template,
        )
        self.assertIn("set", result.stdout)


class ParseTests(unittest.TestCase):
    def test_alias_reference_forms(self) -> None:
        ref = parse_alias_ref("api/demo-token")
        self.assertEqual((ref.alias, ref.field), ("api/demo-token", None))
        ref = parse_alias_ref("api/demo-token#token")
        self.assertEqual((ref.alias, ref.field), ("api/demo-token", "token"))
        ref = parse_alias_ref("api/demo-token:token")
        self.assertEqual((ref.alias, ref.field), ("api/demo-token", "token"))

    def test_empty_reference_is_rejected(self) -> None:
        with self.assertRaises(InjectionError):
            parse_alias_ref("  ")

    def test_env_spec(self) -> None:
        name, ref = parse_env_spec("API_TOKEN=api/demo-token#token")
        self.assertEqual(name, "API_TOKEN")
        self.assertEqual(ref.alias, "api/demo-token")
        with self.assertRaises(InjectionError):
            parse_env_spec("missing_equals")
        with self.assertRaises(InjectionError):
            parse_env_spec("1BAD=api/demo-token")

    def test_env_file_parsing(self) -> None:
        entries = parse_env_file("# c\nA=vault://api/x#token\nB=plain\n\nexport C=vault://api/y\n")
        self.assertEqual([e.name for e in entries], ["A", "B", "C"])
        self.assertEqual(entries[0].ref.alias, "api/x")
        self.assertEqual(entries[0].ref.field, "token")
        self.assertIsNone(entries[1].ref)
        self.assertEqual(entries[2].ref.alias, "api/y")

    def test_env_file_bad_line_is_rejected(self) -> None:
        with self.assertRaises(InjectionError):
            parse_env_file("this-is-not-an-assignment\n")


class ShortSecretTests(unittest.TestCase):
    def test_secret_shorter_than_min_scrub_length_is_refused(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="vb-short-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        values = {
            "api_token": "abc1234",
            "api_second_field": "def5678",
            "db_password": "ghi9012",
            "ssh_private_key": "jkl3456",
            "card_number": "mno7890",
            "identity_number": "pqr1234",
            "blocked_secret": "stu5678",
        }
        broker, _, _ = make_broker(tmp, values)
        with self.assertRaises(PolicyDenied) as ctx:
            broker.reveal("api/demo-token")
        self.assertEqual(ctx.exception.reason, "secret_too_short_to_scrub")


if __name__ == "__main__":
    unittest.main()
