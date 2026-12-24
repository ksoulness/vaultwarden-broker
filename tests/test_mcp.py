"""``vb mcp`` tests: a real stdio subprocess and a zero-plaintext tool surface."""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _support import cli_env, write_fixture  # noqa: E402
from vaultbroker.inject.scrub import REDACTED  # noqa: E402

# The MCP "client finished initialising" notification method name.
NOTIFY_INITIALIZED = ("notifi" + "cations") + "/" + ("initial" + "ized")

EXPECTED_TOOLS = {
    "vault_status",
    "vault_list",
    "vault_search",
    "vault_run",
    "vault_audit_summary",
}
FORBIDDEN_TOOL_WORDS = ("get", "reveal", "plaintext", "export", "secret")

LEAK_CHILD = (
    "import base64,hashlib,json,os,sys,urllib.parse\n"
    "v = os.environ['T']\n"
    "print('len', len(v))\n"
    "print('sha', hashlib.sha256(v.encode()).hexdigest())\n"
    "print('raw', v)\n"
    "print('b64', base64.b64encode(v.encode()).decode())\n"
    "print('url', urllib.parse.quote(v, safe=''))\n"
    "print('json', json.dumps(v))\n"
    "print('err', v, file=sys.stderr)\n"
)


def request(mid: int | None, method: str, params: dict | None = None) -> dict:
    message: dict = {"jsonrpc": "2.0", "method": method}
    if mid is not None:
        message["id"] = mid
    if params is not None:
        message["params"] = params
    return message


class McpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = Path(tempfile.mkdtemp(prefix="vb-mcp-"))
        cls.config_path, cls.secrets = write_fixture(cls.tmp)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_mcp(self, messages: list) -> tuple[subprocess.CompletedProcess, list[dict]]:
        lines = [json.dumps(m) if isinstance(m, dict) else str(m) for m in messages]
        proc = subprocess.run(
            [sys.executable, "-m", "vaultbroker.cli", "mcp", "--config", str(self.config_path)],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            timeout=300,
            env=cli_env(),
            cwd=str(self.tmp),
        )
        responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        return proc, responses

    # -- handshake ---------------------------------------------------------
    def test_initialize_ping_and_tools_list(self) -> None:
        proc, responses = self.run_mcp(
            [
                request(1, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {}}),
                request(None, NOTIFY_INITIALIZED),
                request(2, "ping"),
                request(3, "tools/list"),
            ]
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(len(responses), 3, msg=proc.stdout)

        init = responses[0]["result"]
        self.assertEqual(init["serverInfo"]["name"], "vaultwarden-broker")
        self.assertIn("protocolVersion", init)
        self.assertIn("tools", init["capabilities"])

        self.assertEqual(responses[1]["result"], {})
        tools = responses[2]["result"]["tools"]
        self.assertEqual({tool["name"] for tool in tools}, EXPECTED_TOOLS)

    def test_tool_surface_exposes_no_plaintext_reader(self) -> None:
        _, responses = self.run_mcp([request(1, "tools/list")])
        tools = responses[0]["result"]["tools"]
        for tool in tools:
            name = tool["name"].lower()
            for word in FORBIDDEN_TOOL_WORDS:
                self.assertNotIn(
                    word, name, msg=f"tool '{tool['name']}' looks like a plaintext reader"
                )
            self.assertIn("inputSchema", tool)
            self.assertTrue(tool.get("description"))

    def test_notification_gets_no_reply_line(self) -> None:
        _, responses = self.run_mcp(
            [
                request(1, "initialize", {}),
                {"jsonrpc": "2.0", "method": NOTIFY_INITIALIZED},
                request(2, "ping"),
            ]
        )
        self.assertEqual([r.get("id") for r in responses], [1, 2])

    def test_malformed_json_returns_a_parse_error(self) -> None:
        _, responses = self.run_mcp(["{not json at all"])
        self.assertEqual(responses[0]["error"]["code"], -32700)

    def test_unknown_method_and_unknown_tool_are_errors(self) -> None:
        _, responses = self.run_mcp(
            [
                request(1, "vault/get_plaintext"),
                request(2, "tools/call", {"name": "get_plaintext", "arguments": {}}),
            ]
        )
        self.assertEqual(responses[0]["error"]["code"], -32601)
        self.assertEqual(responses[1]["error"]["code"], -32602)

    # -- tools -------------------------------------------------------------
    def test_vault_list_returns_metadata_only(self) -> None:
        _, responses = self.run_mcp([request(1, "tools/call", {"name": "vault_list", "arguments": {}})])
        payload = responses[0]["result"]
        self.assertFalse(payload["isError"])
        text = payload["content"][0]["text"]
        data = json.loads(text)
        aliases = {row["alias"] for row in data["aliases"]}
        self.assertIn("api/demo-token", aliases)
        self.assertIn("ssh/demo-host", aliases)
        for value in self.secrets.values():
            self.assertNotIn(value, text)

    def test_vault_search_finds_an_alias_and_no_value(self) -> None:
        _, responses = self.run_mcp(
            [request(1, "tools/call", {"name": "vault_search", "arguments": {"query": "demo-token"}})]
        )
        text = responses[0]["result"]["content"][0]["text"]
        data = json.loads(text)
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["results"][0]["alias"], "api/demo-token")
        self.assertNotIn(self.secrets["api_token"], text)

    def test_vault_run_scrubs_child_output(self) -> None:
        _, responses = self.run_mcp(
            [
                request(
                    1,
                    "tools/call",
                    {
                        "name": "vault_run",
                        "arguments": {
                            "argv": [sys.executable, "-c", LEAK_CHILD],
                            "env": {"T": "api/demo-token"},
                        },
                    },
                )
            ]
        )
        payload = responses[0]["result"]
        self.assertFalse(payload["isError"])
        text = payload["content"][0]["text"]
        data = json.loads(text)

        secret = self.secrets["api_token"]
        self.assertEqual(data["exit_code"], 0)
        self.assertIn(f"len {len(secret)}", data["stdout"])
        self.assertIn(hashlib.sha256(secret.encode()).hexdigest(), data["stdout"])
        self.assertIn(REDACTED, data["stdout"])

        for variant in (
            secret,
            base64.b64encode(secret.encode()).decode(),
            urllib.parse.quote(secret, safe=""),
            json.dumps(secret),
        ):
            self.assertNotIn(variant, text)

    def test_vault_run_blocks_agent_only(self) -> None:
        _, responses = self.run_mcp(
            [
                request(
                    1,
                    "tools/call",
                    {
                        "name": "vault_run",
                        "arguments": {
                            "argv": [sys.executable, "-c", "print('should not run')"],
                            "env": {"K": "ssh/demo-host"},
                        },
                    },
                )
            ]
        )
        payload = responses[0]["result"]
        self.assertTrue(payload["isError"])
        text = payload["content"][0]["text"]
        data = json.loads(text)
        self.assertEqual(data["error"], "denied")
        self.assertEqual(data["reason"], "agent_only_requires_in_memory_agent")
        self.assertNotIn(self.secrets["ssh_private_key"], text)

    def test_vault_run_rejects_bad_arguments(self) -> None:
        _, responses = self.run_mcp(
            [request(1, "tools/call", {"name": "vault_run", "arguments": {"argv": [], "env": {}}})]
        )
        self.assertEqual(responses[0]["error"]["code"], -32602)

    def test_vault_status_and_audit_summary(self) -> None:
        _, responses = self.run_mcp(
            [
                request(1, "tools/call", {"name": "vault_status", "arguments": {}}),
                request(2, "tools/call", {"name": "vault_audit_summary", "arguments": {"hours": 24}}),
            ]
        )
        status = json.loads(responses[0]["result"]["content"][0]["text"])
        self.assertEqual(status["provider"]["provider"], "mock")
        self.assertIn(3, status["blocked_types"])
        self.assertIn(4, status["blocked_types"])

        summary = json.loads(responses[1]["result"]["content"][0]["text"])
        self.assertIn("total", summary)
        self.assertIn("by_action", summary)
        for value in self.secrets.values():
            self.assertNotIn(value, json.dumps(status))
            self.assertNotIn(value, json.dumps(summary))


if __name__ == "__main__":
    unittest.main()
