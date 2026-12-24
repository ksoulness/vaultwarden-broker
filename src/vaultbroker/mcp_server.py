"""Zero-dependency MCP server over stdio (``vb mcp``).

Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout (the MCP stdio
transport). Supported methods: ``initialize``, ``notifications/initialized``,
``ping``, ``tools/list``, ``tools/call``.

The tool surface is deliberately tiny and contains **no tool that returns a
secret**. There is no ``get_plaintext``, no ``reveal``, no ``export``. A caller
can list, search, run a command with the secret injected, and read the audit
summary - that is all.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, TextIO

from . import __version__
from .inject.scrub import Scrubber
from .policy import PolicyDenied
from .providers.base import ProviderError

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "vaultwarden-broker"

TOOL_NAMES = (
    "vault_status",
    "vault_list",
    "vault_search",
    "vault_run",
    "vault_audit_summary",
)

_NO_SECRET_NOTE = (
    "Never returns a secret value: the caller only ever sees aliases, item "
    "metadata and scrubbed child output."
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "vault_status",
        "description": "Broker health, provider state, allowlist size and policy limits. " + _NO_SECRET_NOTE,
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "vault_list",
        "description": "List allow-listed aliases with tier / agent_only / rotation metadata. "
        + _NO_SECRET_NOTE,
        "inputSchema": {
            "type": "object",
            "properties": {
                "tier": {"type": "string", "description": "Optional tier filter, e.g. 'read'."}
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "vault_search",
        "description": "Search allow-listed aliases by alias, note, tier or item name. " + _NO_SECRET_NOTE,
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string", "description": "Case-insensitive substring."}},
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vault_run",
        "description": "Run a command with aliases injected as environment variables. The secret "
        "lives only in the child process env; stdout/stderr come back scrubbed "
        "(raw, URL, Base64 and JSON variants are replaced with ***REDACTED***).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "argv": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Command and arguments, e.g. ['sh','-c','mycli --token \"$T\"'].",
                },
                "env": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "ENV_VAR -> 'alias' or 'alias#field'. References only, never values.",
                },
                "timeout_seconds": {"type": "integer", "minimum": 1},
            },
            "required": ["argv", "env"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vault_audit_summary",
        "description": "Aggregated audit counters (actions, results, deny reasons, burst detection). "
        + _NO_SECRET_NOTE,
        "inputSchema": {
            "type": "object",
            "properties": {
                "hours": {"type": "integer", "minimum": 1, "description": "Trailing window, default 24."}
            },
            "additionalProperties": False,
        },
    },
]

assert tuple(tool["name"] for tool in TOOLS) == TOOL_NAMES


class RpcError(Exception):
    def __init__(self, code: int, message: str):
        self.code = code
        self.message = message
        super().__init__(message)


def _json_default(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)


def _tool_result(text: str, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "isError": bool(is_error),
    }


def call_tool(broker: Any, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    arguments = arguments or {}
    try:
        if name == "vault_status":
            return _tool_result(_json_default(broker.status()))

        if name == "vault_list":
            rows = broker.list_aliases(tier=arguments.get("tier"))
            return _tool_result(_json_default({"count": len(rows), "aliases": rows}))

        if name == "vault_search":
            query = str(arguments.get("query") or "")
            rows = broker.search(query)
            return _tool_result(_json_default({"query": query, "count": len(rows), "results": rows}))

        if name == "vault_run":
            argv = arguments.get("argv")
            env = arguments.get("env") or {}
            if not isinstance(argv, list) or not argv:
                raise RpcError(-32602, "vault_run requires a non-empty 'argv' array")
            if not isinstance(env, dict) or not env:
                raise RpcError(-32602, "vault_run requires a non-empty 'env' object")
            specs = [f"{key}={value}" for key, value in env.items()]
            result = broker.run(
                [str(part) for part in argv],
                env_specs=specs,
                batch=True,
                caller="mcp",
                timeout=arguments.get("timeout_seconds"),
            )
            # second scrub pass over the whole response body
            scrubber = Scrubber(result.secrets)
            return _tool_result(scrubber.scrub(_json_default(result.public_dict())))

        if name == "vault_audit_summary":
            hours = arguments.get("hours") or 24
            return _tool_result(_json_default(broker.audit_summary(hours=float(hours))))

    except PolicyDenied as exc:
        return _tool_result(
            _json_default(
                {
                    "error": "denied",
                    "reason": exc.reason,
                    "alias": exc.alias,
                    "message": str(exc),
                }
            ),
            is_error=True,
        )
    except ProviderError as exc:
        return _tool_result(
            _json_default({"error": "provider_error", "message": str(exc)}), is_error=True
        )
    except RpcError:
        raise
    except Exception as exc:  # pragma: no cover - defensive
        return _tool_result(
            _json_default({"error": exc.__class__.__name__, "message": str(exc)}), is_error=True
        )

    raise RpcError(-32602, f"unknown tool: {name}")


def handle_message(broker: Any, message: Any) -> dict[str, Any] | None:
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "invalid JSON-RPC 2.0 request"},
        }

    method = message.get("method")
    request_id = message.get("id", None)
    is_notification = "id" not in message
    params = message.get("params") or {}

    def ok(result: Any) -> dict[str, Any] | None:
        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    try:
        if method == "initialize":
            return ok(
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": __version__},
                    "instructions": (
                        "Zero-plaintext secret broker. Resolve aliases only by running "
                        "commands with vault_run; no tool ever returns a secret value."
                    ),
                }
            )
        if method in ("notifications/initialized",):
            return None
        if method == "ping":
            return ok({})
        if method == "tools/list":
            return ok({"tools": TOOLS})
        if method == "tools/call":
            name = params.get("name")
            if name not in TOOL_NAMES:
                raise RpcError(-32602, f"unknown tool: {name}")
            return ok(call_tool(broker, name, params.get("arguments") or {}))
        if method in ("resources/list", "prompts/list"):
            # advertised as unsupported: this server exposes tools only
            raise RpcError(-32601, f"method not supported: {method}")
        raise RpcError(-32601, f"method not found: {method}")
    except RpcError as exc:
        if is_notification:
            return None
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": exc.code, "message": exc.message},
        }


def serve(broker: Any, stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    debug = bool(os.environ.get("VAULTBROKER_MCP_DEBUG"))
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            response: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"parse error: {exc.msg}"},
            }
        else:
            response = handle_message(broker, message)
        if response is None:
            if debug:
                print("vaultwarden-broker mcp: (no reply)", file=sys.stderr)
            continue
        stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
        stdout.flush()
    return 0
