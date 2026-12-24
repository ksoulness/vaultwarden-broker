"""``vb`` - the vaultwarden-broker command line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .broker import Broker
from .config import ConfigError, load_config
from .demo import run_demo
from .inject.runner import InjectionError
from .mcp_server import serve
from .policy import PolicyDenied
from .providers.base import ProviderError

EXIT_OK = 0
EXIT_DENIED = 2
EXIT_CONFIG = 3
EXIT_PROVIDER = 4

INIT_CONFIG: dict[str, Any] = {
    "provider": "mock",
    "allowlist": "allowlist.json",
    "audit_log": "state/audit.jsonl",
    "policy": {"blocked_folder_ids": [], "blocked_types": []},
    "audit": {
        "burst_threshold": 20,
        "burst_window_minutes": 15,
        "webhook_url": None,
        "webhook_cooldown_seconds": 900,
    },
    "vaultwarden": {"bw_path": "bw", "sync_ttl_seconds": 30, "organization_id": None},
    "run": {"timeout_seconds": 60},
}

INIT_ALLOWLIST: dict[str, Any] = {
    "version": 1,
    "_comment": (
        "Default deny. Add one entry per alias you are willing to broker. "
        "Keep agent_only=true for anything whose plaintext must never leave the "
        "broker (SSH keys, root credentials)."
    ),
    "entries": [],
    "_example_entry": {
        "alias": "api/my-service-token",
        "item_id": "REPLACE_WITH_VAULT_ITEM_ID",
        "tier": "read",
        "agent_only": False,
        "allowed_fields": ["password"],
        "rotate_days": 90,
        "expires_at": None,
        "note": "what this credential is for",
    },
}


def _out(args: argparse.Namespace, payload: Any, human: str) -> int:
    if getattr(args, "json", False):
        print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True, default=str))
    else:
        print(human)
    return EXIT_OK


def _open_broker(args: argparse.Namespace) -> Broker:
    config = load_config(getattr(args, "config", None), provider=getattr(args, "provider", None))
    for warning in config.warnings:
        print(f"vb: warning: {warning}", file=sys.stderr)
    return Broker.from_config(config)


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    try:
        os.chmod(path, 0o600)
    except OSError:  # pragma: no cover - Windows best effort
        pass


def _cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.dir).expanduser().resolve()
    target.mkdir(parents=True, exist_ok=True)
    config_path = target / "config.json"
    allowlist_path = target / "allowlist.json"

    config_doc = dict(INIT_CONFIG)
    config_doc["provider"] = args.provider or "mock"

    created: list[str] = []
    for path, doc in ((config_path, config_doc), (allowlist_path, INIT_ALLOWLIST)):
        if path.exists() and not args.force:
            print(f"vb: kept existing {path}", file=sys.stderr)
            continue
        _write_private(path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
        created.append(str(path))

    print("vaultwarden-broker initialised in " + str(target))
    for path in created:
        print("  wrote " + path + "  (mode 600)")
    print("")
    print("next steps:")
    print("  1. edit allowlist.json: one entry per alias, item_id = the vault item id")
    print("  2. export BW_SESSION=REPLACE_WITH_BW_SESSION  (only for provider vaultwarden_bw)")
    print("  3. vb status            # provider + policy self-check, no secrets")
    print("  4. vb run --env T=api/my-service-token -- my-cli --token \"$T\"")
    return EXIT_OK


def _cmd_status(args: argparse.Namespace) -> int:
    broker = _open_broker(args)
    info = broker.status()
    lines = [
        f"vaultwarden-broker {info['version']}",
        f"provider         : {info['provider'].get('provider', info['config']['provider'])}",
        f"config           : {info['config']['config_source']}",
        f"allowlist        : {info['allowlist']['path']} ({info['allowlist']['entries']} entries)",
        f"audit log        : {info['audit']['path']} ({info['audit']['records_24h']} records in 24h)",
        f"blocked types    : {info['blocked_types']}",
        f"blocked folders  : {info['blocked_folder_ids']}",
        f"burst threshold  : {info['config']['burst_threshold']} denials / "
        f"{info['config']['burst_window_minutes']} min",
        f"webhook alerting : {info['config']['webhook_alerting']}",
        f"provider status  : {json.dumps(info['provider'], ensure_ascii=False, sort_keys=True)}",
    ]
    for warning in info["allowlist"]["warnings"]:
        lines.append(f"warning          : {warning}")
    return _out(args, info, "\n".join(lines))


def _cmd_list(args: argparse.Namespace) -> int:
    broker = _open_broker(args)
    rows = broker.list_aliases(tier=args.tier)
    if args.json:
        print(json.dumps({"count": len(rows), "aliases": rows}, ensure_ascii=False, indent=2))
        return EXIT_OK
    if not rows:
        print("no aliases in the allowlist (default deny)")
        return EXIT_OK
    header = f"{'alias':<32} {'tier':<8} {'agent_only':<11} {'type':<5} {'name'}"
    print(header)
    print("-" * len(header))
    for row in rows:
        item = row.get("item") or {}
        print(
            f"{row['alias']:<32} {str(row.get('tier', '')):<8} "
            f"{str(bool(row.get('agent_only'))):<11} {str(item.get('type', '-')):<5} "
            f"{item.get('name', '-')}"
        )
    return EXIT_OK


def _cmd_search(args: argparse.Namespace) -> int:
    broker = _open_broker(args)
    rows = broker.search(args.query)
    if args.json:
        print(json.dumps({"query": args.query, "count": len(rows), "results": rows}, ensure_ascii=False, indent=2))
        return EXIT_OK
    if not rows:
        print(f"no allow-listed alias matches {args.query!r}")
        return EXIT_OK
    for row in rows:
        item = row.get("item") or {}
        print(f"{row['alias']:<32} tier={row.get('tier', '')} type={item.get('type', '-')} name={item.get('name', '-')}")
    return EXIT_OK


def _cmd_run(args: argparse.Namespace) -> int:
    argv = list(args.argv or [])
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        print("vb: no command given (use: vb run --env VAR=alias -- <cmd>)", file=sys.stderr)
        return EXIT_CONFIG

    broker = _open_broker(args)
    try:
        result = broker.run(
            argv,
            env_specs=args.env or [],
            env_file=args.env_file,
            batch=bool(args.batch),
            caller="cli",
            cwd=args.cwd,
            timeout=args.timeout,
        )
    except PolicyDenied as exc:
        print(f"vb: denied: alias '{exc.alias}' -> {exc.reason}: {exc}", file=sys.stderr)
        return EXIT_DENIED
    except ProviderError as exc:
        print(f"vb: provider error: {exc}", file=sys.stderr)
        return EXIT_PROVIDER
    except InjectionError as exc:
        print(f"vb: {exc}", file=sys.stderr)
        return EXIT_CONFIG

    if args.json:
        print(json.dumps(result.public_dict(), ensure_ascii=False, indent=2))
    else:
        if result.stdout:
            sys.stdout.write(result.stdout)
        if result.stderr:
            sys.stderr.write(result.stderr)
    return int(result.exit_code)


def _cmd_audit_summary(args: argparse.Namespace) -> int:
    broker = _open_broker(args)
    summary = broker.audit_summary(hours=float(args.hours))
    lines = [
        f"window           : last {args.hours}h",
        f"total            : {summary['total']}",
        f"ok               : {summary['ok']}",
        f"deny             : {summary['deny']}",
        f"error            : {summary['error']}",
        f"by action        : {json.dumps(summary['by_action'], sort_keys=True)}",
        f"by reason        : {json.dumps(summary['by_reason'], sort_keys=True)}",
        f"burst detected   : {summary['burst_detected']} "
        f"({summary['burst_hits']} denials in the last {summary['burst_window_minutes']} min, "
        f"threshold {summary['burst_threshold']})",
    ]
    for row in summary["top_aliases"]:
        lines.append(f"top alias        : {row['alias']} x{row['count']}")
    return _out(args, summary, "\n".join(lines))


def _cmd_mcp(args: argparse.Namespace) -> int:
    broker = _open_broker(args)
    return serve(broker)


def _cmd_demo(args: argparse.Namespace) -> int:
    return run_demo()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vb",
        description="vaultwarden-broker: a zero-plaintext secret broker for AI agents",
    )
    parser.add_argument("--version", action="version", version=f"vaultwarden-broker {__version__}")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", metavar="PATH", help="config.json (default: $VAULTBROKER_CONFIG, then ./config.json)")
    common.add_argument("--provider", choices=["mock", "vaultwarden_bw"], help="override the provider")
    common.add_argument("--json", action="store_true", help="machine-readable output")

    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create config.json + allowlist.json skeleton (mode 600)")
    init.add_argument("dir", nargs="?", default=".")
    init.add_argument("--force", action="store_true", help="overwrite existing files")
    init.add_argument("--provider", choices=["mock", "vaultwarden_bw"], default="mock", help="provider to write")
    init.set_defaults(func=_cmd_init, json=False, config=None)

    status = sub.add_parser("status", parents=[common], help="provider + policy self-check")
    status.set_defaults(func=_cmd_status)

    listing = sub.add_parser("list", parents=[common], help="list allow-listed aliases (no values)")
    listing.add_argument("--tier", help="only this tier")
    listing.set_defaults(func=_cmd_list)

    search = sub.add_parser("search", parents=[common], help="search allow-listed aliases")
    search.add_argument("query")
    search.set_defaults(func=_cmd_search)

    run = sub.add_parser("run", parents=[common], help="run a command with secrets injected")
    run.add_argument("--env", action="append", default=[], metavar="VAR=alias[:field]",
                     help="inject alias into VAR (repeatable)")
    run.add_argument("--env-file", dest="env_file", metavar="PATH",
                     help="env template with vault://alias[#field] placeholders")
    run.add_argument("--batch", action="store_true", help="cache resolutions (one fetch per alias per process)")
    run.add_argument("--timeout", type=int, default=None, help="child timeout in seconds")
    run.add_argument("--cwd", default=None, help="working directory for the child")
    run.add_argument("argv", nargs=argparse.REMAINDER, help="-- <command> [args...]")
    run.set_defaults(func=_cmd_run)

    mcp = sub.add_parser("mcp", parents=[common], help="serve MCP over stdio")
    mcp.set_defaults(func=_cmd_mcp)

    audit = sub.add_parser("audit-summary", parents=[common], help="aggregate the audit log")
    audit.add_argument("--hours", type=float, default=24.0)
    audit.set_defaults(func=_cmd_audit_summary)

    demo = sub.add_parser("demo", help="30 second zero-config mock demo")
    demo.set_defaults(func=_cmd_demo, json=False, config=None, provider=None)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ConfigError as exc:
        print(f"vb: config error: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    except ProviderError as exc:
        print(f"vb: provider error: {exc}", file=sys.stderr)
        return EXIT_PROVIDER
    except PolicyDenied as exc:
        print(f"vb: denied: {exc.reason}", file=sys.stderr)
        return EXIT_DENIED
    except KeyboardInterrupt:  # pragma: no cover
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
