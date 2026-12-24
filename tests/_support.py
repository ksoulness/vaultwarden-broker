"""Shared fixtures for the test-suite (not collected by unittest discovery).

Every secret used by the tests is generated at runtime with ``secrets`` - no
literal credential is ever committed to this repository.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from vaultbroker.broker import Broker  # noqa: E402
from vaultbroker.config import load_config  # noqa: E402
from vaultbroker.policy import DEMO_ENTRIES  # noqa: E402

CONFIG: dict[str, Any] = {
    "provider": "mock",
    "allowlist": "allowlist.json",
    "audit_log": "state/audit.jsonl",
    "mock_vault": "mock-vault.json",
    "policy": {"blocked_folder_ids": ["blocked-folder"]},
    "audit": {"burst_threshold": 20, "burst_window_minutes": 15},
}

SECRET_NAMES = (
    "api_token",
    "api_second_field",
    "db_password",
    "ssh_private_key",
    "card_number",
    "identity_number",
    "blocked_secret",
)


def generate_secrets() -> dict[str, str]:
    return {name: secrets.token_urlsafe(24) for name in SECRET_NAMES}


def build_vault(values: dict[str, str]) -> dict[str, Any]:
    return {
        "version": 1,
        "folders": [
            {"id": "folder-demo", "name": "demo"},
            {"id": "blocked-folder", "name": "blocked"},
        ],
        "items": [
            {
                "id": "mock-item-0001",
                "name": "api/demo-token",
                "type": 1,
                "folder_id": "folder-demo",
                "username": "demo-api",
                "fields": {
                    "password": values["api_token"],
                    "token": values["api_second_field"],
                },
            },
            {
                "id": "mock-item-0002",
                "name": "db/demo-readonly",
                "type": 1,
                "folder_id": "folder-demo",
                "username": "demo_ro",
                "fields": {"password": values["db_password"]},
            },
            {
                "id": "mock-item-0003",
                "name": "ssh/demo-host",
                "type": 5,
                "folder_id": "folder-demo",
                "username": "demo",
                "fields": {"private_key": values["ssh_private_key"]},
            },
            {
                "id": "mock-item-0004",
                "name": "card/demo-visa",
                "type": 3,
                "folder_id": "folder-demo",
                "username": "",
                "fields": {"number": values["card_number"]},
            },
            {
                "id": "mock-item-0005",
                "name": "identity/demo-passport",
                "type": 4,
                "folder_id": "folder-demo",
                "username": "demo",
                "fields": {"passport_number": values["identity_number"]},
            },
            {
                "id": "mock-item-0006",
                "name": "blocked/demo-secret",
                "type": 1,
                "folder_id": "blocked-folder",
                "username": "demo",
                "fields": {"password": values["blocked_secret"]},
            },
        ],
    }


def write_fixture(workdir: Path, values: dict[str, str] | None = None) -> tuple[Path, dict[str, str]]:
    """Write config.json / allowlist.json / mock-vault.json into ``workdir``."""
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    values = values or generate_secrets()
    (workdir / "mock-vault.json").write_text(
        json.dumps(build_vault(values), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (workdir / "allowlist.json").write_text(
        json.dumps({"version": 1, "entries": DEMO_ENTRIES}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    config_path = workdir / "config.json"
    config_path.write_text(json.dumps(CONFIG, ensure_ascii=False, indent=2), encoding="utf-8")
    return config_path, values


def make_broker(workdir: Path, values: dict[str, str] | None = None) -> tuple[Broker, dict[str, str], Path]:
    config_path, values = write_fixture(workdir, values)
    broker = Broker.from_config(load_config(config_path))
    return broker, values, config_path


def cli_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC)
    env["PYTHONIOENCODING"] = "utf-8"
    env.pop("VAULTBROKER_CONFIG", None)
    env.pop("BW_SESSION", None)
    if extra:
        env.update(extra)
    return env
