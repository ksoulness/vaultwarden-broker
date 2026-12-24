"""Configuration loading and validation.

Fail-closed by design: a missing, malformed or unsupported configuration is an
error and never a silent fallback to "allow everything".
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ENV_CONFIG = "VAULTBROKER_CONFIG"
DEFAULT_CONFIG_NAME = "config.json"
SUPPORTED_PROVIDERS = ("mock", "vaultwarden_bw")

# Bitwarden item types: 1 login, 2 secure note, 3 card, 4 identity, 5 ssh key.
# Types 3 and 4 are blocked at the code level and can never be re-enabled by
# configuration; a config file may only *add* more blocked types.
HARD_BLOCKED_TYPES = frozenset({3, 4})

_KNOWN_TOP_KEYS = {
    "provider",
    "allowlist",
    "audit_log",
    "mock_vault",
    "policy",
    "audit",
    "vaultwarden",
    "run",
    "description",
}


class ConfigError(RuntimeError):
    """Raised when the configuration cannot be loaded or is invalid."""


@dataclass
class PolicyConfig:
    blocked_folder_ids: tuple[str, ...] = ()
    extra_blocked_types: tuple[int, ...] = ()

    @property
    def blocked_types(self) -> frozenset[int]:
        return frozenset(set(HARD_BLOCKED_TYPES) | {int(t) for t in self.extra_blocked_types})


@dataclass
class AuditConfig:
    burst_threshold: int = 20
    burst_window_minutes: int = 15
    webhook_url: str | None = None
    webhook_cooldown_seconds: int = 900


@dataclass
class VaultwardenConfig:
    bw_path: str = "bw"
    sync_ttl_seconds: int = 30
    organization_id: str | None = None


@dataclass
class Config:
    provider: str = "mock"
    base_dir: Path = field(default_factory=lambda: Path.cwd())
    allowlist: Path | None = None
    audit_log: Path | None = None
    mock_vault: Path | None = None
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    audit: AuditConfig = field(default_factory=AuditConfig)
    vaultwarden: VaultwardenConfig = field(default_factory=VaultwardenConfig)
    timeout_seconds: int = 60
    source: Path | None = None
    demo_mode: bool = False
    warnings: list[str] = field(default_factory=list)

    # -- resolved paths (always concrete after load_config) ----------------
    @property
    def allowlist_path(self) -> Path:
        return self.allowlist or (self.base_dir / "allowlist.json")

    @property
    def audit_log_path(self) -> Path:
        return self.audit_log or (self.base_dir / "state" / "audit.jsonl")

    def as_public_dict(self) -> dict[str, Any]:
        """Non-secret summary used by ``vb status``."""
        return {
            "provider": self.provider,
            "config_source": str(self.source) if self.source else None,
            "base_dir": str(self.base_dir),
            "allowlist": str(self.allowlist_path),
            "audit_log": str(self.audit_log_path),
            "mock_vault": str(self.mock_vault) if self.mock_vault else None,
            "demo_mode": self.demo_mode,
            "blocked_types": sorted(self.policy.blocked_types),
            "blocked_folder_ids": list(self.policy.blocked_folder_ids),
            "burst_threshold": self.audit.burst_threshold,
            "burst_window_minutes": self.audit.burst_window_minutes,
            "webhook_alerting": bool(self.audit.webhook_url),
            "timeout_seconds": self.timeout_seconds,
            "warnings": list(self.warnings),
        }


def _as_path(value: Any, base: Path) -> Path:
    p = Path(str(value)).expanduser()
    if not p.is_absolute():
        p = base / p
    return Path(os.path.normpath(str(p)))


def _section(raw: dict, key: str, source: Path) -> dict:
    value = raw.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{source}: '{key}' must be a JSON object")
    return value


def _int(value: Any, name: str, source: Path, minimum: int = 0) -> int:
    try:
        out = int(value)
    except (TypeError, ValueError):
        raise ConfigError(f"{source}: '{name}' must be an integer") from None
    if out < minimum:
        raise ConfigError(f"{source}: '{name}' must be >= {minimum}")
    return out


def missing_config_message(base: Path) -> str:
    return (
        f"no {DEFAULT_CONFIG_NAME} in {base}: run `vb init` to create one, "
        "set VAULTBROKER_CONFIG to an existing config file, or pass "
        "`--provider mock` for the zero-config demo vault"
    )


def load_config(
    path: str | os.PathLike | None = None,
    *,
    provider: str | None = None,
    base_dir: str | os.PathLike | None = None,
) -> Config:
    """Load ``config.json``.

    Resolution order: explicit ``path`` -> ``$VAULTBROKER_CONFIG`` ->
    ``<base_dir>/config.json``. With no config file, only the ``mock``
    provider is allowed (it is the built-in demo vault).
    """
    base = Path(base_dir).expanduser().resolve() if base_dir else Path.cwd()
    cfg_path: Path | None = None

    if path is not None:
        cfg_path = _as_path(path, base)
        if not cfg_path.is_file():
            raise ConfigError(f"config file not found: {cfg_path}")
    else:
        env_path = os.environ.get(ENV_CONFIG, "").strip()
        if env_path:
            cfg_path = Path(env_path).expanduser()
            if not cfg_path.is_file():
                raise ConfigError(f"{ENV_CONFIG} points at a missing file: {cfg_path}")
        else:
            candidate = base / DEFAULT_CONFIG_NAME
            cfg_path = candidate if candidate.is_file() else None

    if cfg_path is None:
        if provider not in (None, "mock"):
            raise ConfigError(
                f"provider '{provider}' needs a config file; {missing_config_message(base)}"
            )
        if provider is None:
            raise ConfigError(missing_config_message(base))
        cfg = Config(provider="mock", base_dir=base, demo_mode=True)
        cfg.allowlist = base / "allowlist.json"
        cfg.audit_log = base / "state" / "audit.jsonl"
        return cfg

    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read {cfg_path}: {exc}") from None
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{cfg_path}: invalid JSON: {exc}") from None
    if not isinstance(raw, dict):
        raise ConfigError(f"{cfg_path}: top level must be a JSON object")

    cfg_base = cfg_path.parent
    warnings = [f"unknown config key ignored: {k}" for k in raw if k not in _KNOWN_TOP_KEYS]

    chosen = (provider or str(raw.get("provider") or "mock")).strip()
    if chosen not in SUPPORTED_PROVIDERS:
        raise ConfigError(
            f"{cfg_path}: unsupported provider '{chosen}' "
            f"(expected one of: {', '.join(SUPPORTED_PROVIDERS)})"
        )

    policy_raw = _section(raw, "policy", cfg_path)
    audit_raw = _section(raw, "audit", cfg_path)
    vw_raw = _section(raw, "vaultwarden", cfg_path)
    run_raw = _section(raw, "run", cfg_path)

    folders = policy_raw.get("blocked_folder_ids", [])
    if not isinstance(folders, list) or not all(isinstance(f, str) for f in folders):
        raise ConfigError(f"{cfg_path}: policy.blocked_folder_ids must be a list of strings")

    extra_types = policy_raw.get("blocked_types", [])
    if not isinstance(extra_types, list) or not all(isinstance(t, int) for t in extra_types):
        raise ConfigError(f"{cfg_path}: policy.blocked_types must be a list of integers")

    cfg = Config(
        provider=chosen,
        base_dir=cfg_base,
        allowlist=_as_path(raw.get("allowlist", "allowlist.json"), cfg_base),
        audit_log=_as_path(raw.get("audit_log", "state/audit.jsonl"), cfg_base),
        policy=PolicyConfig(
            blocked_folder_ids=tuple(folders),
            extra_blocked_types=tuple(extra_types),
        ),
        audit=AuditConfig(
            burst_threshold=_int(audit_raw.get("burst_threshold", 20), "audit.burst_threshold", cfg_path, 1),
            burst_window_minutes=_int(
                audit_raw.get("burst_window_minutes", 15), "audit.burst_window_minutes", cfg_path, 1
            ),
            webhook_url=(str(audit_raw["webhook_url"]) if audit_raw.get("webhook_url") else None),
            webhook_cooldown_seconds=_int(
                audit_raw.get("webhook_cooldown_seconds", 900),
                "audit.webhook_cooldown_seconds",
                cfg_path,
                0,
            ),
        ),
        vaultwarden=VaultwardenConfig(
            bw_path=str(vw_raw.get("bw_path", "bw")),
            sync_ttl_seconds=_int(
                vw_raw.get("sync_ttl_seconds", 30), "vaultwarden.sync_ttl_seconds", cfg_path, 0
            ),
            organization_id=(str(vw_raw["organization_id"]) if vw_raw.get("organization_id") else None),
        ),
        timeout_seconds=_int(run_raw.get("timeout_seconds", 60), "run.timeout_seconds", cfg_path, 1),
        source=cfg_path,
        warnings=warnings,
    )

    mock_vault = raw.get("mock_vault")
    if mock_vault:
        mv = _as_path(mock_vault, cfg_base)
        if not mv.is_file():
            raise ConfigError(f"{cfg_path}: mock_vault not found: {mv}")
        cfg.mock_vault = mv

    return cfg
