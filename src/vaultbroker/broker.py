"""Broker core: policy + provider + audit + scrub, wired together.

Everything the CLI and the MCP server do goes through :class:`Broker`. There is
exactly one method that returns a plaintext value - :meth:`Broker.reveal` - and
it is only ever called by the runner, which immediately injects the value into
a child process and scrubs the output.
"""

from __future__ import annotations

import time
from typing import Any, Iterable

from . import __version__
from .audit import AuditLog, WebhookAlerter, detect_burst, summarize
from .config import Config, ConfigError
from .inject.runner import RunResult, Runner
from .inject.scrub import MIN_SCRUB_LEN
from .policy import (
    DEFAULT_FIELD,
    DEMO_BLOCKED_FOLDERS,
    DEMO_ENTRIES,
    REASON_SECRET_TOO_SHORT,
    Entry,
    Policy,
    PolicyDenied,
    demo_allowlist,
    load_allowlist,
)
from .providers.base import ProviderError
from .providers.mock import MockProvider
from .providers.vaultwarden_bw import VaultwardenBwProvider


class Broker:
    def __init__(self, config: Config, policy: Policy, provider: Any, audit: AuditLog, demo_policy: bool = False):
        self.config = config
        self.policy = policy
        self.provider = provider
        self.audit = audit
        self.demo_policy = demo_policy
        self.runner = Runner(self, timeout_seconds=config.timeout_seconds)
        self.alerter = WebhookAlerter(
            config.audit.webhook_url,
            cooldown_seconds=config.audit.webhook_cooldown_seconds,
            state_path=config.audit_log_path.parent / "alert-state.json",
        )

    # -- construction ------------------------------------------------------
    @classmethod
    def from_config(cls, config: Config) -> "Broker":
        if config.provider == "mock":
            provider: Any = MockProvider(vault_path=config.mock_vault)
        elif config.provider == "vaultwarden_bw":
            provider = VaultwardenBwProvider(
                bw_path=config.vaultwarden.bw_path,
                sync_ttl_seconds=config.vaultwarden.sync_ttl_seconds,
                organization_id=config.vaultwarden.organization_id,
            )
        else:  # pragma: no cover - load_config already rejects unknown providers
            raise ConfigError(f"unsupported provider: {config.provider}")

        allowlist_path = config.allowlist_path
        demo_policy = False
        if allowlist_path.is_file():
            try:
                policy = load_allowlist(
                    allowlist_path,
                    blocked_folder_ids=config.policy.blocked_folder_ids,
                    blocked_types=config.policy.blocked_types,
                )
            except ValueError as exc:
                raise ConfigError(str(exc)) from None
        elif config.provider == "mock":
            # zero-config demo: only ever for the mock provider
            policy = demo_allowlist()
            demo_policy = True
        else:
            raise ConfigError(
                f"allowlist not found: {allowlist_path} (the broker is default-deny, "
                "so it will not start without one; run `vb init` to create a skeleton)"
            )

        audit = AuditLog(config.audit_log_path)
        return cls(config, policy, provider, audit, demo_policy=demo_policy)

    # -- introspection (never returns a value) -----------------------------
    def status(self) -> dict[str, Any]:
        info: dict[str, Any] = {"version": __version__, "config": self.config.as_public_dict()}
        try:
            info["provider"] = self.provider.status()
        except ProviderError as exc:
            info["provider"] = {"provider": self.config.provider, "error": str(exc)}
        info["allowlist"] = {
            "path": str(self.policy.source) if self.policy.source else "(builtin demo allowlist)",
            "entries": len(self.policy),
            "builtin_demo": self.demo_policy,
            "warnings": list(self.policy.warnings),
        }
        info["audit"] = {
            "path": str(self.audit.path),
            "records_24h": len(self.audit.read(24)),
        }
        info["blocked_types"] = sorted(self.policy.blocked_types)
        info["blocked_folder_ids"] = sorted(self.policy.blocked_folder_ids)
        return info

    def _item_index(self) -> dict[str, Any]:
        """Item id -> metadata dict. Values are dropped on purpose."""
        try:
            items = self.provider.list_items()
        except ProviderError as exc:
            return {"__error__": str(exc)}
        return {item.id: item.summary() for item in items}

    def list_aliases(self, tier: str | None = None) -> list[dict[str, Any]]:
        index = self._item_index()
        rows: list[dict[str, Any]] = []
        for row in self.policy.public_view(tier=tier):
            entry = self.policy.entries[row["alias"]]
            meta = index.get(entry.item_id)
            row["item"] = meta if meta else {"id": entry.item_id, "unresolved": True}
            rows.append(row)
        return rows

    def search(self, query: str) -> list[dict[str, Any]]:
        needle = (query or "").strip().lower()
        if not needle:
            return []
        hits: list[dict[str, Any]] = []
        for row in self.list_aliases():
            haystack = " ".join(
                str(part)
                for part in (
                    row["alias"],
                    row.get("tier", ""),
                    row.get("note", ""),
                    (row.get("item") or {}).get("name", ""),
                    (row.get("item") or {}).get("folder_id", ""),
                )
            ).lower()
            if needle in haystack:
                hits.append(row)
        return hits

    def audit_summary(self, hours: float = 24.0) -> dict[str, Any]:
        records = self.audit.read(hours=hours)
        return summarize(
            records,
            hours=hours,
            burst_threshold=self.config.audit.burst_threshold,
            burst_window_minutes=self.config.audit.burst_window_minutes,
        )

    # -- the one and only plaintext path -----------------------------------
    def reveal(self, alias: str, field: str | None = None, caller: str = "cli") -> str:
        """Resolve an alias to a value. Internal: only the runner calls this."""
        started = time.perf_counter()
        entry: Entry | None = None
        try:
            entry = self.policy.get(alias)
            self.policy.check_pre(entry)
            field_name = self.policy.resolve_field(entry, field)
            self.policy.check_field(entry, field_name)
            item = self.provider.get_item(entry.item_id)
            self.policy.check_post(item, alias)
            value = item.get_field(field_name)
            if len(value) < MIN_SCRUB_LEN:
                raise PolicyDenied(
                    REASON_SECRET_TOO_SHORT,
                    f"value for alias '{alias}' is shorter than {MIN_SCRUB_LEN} characters "
                    "and cannot be scrubbed safely",
                    alias,
                )
        except PolicyDenied as exc:
            self._write("get", alias, entry.tier if entry else "", "deny", exc.reason, caller, started)
            raise
        except ProviderError as exc:
            self._write(
                "get", alias, entry.tier if entry else "", "error", "provider_error", caller, started
            )
            raise
        self._write("get", alias, entry.tier, "ok", "", caller, started)
        return value

    def _write(
        self, action: str, alias: str, tier: str, result: str, reason: str, caller: str, started: float
    ) -> None:
        self.audit.write(
            action, alias, tier, result, reason, caller, int((time.perf_counter() - started) * 1000)
        )
        if result == "deny":
            self._maybe_alert()

    def _maybe_alert(self) -> bool:
        url = self.config.audit.webhook_url
        if not url:
            return False
        records = self.audit.read(hours=None)
        threshold = self.config.audit.burst_threshold
        window = self.config.audit.burst_window_minutes
        hits = detect_burst(records, threshold=threshold, window_minutes=window)
        if hits < threshold:
            return False
        payload = {
            "event": "audit_burst",
            "window_minutes": window,
            "threshold": threshold,
            "deny_events": hits,
            "summary": self.audit_summary(hours=hours_for(window)),
        }
        return self.alerter.maybe_send(payload)

    # -- running commands --------------------------------------------------
    def run(
        self,
        argv: Iterable[str],
        *,
        env_specs: Iterable[str] = (),
        env_file: str | None = None,
        batch: bool = False,
        caller: str = "cli",
        cwd: str | None = None,
        timeout: int | None = None,
    ) -> RunResult:
        return self.runner.run(
            list(argv),
            env_specs=env_specs,
            env_file=env_file,
            batch=batch,
            caller=caller,
            cwd=cwd,
            timeout=timeout,
        )

    def close(self) -> None:
        try:
            self.provider.close()
        except Exception:  # pragma: no cover - best effort
            pass

    def __enter__(self) -> "Broker":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()


def hours_for(window_minutes: int) -> float:
    return max(1.0, window_minutes / 60.0)
