"""Vaultwarden / Bitwarden adapter around the official ``bw`` CLI.

Design notes:

* the session comes from ``BW_SESSION`` and is passed to the child through its
  environment - never on the command line, never printed;
* ``bw sync`` is rate limited by a TTL (default 30 s);
* ``bw status`` output contains the account e-mail, so it is stripped down to
  ``locked`` / ``status`` before it can reach a caller.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from typing import Any

from .base import Item, ProviderError, SecretProvider

# Bitwarden item types
TYPE_LOGIN = 1
TYPE_SECURE_NOTE = 2
TYPE_CARD = 3
TYPE_IDENTITY = 4
TYPE_SSH_KEY = 5


class VaultwardenBwProvider(SecretProvider):
    name = "vaultwarden_bw"

    def __init__(
        self,
        bw_path: str = "bw",
        session: str | None = None,
        sync_ttl_seconds: int = 30,
        organization_id: str | None = None,
        timeout: int = 30,
    ):
        self.bw_path = bw_path
        self._session = session or os.environ.get("BW_SESSION", "")
        self.sync_ttl_seconds = int(sync_ttl_seconds)
        self.organization_id = organization_id
        self.timeout = timeout
        self._last_sync = 0.0

    # -- internals ---------------------------------------------------------
    def _require_session(self) -> str:
        if not self._session:
            raise ProviderError(
                "BW_SESSION is not set: run `bw unlock` and export BW_SESSION first"
            )
        return self._session

    def _run(self, args: list[str], stdin_text: str | None = None) -> str:
        session = self._require_session()
        env = dict(os.environ)
        env["BW_SESSION"] = session
        try:
            proc = subprocess.run(
                [self.bw_path, *args],
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                env=env,
            )
        except FileNotFoundError:
            raise ProviderError(f"bw CLI not found: {self.bw_path!r}") from None
        except subprocess.TimeoutExpired:
            raise ProviderError(f"bw {' '.join(args[:2])} timed out") from None
        except OSError as exc:
            raise ProviderError(f"cannot run bw: {exc}") from None
        if proc.returncode != 0:
            # never echo raw stderr: it can contain vault data or the session
            raise ProviderError(
                f"bw {' '.join(args[:2])} failed with exit code {proc.returncode}"
            )
        out = proc.stdout
        if session:
            out = out.replace(session, "***REDACTED***")
        return out

    def _maybe_sync(self) -> None:
        now = time.time()
        if self._last_sync and (now - self._last_sync) < self.sync_ttl_seconds:
            return
        self._run(["sync"])
        self._last_sync = now

    # -- mapping -----------------------------------------------------------
    @staticmethod
    def _to_item(raw: dict[str, Any]) -> Item:
        item_type = int(raw.get("type") or TYPE_LOGIN)
        fields: dict[str, str] = {}
        login = raw.get("login") or {}
        if login:
            if login.get("password") is not None:
                fields["password"] = str(login["password"])
            if login.get("totp"):
                fields["totp"] = str(login["totp"])
            if login.get("username"):
                fields["username"] = str(login["username"])
        if raw.get("notes"):
            fields["notes"] = str(raw["notes"])
        for custom in raw.get("fields") or []:
            name = str(custom.get("name") or "").strip()
            if name and custom.get("value") is not None:
                fields[name] = str(custom["value"])
        ssh_key = raw.get("sshKey") or {}
        if ssh_key.get("privateKey"):
            fields["private_key"] = str(ssh_key["privateKey"])
        if ssh_key.get("publicKey"):
            fields["public_key"] = str(ssh_key["publicKey"])
        return Item(
            id=str(raw.get("id") or ""),
            name=str(raw.get("name") or ""),
            type=item_type,
            folder_id=(str(raw["folderId"]) if raw.get("folderId") else None),
            fields=fields,
            username=str((login or {}).get("username") or ""),
        )

    # -- provider API ------------------------------------------------------
    def status(self) -> dict[str, Any]:
        raw = self._run(["status"])
        try:
            data = json.loads(raw or "{}")
        except json.JSONDecodeError:
            raise ProviderError("bw status returned unexpected output") from None
        state = str(data.get("status") or "unknown")
        # deliberately drops userEmail / userId / serverUrl
        return {
            "provider": self.name,
            "status": state,
            "locked": state != "unlocked",
        }

    def list_items(self) -> list[Item]:
        self._maybe_sync()
        raw = self._run(["list", "items"])
        try:
            data = json.loads(raw or "[]")
        except json.JSONDecodeError:
            raise ProviderError("bw list items returned unexpected output") from None
        if not isinstance(data, list):
            raise ProviderError("bw list items returned unexpected shape")
        return [self._to_item(entry) for entry in data if isinstance(entry, dict)]

    def get_item(self, item_id: str) -> Item:
        self._maybe_sync()
        raw = self._run(["get", "item", str(item_id)])
        try:
            data = json.loads(raw or "{}")
        except json.JSONDecodeError:
            raise ProviderError("bw get item returned unexpected output") from None
        if not isinstance(data, dict) or not data:
            raise ProviderError(f"bw returned no item for id '{item_id}'")
        return self._to_item(data)
