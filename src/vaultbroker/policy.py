"""Allowlist policy: default deny, with code-level double checks.

Two independent checks run on every resolution:

* **pre-check** - the alias exists, is not expired, is not ``agent_only``, and
  is not an ``ssh/*`` alias (plaintext SSH key export is not part of v0.1).
* **post-check** - the item the provider actually returned must not be a
  blocked type (card / identity / SSH key), must not live in a blocked folder,
  and the requested field must be on the entry's allow-list.

The post-check is the important one: an allow-list entry that points at the
wrong item is still refused, because the decision is made on what the vault
really returned.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from .config import HARD_BLOCKED_TYPES

SSH_KEY_TYPE = 5
DEFAULT_FIELD = "password"

_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@-]{0,127}$")

# --- deny reason codes (stable, safe to put in audit logs) ----------------
REASON_ALIAS_UNKNOWN = "alias_not_in_allowlist"
REASON_INVALID_ALIAS = "invalid_alias"
REASON_EXPIRED = "alias_expired"
REASON_AGENT_ONLY = "agent_only_requires_in_memory_agent"
REASON_SSH_PLAINTEXT = "ssh_plaintext_export_forbidden"
REASON_BLOCKED_TYPE = "blocked_item_type"
REASON_BLOCKED_FOLDER = "blocked_folder"
REASON_FIELD_NOT_ALLOWED = "field_not_allowed"
REASON_EMPTY_ALLOWLIST = "allowlist_empty"
REASON_SECRET_TOO_SHORT = "secret_too_short_to_scrub"


class PolicyDenied(Exception):
    """A resolution was refused by policy. ``str(exc)`` never contains a secret."""

    def __init__(self, reason: str, message: str = "", alias: str = ""):
        self.reason = reason
        self.alias = alias
        super().__init__(message or reason)


@dataclass(frozen=True)
class Entry:
    alias: str
    item_id: str
    tier: str = "read"
    agent_only: bool = False
    allowed_fields: tuple[str, ...] | None = None
    rotate_days: int | None = None
    expires_at: str | None = None
    last_rotated: str | None = None
    note: str = ""

    def public_view(self) -> dict[str, Any]:
        return {
            "alias": self.alias,
            "tier": self.tier,
            "agent_only": self.agent_only,
            "allowed_fields": list(self.allowed_fields) if self.allowed_fields else None,
            "rotate_days": self.rotate_days,
            "expires_at": self.expires_at,
            "last_rotated": self.last_rotated,
            "note": self.note,
        }


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        if len(text) == 10 and text[4] == "-" and text[7] == "-":
            # date only -> valid until the end of that day (UTC)
            d = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            return d + timedelta(days=1)
        return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        raise ValueError(f"invalid timestamp: {value!r}") from None


@dataclass
class Policy:
    entries: dict[str, Entry]
    blocked_folder_ids: frozenset[str] = frozenset()
    blocked_types: frozenset[int] = HARD_BLOCKED_TYPES
    source: Path | None = None
    warnings: list[str] = field(default_factory=list)

    # -- construction ------------------------------------------------------
    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any],
        *,
        blocked_folder_ids: Iterable[str] = (),
        blocked_types: Iterable[int] = HARD_BLOCKED_TYPES,
        source: Path | None = None,
    ) -> "Policy":
        if not isinstance(data, dict):
            raise ValueError("allowlist must be a JSON object")

        raw_entries = data.get("entries", [])
        normalized: list[tuple[str, dict]] = []
        if isinstance(raw_entries, dict):
            for alias, body in raw_entries.items():
                if not isinstance(body, dict):
                    raise ValueError(f"allowlist entry for '{alias}' must be an object")
                normalized.append((alias, {"alias": alias, **body}))
        elif isinstance(raw_entries, list):
            for body in raw_entries:
                if not isinstance(body, dict):
                    raise ValueError("each allowlist entry must be an object")
                if not body.get("alias"):
                    raise ValueError("allowlist entry is missing 'alias'")
                normalized.append((str(body["alias"]), body))
        else:
            raise ValueError("allowlist 'entries' must be a list or an object")

        entries: dict[str, Entry] = {}
        warnings: list[str] = []
        for alias, body in normalized:
            if alias in entries:
                raise ValueError(f"duplicate alias in allowlist: {alias}")
            item_id = body.get("item_id") or body.get("item")
            if not item_id:
                raise ValueError(f"allowlist entry '{alias}' is missing 'item_id'")
            if not _ALIAS_RE.match(alias):
                raise ValueError(f"allowlist entry has an invalid alias: {alias!r}")
            allowed_fields = body.get("allowed_fields")
            if allowed_fields is not None:
                if not isinstance(allowed_fields, list) or not all(
                    isinstance(f, str) for f in allowed_fields
                ):
                    raise ValueError(f"'{alias}': allowed_fields must be a list of strings")
                allowed_fields = tuple(allowed_fields)
            try:
                expires = _parse_ts(body.get("expires_at"))
                rotated = _parse_ts(body.get("last_rotated"))
            except ValueError as exc:
                raise ValueError(f"'{alias}': {exc}") from None
            if expires is not None and expires < datetime.now(timezone.utc):
                warnings.append(f"allowlist entry '{alias}' is already expired")
            tier = str(body.get("tier") or "read")
            entries[alias] = Entry(
                alias=alias,
                item_id=str(item_id),
                tier=tier,
                agent_only=bool(body.get("agent_only", False)),
                allowed_fields=allowed_fields,
                rotate_days=(int(body["rotate_days"]) if body.get("rotate_days") else None),
                expires_at=(str(body["expires_at"]) if body.get("expires_at") else None),
                last_rotated=(str(body["last_rotated"]) if body.get("last_rotated") else None),
                note=str(body.get("note") or ""),
            )

        return cls(
            entries=entries,
            blocked_folder_ids=frozenset(str(f) for f in blocked_folder_ids),
            blocked_types=frozenset(set(HARD_BLOCKED_TYPES) | {int(t) for t in blocked_types}),
            source=source,
            warnings=warnings,
        )

    # -- lookups -----------------------------------------------------------
    def __len__(self) -> int:
        return len(self.entries)

    def get(self, alias: str) -> Entry:
        if not _ALIAS_RE.match(str(alias or "")):
            raise PolicyDenied(REASON_INVALID_ALIAS, "alias is not a valid alias string", alias)
        entry = self.entries.get(alias)
        if entry is None:
            raise PolicyDenied(
                REASON_ALIAS_UNKNOWN,
                f"alias '{alias}' is not in the allowlist (default deny)",
                alias,
            )
        return entry

    # -- checks ------------------------------------------------------------
    def check_pre(self, entry: Entry, now: datetime | None = None) -> None:
        now = now or datetime.now(timezone.utc)
        expires = _parse_ts(entry.expires_at)
        if expires is not None and now >= expires:
            raise PolicyDenied(
                REASON_EXPIRED, f"alias '{entry.alias}' expired at {entry.expires_at}", entry.alias
            )
        if entry.agent_only:
            raise PolicyDenied(
                REASON_AGENT_ONLY,
                f"alias '{entry.alias}' is agent_only: plaintext export is refused "
                "(in-memory SSH agent lands in v0.2)",
                entry.alias,
            )
        if entry.alias.lower().startswith("ssh/"):
            raise PolicyDenied(
                REASON_SSH_PLAINTEXT,
                f"alias '{entry.alias}' is an ssh/* alias: plaintext export is refused",
                entry.alias,
            )

    def check_field(self, entry: Entry, field_name: str) -> None:
        if entry.allowed_fields is not None and field_name not in entry.allowed_fields:
            raise PolicyDenied(
                REASON_FIELD_NOT_ALLOWED,
                f"field '{field_name}' is not allowed for alias '{entry.alias}'",
                entry.alias,
            )

    def resolve_field(self, entry: Entry, field_name: str | None) -> str:
        """Pick the field to read when the caller did not name one."""
        if field_name:
            return str(field_name)
        allowed = entry.allowed_fields
        if allowed is None or DEFAULT_FIELD in allowed:
            return DEFAULT_FIELD
        if len(allowed) == 1:
            return allowed[0]
        return DEFAULT_FIELD

    def check_post(self, item: Any, alias: str = "") -> None:
        """Second, independent check on what the provider actually returned."""
        item_type = int(getattr(item, "type", 0) or 0)
        if item_type in self.blocked_types:
            raise PolicyDenied(
                REASON_BLOCKED_TYPE,
                f"item type {item_type} is blocked by policy (card/identity/ssh are never brokered)",
                alias,
            )
        folder_id = getattr(item, "folder_id", None)
        if folder_id and str(folder_id) in self.blocked_folder_ids:
            raise PolicyDenied(
                REASON_BLOCKED_FOLDER, "item lives in a blocked folder", alias
            )
        if item_type == SSH_KEY_TYPE:
            raise PolicyDenied(
                REASON_SSH_PLAINTEXT,
                "SSH key items (type 5) are never exported in plaintext",
                alias,
            )

    # -- rotation bookkeeping ---------------------------------------------
    def rotation_overdue(self, entry: Entry, now: datetime | None = None) -> bool:
        if not entry.rotate_days or not entry.last_rotated:
            return False
        now = now or datetime.now(timezone.utc)
        rotated = _parse_ts(entry.last_rotated)
        if rotated is None:
            return False
        return now > rotated + timedelta(days=entry.rotate_days)

    # -- presentation ------------------------------------------------------
    def public_view(self, tier: str | None = None) -> list[dict[str, Any]]:
        rows = []
        for entry in sorted(self.entries.values(), key=lambda e: e.alias):
            if tier and entry.tier != tier:
                continue
            row = entry.public_view()
            row["rotation_overdue"] = self.rotation_overdue(entry)
            rows.append(row)
        return rows


def load_allowlist(
    path: str | Path,
    *,
    blocked_folder_ids: Iterable[str] = (),
    blocked_types: Iterable[int] = HARD_BLOCKED_TYPES,
) -> Policy:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"allowlist not found: {p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{p}: invalid JSON: {exc}") from None
    return Policy.from_dict(
        data,
        blocked_folder_ids=blocked_folder_ids,
        blocked_types=blocked_types,
        source=p,
    )


# --- built-in demo allowlist (mirrors examples/allowlist.example.json) ----
DEMO_ENTRIES: list[dict[str, Any]] = [
    {
        "alias": "api/demo-token",
        "item_id": "mock-item-0001",
        "tier": "read",
        "allowed_fields": ["password", "token"],
        "rotate_days": 90,
        "last_rotated": "2026-01-01",
        "note": "demo API token, safe to print length/hash of",
    },
    {
        "alias": "db/demo-readonly",
        "item_id": "mock-item-0002",
        "tier": "read",
        "allowed_fields": ["password"],
        "rotate_days": 180,
        "note": "demo read-only DB credential",
    },
    {
        "alias": "ssh/demo-host",
        "item_id": "mock-item-0003",
        "tier": "sign",
        "agent_only": True,
        "note": "never exported in plaintext; in-memory SSH agent lands in v0.2",
    },
    {
        "alias": "card/demo-visa",
        "item_id": "mock-item-0004",
        "tier": "read",
        "note": "blocked: item type 3 (card) is refused at the post-check",
    },
    {
        "alias": "identity/demo-passport",
        "item_id": "mock-item-0005",
        "tier": "read",
        "note": "blocked: item type 4 (identity) is refused at the post-check",
    },
    {
        "alias": "blocked/demo-secret",
        "item_id": "mock-item-0006",
        "tier": "read",
        "note": "blocked: item lives in a blocked folder",
    },
]

DEMO_BLOCKED_FOLDERS: tuple[str, ...] = ("blocked-folder",)


def demo_allowlist() -> Policy:
    return Policy.from_dict(
        {"version": 1, "entries": list(DEMO_ENTRIES)},
        blocked_folder_ids=DEMO_BLOCKED_FOLDERS,
    )
