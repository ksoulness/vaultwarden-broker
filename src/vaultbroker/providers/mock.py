"""Built-in mock vault - the 30 second, zero-configuration demo.

Values are generated at runtime by ``secrets`` unless a literal is supplied by
the vault file, so no real-looking secret ever has to be committed.
"""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from typing import Any

from .base import Item, ProviderError, SecretProvider

_RANDOM_PREFIX = "@random:"

# Field names: "password" / "token" / "private_key" ...
BUILTIN_VAULT: dict[str, Any] = {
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
                "password": "@random:32",
                "token": "@random:24",
            },
        },
        {
            "id": "mock-item-0002",
            "name": "db/demo-readonly",
            "type": 1,
            "folder_id": "folder-demo",
            "username": "demo_ro",
            "fields": {"password": "@random:30"},
        },
        {
            "id": "mock-item-0003",
            "name": "ssh/demo-host",
            "type": 5,
            "folder_id": "folder-demo",
            "username": "demo",
            "fields": {
                "private_key": "@random:64",
                "public_key": "ssh-ed25519 DEMO-NOT-A-REAL-KEY demo@example.com",
            },
        },
        {
            "id": "mock-item-0004",
            "name": "card/demo-visa",
            "type": 3,
            "folder_id": "folder-demo",
            "username": "",
            "fields": {"number": "@random:16", "4111111111111111": "@random:3"},
        },
        {
            "id": "mock-item-0005",
            "name": "identity/demo-passport",
            "type": 4,
            "folder_id": "folder-demo",
            "username": "demo",
            "fields": {"passport_number": "@random:12"},
        },
        {
            "id": "mock-item-0006",
            "name": "blocked/demo-secret",
            "type": 1,
            "folder_id": "blocked-folder",
            "username": "demo",
            "fields": {"password": "@random:24"},
        },
    ],
}


def _expand(value: str) -> str:
    """``@random:32`` -> a fresh 32 byte url-safe token; anything else literal."""
    if isinstance(value, str) and value.startswith(_RANDOM_PREFIX):
        try:
            size = int(value[len(_RANDOM_PREFIX):])
        except ValueError:
            raise ProviderError("mock vault: bad @random size") from None
        return secrets.token_urlsafe(max(4, size))
    return str(value)


def _to_item(raw: dict[str, Any]) -> Item:
    fields = raw.get("fields") or {}
    if not isinstance(fields, dict):
        raise ProviderError("mock vault: item.fields must be an object")
    return Item(
        id=str(raw["id"]),
        name=str(raw.get("name") or raw["id"]),
        type=int(raw.get("type") or 1),
        folder_id=(str(raw["folder_id"]) if raw.get("folder_id") else None),
        fields={str(k): _expand(v) for k, v in fields.items()},
        username=str(raw.get("username") or ""),
    )


class MockProvider(SecretProvider):
    """In-memory vault backed by a JSON document (or the built-in demo)."""

    name = "mock"

    def __init__(self, vault_path: str | Path | None = None, document: dict[str, Any] | None = None):
        self.vault_path = Path(vault_path) if vault_path else None
        if document is not None:
            data = document
        elif self.vault_path is not None:
            try:
                data = json.loads(self.vault_path.read_text(encoding="utf-8"))
            except OSError as exc:
                raise ProviderError(f"mock vault cannot be read: {exc}") from None
            except json.JSONDecodeError as exc:
                raise ProviderError(f"mock vault is not valid JSON: {exc}") from None
        else:
            data = BUILTIN_VAULT
        if not isinstance(data, dict) or not isinstance(data.get("items"), list):
            raise ProviderError("mock vault: expected an object with an 'items' list")
        self._items: dict[str, Item] = {}
        for raw in data["items"]:
            item = _to_item(raw)
            self._items[item.id] = item

    # -- provider API ------------------------------------------------------
    def status(self) -> dict[str, Any]:
        return {
            "provider": self.name,
            "locked": False,
            "item_count": len(self._items),
            "source": str(self.vault_path) if self.vault_path else "builtin",
        }

    def list_items(self) -> list[Item]:
        return list(self._items.values())

    def get_item(self, item_id: str) -> Item:
        try:
            return self._items[str(item_id)]
        except KeyError:
            raise ProviderError(f"mock vault has no item with id '{item_id}'") from None
