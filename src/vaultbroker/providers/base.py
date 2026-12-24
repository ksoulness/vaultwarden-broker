"""Provider abstraction.

An :class:`Item` carries plaintext field values in memory. Anything that is
allowed to leave the process must go through :meth:`Item.summary` or the
scrubber - never through the values themselves.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

DEFAULT_FIELD = "password"


class ProviderError(RuntimeError):
    """The vault could not be reached, unlocked or read."""


@dataclass
class Item:
    id: str
    name: str
    type: int
    folder_id: str | None = None
    fields: dict[str, str] = field(default_factory=dict)
    username: str = ""

    def field_names(self) -> list[str]:
        return sorted(self.fields)

    def get_field(self, name: str | None = None) -> str:
        if not self.fields:
            raise ProviderError(f"item {self.id} has no readable fields")
        if name:
            if name not in self.fields:
                raise ProviderError(f"item {self.id} has no field named '{name}'")
            return self.fields[name]
        if DEFAULT_FIELD in self.fields:
            return self.fields[DEFAULT_FIELD]
        if len(self.fields) == 1:
            return next(iter(self.fields.values()))
        raise ProviderError(
            f"item {self.id} has no default field; specify one of {sorted(self.fields)}"
        )

    def summary(self) -> dict[str, Any]:
        """Metadata only - never a value. Safe to print or serialize."""
        return {
            "id": self.id,
            "name": self.name,
            "type": self.type,
            "folder_id": self.folder_id,
            "username": self.username,
            "fields": self.field_names(),
        }


class SecretProvider(ABC):
    name = "base"

    @abstractmethod
    def status(self) -> dict[str, Any]:
        """Provider health, without leaking account identifiers."""

    @abstractmethod
    def list_items(self) -> list[Item]:
        """All items. Callers must only use :meth:`Item.summary` for output."""

    @abstractmethod
    def get_item(self, item_id: str) -> Item:
        """Fetch one item by provider id."""

    def close(self) -> None:  # pragma: no cover - optional cleanup
        return None

    def __enter__(self) -> "SecretProvider":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()
