"""Four-variant output scrubbing.

A secret that reaches a child process can come back out in more than one
shape. The scrubber removes every variant it knows about and refuses to
pretend it can scrub values that are too short to do safely.

Variants per secret:

1. raw
2. URL encoded (``urllib.parse.quote`` and ``quote_plus``)
3. Base64 (standard and URL-safe, with and without padding)
4. JSON escaped (as it would appear inside a JSON string)

Limitations are documented in ``docs/threat-model.md``: a child that applies
an algorithm we do not model (two rounds of Base64, a hash, an encryption)
will still print something derived from the secret. Nothing can prevent that
inside a process that was given the secret on purpose.
"""

from __future__ import annotations

import base64
import json
import urllib.parse
from typing import Iterable

REDACTED = "***REDACTED***"

# Secrets shorter than this are refused by the broker (reason
# "secret_too_short_to_scrub"): replacing a 3 character string everywhere in
# the output would mangle it and still be guessable.
MIN_SCRUB_LEN = 8


def build_variants(secrets: Iterable[str]) -> list[str]:
    """Every known encoding of every secret, longest first."""
    variants: set[str] = set()
    for secret in secrets:
        if not secret:
            continue
        text = str(secret)
        variants.add(text)
        variants.add(urllib.parse.quote(text, safe=""))
        variants.add(urllib.parse.quote_plus(text, safe=""))
        try:
            raw = text.encode("utf-8")
        except UnicodeEncodeError:  # pragma: no cover - defensive
            raw = text.encode("utf-8", "replace")
        for encoder in (base64.b64encode, base64.urlsafe_b64encode):
            encoded = encoder(raw).decode("ascii")
            variants.add(encoded)
            variants.add(encoded.rstrip("="))
        variants.add(json.dumps(text)[1:-1])
        variants.add(json.dumps(text, ensure_ascii=False)[1:-1])
    cleaned = {v for v in variants if len(v) >= MIN_SCRUB_LEN}
    return sorted(cleaned, key=len, reverse=True)


class Scrubber:
    """Replaces every variant of every registered secret with ``***REDACTED***``."""

    def __init__(self, secrets: Iterable[str] = ()):
        self._secrets: list[str] = []
        self._variants: list[str] = []
        self.redactions = 0
        for secret in secrets:
            self.add(secret)

    def add(self, secret: str | None) -> None:
        if not secret:
            return
        if str(secret) in self._secrets:
            return
        self._secrets.append(str(secret))
        self._variants = build_variants(self._secrets)

    @property
    def secrets(self) -> list[str]:
        return list(self._secrets)

    @property
    def variants(self) -> list[str]:
        return list(self._variants)

    def scrub(self, text: str | None) -> str:
        if text is None:
            return ""
        out = str(text)
        for variant in self._variants:
            if variant in out:
                self.redactions += out.count(variant)
                out = out.replace(variant, REDACTED)
        return out

    # convenience so a scrubber can be used directly on bytes
    def scrub_bytes(self, data: bytes | None) -> str:
        if not data:
            return ""
        return self.scrub(data.decode("utf-8", errors="replace"))


def scrub_text(text: str | None, secrets: Iterable[str]) -> str:
    return Scrubber(secrets).scrub(text)
