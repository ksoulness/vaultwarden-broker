"""Append-only JSONL audit log.

Every resolution attempt - allowed or denied - produces exactly one record.
A record only ever holds metadata: timestamp, action, alias, tier, result,
reason code, caller and duration. There is no field for a secret value and
there is no code path that puts one in.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

RECORD_FIELDS = ("ts", "action", "alias", "tier", "result", "reason", "caller", "duration_ms")
_MAX_STR = 200


def _clean(value: Any, limit: int = _MAX_STR) -> str:
    text = "" if value is None else str(value)
    text = "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in text)
    return text[:limit]


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class AuditLog:
    """Append-only JSONL writer. Never records a secret value."""

    def __init__(self, path: str | os.PathLike, enabled: bool = True):
        self.path = Path(path)
        self.enabled = enabled

    def _open(self):
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        fd = os.open(str(self.path), flags, 0o600)
        return os.fdopen(fd, "a", encoding="utf-8")

    def write(
        self,
        action: str,
        alias: str = "",
        tier: str = "",
        result: str = "ok",
        reason: str = "",
        caller: str = "cli",
        duration_ms: int = 0,
    ) -> dict[str, Any]:
        record = {
            "ts": _now_iso(),
            "action": _clean(action, 32),
            "alias": _clean(alias, 128),
            "tier": _clean(tier, 32),
            "result": _clean(result, 16),
            "reason": _clean(reason, 96),
            "caller": _clean(caller, 64),
            "duration_ms": int(duration_ms),
        }
        if self.enabled:
            try:
                with self._open() as fh:
                    fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            except OSError as exc:  # pragma: no cover - environment dependent
                print(f"vaultwarden-broker: audit write failed: {exc}", file=sys.stderr)
        return record

    def read(self, hours: float | None = None, now: float | None = None) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        cutoff = None
        if hours is not None:
            cutoff = (now if now is not None else time.time()) - hours * 3600.0
        out: list[dict[str, Any]] = []
        try:
            with self.path.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    if cutoff is not None:
                        try:
                            ts = datetime.strptime(
                                str(rec.get("ts", "")), "%Y-%m-%dT%H:%M:%S.%fZ"
                            ).replace(tzinfo=timezone.utc).timestamp()
                        except ValueError:
                            continue
                        if ts < cutoff:
                            continue
                    out.append(rec)
        except OSError:
            return out
        return out


def detect_burst(
    records: Iterable[dict[str, Any]],
    threshold: int = 20,
    window_minutes: int = 15,
    results: tuple[str, ...] = ("deny",),
) -> int:
    """Return the number of matching records in the trailing window.

    A value >= ``threshold`` means "burst": someone is guessing aliases or a
    model is stuck in a deny loop.
    """
    now = time.time()
    cutoff = now - window_minutes * 60
    count = 0
    for rec in records:
        if results and str(rec.get("result", "")) not in results:
            continue
        try:
            ts = datetime.strptime(str(rec.get("ts", "")), "%Y-%m-%dT%H:%M:%S.%fZ").replace(
                tzinfo=timezone.utc
            ).timestamp()
        except ValueError:
            continue
        if ts >= cutoff:
            count += 1
    return count


def summarize(
    records: Iterable[dict[str, Any]],
    hours: float = 24.0,
    *,
    burst_threshold: int = 20,
    burst_window_minutes: int = 15,
) -> dict[str, Any]:
    records = list(records)
    by_action: Counter[str] = Counter()
    by_result: Counter[str] = Counter()
    by_reason: Counter[str] = Counter()
    by_alias: Counter[str] = Counter()
    by_caller: Counter[str] = Counter()
    for rec in records:
        by_action[str(rec.get("action", ""))] += 1
        by_result[str(rec.get("result", ""))] += 1
        if rec.get("reason"):
            by_reason[str(rec["reason"])] += 1
        if rec.get("alias"):
            by_alias[str(rec["alias"])] += 1
        by_caller[str(rec.get("caller", ""))] += 1
    window_hits = detect_burst(
        records, threshold=burst_threshold, window_minutes=burst_window_minutes
    )
    return {
        "window_hours": hours,
        "total": len(records),
        "ok": by_result.get("ok", 0),
        "deny": by_result.get("deny", 0),
        "error": by_result.get("error", 0),
        "by_action": dict(by_action),
        "by_result": dict(by_result),
        "by_reason": dict(by_reason),
        "by_caller": dict(by_caller),
        "top_aliases": [{"alias": a, "count": c} for a, c in by_alias.most_common(10)],
        "burst_window_minutes": burst_window_minutes,
        "burst_threshold": burst_threshold,
        "burst_hits": window_hits,
        "burst_detected": window_hits >= burst_threshold,
    }


class WebhookAlerter:
    """Generic JSON webhook with de-duplication cooldown.

    The payload only carries the audit summary - never a secret and never an
    alias value. Failures are swallowed (alerting must not break brokering).
    """

    def __init__(
        self,
        url: str | None,
        cooldown_seconds: int = 900,
        state_path: str | os.PathLike | None = None,
        timeout: float = 5.0,
    ):
        self.url = url
        self.cooldown_seconds = int(cooldown_seconds)
        self.state_path = Path(state_path) if state_path else None
        self.timeout = timeout

    def _last_sent(self) -> float:
        if not self.state_path or not self.state_path.is_file():
            return 0.0
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            return float(data.get("last_sent", 0.0))
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            return 0.0

    def _mark_sent(self, ts: float) -> None:
        if not self.state_path:
            return
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.state_path.write_text(json.dumps({"last_sent": ts}), encoding="utf-8")
        except OSError:
            pass

    def maybe_send(self, payload: dict[str, Any], now: float | None = None) -> bool:
        if not self.url:
            return False
        now = now if now is not None else time.time()
        if now - self._last_sent() < self.cooldown_seconds:
            return False
        body = json.dumps(
            {"source": "vaultwarden-broker", "text": "vaultwarden-broker: audit burst detected", **payload},
            ensure_ascii=False,
        ).encode("utf-8")
        request = urllib.request.Request(
            self.url, data=body, headers={"Content-Type": "application/json"}, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310
                response.read(1024)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            print(f"vaultwarden-broker: webhook alert failed: {exc}", file=sys.stderr)
            return False
        self._mark_sent(now)
        return True
