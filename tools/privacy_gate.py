#!/usr/bin/env python3
"""Generic privacy gate for this repository.

Scans the working tree *and* every blob in the git history for the classes of
data that must never be published, then verifies that no runtime secret file is
tracked by git.

    python tools/privacy_gate.py --repo .

Exit code 0 = clean (safe to publish), 1 = findings (do not publish).

Design notes
------------
* Only generic patterns with allow-listed *placeholder* domains live here - no
  private strings, no list of anybody's real infrastructure.
* This file is exempt from its own scan because it necessarily contains the
  patterns it looks for. `.gitleaks.toml` is exempt for the same reason.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

SELF_EXEMPT = {"tools/privacy_gate.py", ".gitleaks.toml"}

PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("tailnet", re.compile(r"\.ts\.net\b", re.I)),
    (
        "private-ipv4",
        re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
            r"|192\.168\.\d{1,3}\.\d{1,3}"
            r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
            r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})\b"
        ),
    ),
    ("windows-path", re.compile(r"\b[A-Za-z]:\\\\")),
    ("posix-home", re.compile(r"(?<![\w.])/(?:home|Users)/[A-Za-z0-9._-]+")),
    ("ssh-fingerprint", re.compile(r"SHA256:[A-Za-z0-9+/=]{40,}")),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    (
        "token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    ),
    ("aws-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("phone", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
]

ALLOW = [
    re.compile(r"^[^@\s]+@(?:[a-z0-9-]+\.)*example\.(?:com|org|net)$", re.I),
    re.compile(r"^git@github\.com$", re.I),
    re.compile(r"^[^@\s]+@users\.noreply\.github\.com$", re.I),
]

TRACKED_FORBIDDEN = re.compile(
    r"(^|/)(\.env|\.env\.[^/]+)$"
    r"|(^|/)(config\.json|allowlist\.json|leaks\.json)$"
    r"|(^|/)(state|\.private|secrets)/"
    r"|\.(db|sqlite3|log|jsonl|pem|key|enc)$",
    re.I,
)

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "build", "dist", ".mypy_cache", ".pytest_cache"}


def git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True)
    if proc.returncode != 0:
        raise SystemExit(
            "git %s failed: %s" % (" ".join(args), proc.stderr.decode("utf-8", "replace").strip())
        )
    return proc.stdout.decode("utf-8", "replace")


def blob(repo: Path, sha: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo), "cat-file", "blob", sha], capture_output=True)
    return proc.stdout.decode("utf-8", "replace")


def exempt(path: str) -> bool:
    return path.replace("\\", "/") in SELF_EXEMPT


def allowed(match: str) -> bool:
    return any(rx.match(match) for rx in ALLOW)


def scan_text(where: str, text: str, hits: list[tuple[str, int, str, str]]) -> None:
    for kind, rx in PATTERNS:
        for m in rx.finditer(text):
            if allowed(m.group(0)):
                continue
            line = text.count("\n", 0, m.start()) + 1
            hits.append((where, line, kind, m.group(0)[:80]))


def scan_worktree(repo: Path, hits: list) -> int:
    count = 0
    for path in sorted(repo.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo).as_posix()
        if any(part in SKIP_DIRS for part in path.relative_to(repo).parts):
            continue
        if exempt(rel):
            continue
        count += 1
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        scan_text("worktree:" + rel, text, hits)
    return count


def scan_history(repo: Path, hits: list) -> tuple[int, int]:
    commits = [c for c in git(repo, "rev-list", "--all").split() if c]
    seen: set[str] = set()
    for commit in commits:
        for line in git(repo, "ls-tree", "-r", commit).splitlines():
            meta, _, path = line.partition("\t")
            parts = meta.split()
            if len(parts) < 3 or exempt(path):
                continue
            sha = parts[2]
            if sha in seen:
                continue
            seen.add(sha)
            scan_text(f"history:{commit[:7]}:{path}", blob(repo, sha), hits)
    messages = git(repo, "log", "--all", "--format=%H%n%B")
    scan_text("history:commit-messages", messages, hits)
    return len(commits), len(seen)


def scan_tracked(repo: Path, hits: list) -> int:
    tracked = [f for f in git(repo, "ls-files").splitlines() if f.strip()]
    for path in tracked:
        if TRACKED_FORBIDDEN.search(path):
            hits.append(("tracked:" + path, 0, "tracked-secret-file", path))
    return len(tracked)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="privacy gate (worktree + full git history)")
    parser.add_argument("--repo", default=".")
    parser.add_argument("--no-history", action="store_true", help="skip the git history replay")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    hits: list[tuple[str, int, str, str]] = []

    worktree_files = scan_worktree(repo, hits)
    tracked = scan_tracked(repo, hits)
    commits = blobs = 0
    if not args.no_history:
        commits, blobs = scan_history(repo, hits)

    print(
        f"privacy gate: worktree files={worktree_files} tracked={tracked} "
        f"commits={commits} history blobs={blobs} findings={len(hits)}"
    )
    for where, line, kind, text in hits:
        print(f"  {where}:{line}  [{kind}]  {text!r}")
    if hits:
        print("RESULT: FAIL - do not publish until every finding is removed")
        return 1
    print("RESULT: PASS - no privacy findings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
