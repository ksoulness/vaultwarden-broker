"""``vb run`` - inject secrets into a child process, scrub everything it prints.

The secret only ever exists (a) in this process' memory, (b) in the child's
environment and (c) inside an optional 0600 temporary env file that is removed
straight after the child exits. The child's stdout and stderr are scrubbed for
every known encoding variant before a single byte reaches the caller.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from .scrub import Scrubber

URI_PREFIX = "vault://"
ENV_FILE_VAR = "VAULTBROKER_ENV_FILE"

# Never handed to a child process: the vault session must not leak into the
# command the model asked us to run.
STRIPPED_ENV = ("BW_SESSION", "VAULTBROKER_CONFIG", "VAULTBROKER_ENV_FILE")

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class InjectionError(RuntimeError):
    """Bad CLI/env-file syntax. Never carries a secret value."""


@dataclass(frozen=True)
class SecretRef:
    alias: str
    field: str | None = None

    def key(self) -> tuple[str, str]:
        return (self.alias, self.field or "")


@dataclass
class EnvFileEntry:
    name: str
    raw: str
    ref: SecretRef | None = None


@dataclass
class RunResult:
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    aliases: list[str] = field(default_factory=list)
    secrets: list[str] = field(default_factory=list)
    redactions: int = 0
    denied: bool = False
    denied_reason: str = ""
    timed_out: bool = False
    env_file_path: str | None = None

    def public_dict(self) -> dict:
        return {
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "aliases": list(self.aliases),
            "redactions": self.redactions,
            "denied": self.denied,
            "denied_reason": self.denied_reason,
            "timed_out": self.timed_out,
        }


def parse_alias_ref(spec: str) -> SecretRef:
    """``alias`` or ``alias#field`` or ``alias:field`` -> :class:`SecretRef`."""
    text = (spec or "").strip()
    if not text:
        raise InjectionError("empty secret reference")
    separator = "#" if "#" in text else (":" if ":" in text else None)
    if separator:
        alias, _, field = text.partition(separator)
    else:
        alias, field = text, ""
    alias = alias.strip()
    field = field.strip() or None
    if not alias:
        raise InjectionError(f"bad secret reference: {spec!r}")
    return SecretRef(alias=alias, field=field)


def parse_env_spec(spec: str) -> tuple[str, SecretRef]:
    """``VAR=alias[:field]`` -> ``(VAR, SecretRef)``."""
    name, sep, value = (spec or "").partition("=")
    name = name.strip()
    if not sep or not name or not value.strip():
        raise InjectionError(f"--env expects VAR=alias[:field], got: {spec!r}")
    if not _ENV_NAME_RE.match(name):
        raise InjectionError(f"invalid environment variable name: {name!r}")
    return name, parse_alias_ref(value)


def parse_env_file(text: str) -> list[EnvFileEntry]:
    """Parse an ``.env`` template. ``vault://alias[#field]`` becomes a lookup."""
    entries: list[EnvFileEntry] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export "):].lstrip()
        name, sep, value = stripped.partition("=")
        name = name.strip()
        if not sep or not name:
            raise InjectionError(f"env file line {line_no}: expected NAME=value")
        if not _ENV_NAME_RE.match(name):
            raise InjectionError(f"env file line {line_no}: invalid variable name {name!r}")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if value.startswith(URI_PREFIX):
            entries.append(EnvFileEntry(name=name, raw=value, ref=parse_alias_ref(value[len(URI_PREFIX):])))
        else:
            entries.append(EnvFileEntry(name=name, raw=value, ref=None))
    return entries


class Runner:
    """Resolves aliases, injects them into a child process, scrubs the output."""

    def __init__(self, broker: "object", timeout_seconds: int = 60):
        self.broker = broker
        self.timeout_seconds = int(timeout_seconds)
        # ``--batch`` cache: one vault fetch per (alias, field) per process.
        self._batch_cache: dict[tuple[str, str], str] = {}

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _child_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
        env = dict(os.environ)
        for key in STRIPPED_ENV:
            env.pop(key, None)
        if extra_env:
            env.update({str(k): str(v) for k, v in extra_env.items()})
        return env

    @staticmethod
    def _materialize(lines: list[str]) -> Path:
        fd, path = tempfile.mkstemp(prefix="vaultbroker-env-", suffix=".env")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write("\n".join(lines) + "\n")
            os.chmod(path, 0o600)
        except Exception:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
        return Path(path)

    def _audit(self, caller: str, alias: str, result: str, reason: str, started: float) -> None:
        audit = getattr(self.broker, "audit", None)
        if audit is None:  # pragma: no cover - defensive
            return
        audit.write(
            "run",
            alias,
            "",
            result,
            reason,
            caller,
            int((time.perf_counter() - started) * 1000),
        )

    # -- the main entry point ---------------------------------------------
    def run(
        self,
        argv: Sequence[str],
        *,
        env_specs: Iterable[str] = (),
        env_file: str | os.PathLike | None = None,
        batch: bool = False,
        caller: str = "cli",
        cwd: str | os.PathLike | None = None,
        timeout: int | None = None,
        extra_env: dict[str, str] | None = None,
        stdin_data: str | None = None,
    ) -> RunResult:
        started = time.perf_counter()
        command = [str(part) for part in argv]
        if not command:
            raise InjectionError("no command given (use: vb run --env VAR=alias -- <cmd>)")

        cache = self._batch_cache if batch else {}
        child_env = self._child_env(extra_env)
        aliases: list[str] = []
        secrets_used: list[str] = []

        def resolve(ref: SecretRef) -> str:
            key = ref.key()
            if key in cache:
                return cache[key]
            value = self.broker.reveal(ref.alias, ref.field, caller=caller)  # type: ignore[attr-defined]
            cache[key] = value
            return value

        temp_path: Path | None = None
        try:
            for spec in env_specs:
                name, ref = parse_env_spec(spec)
                child_env[name] = resolve(ref)
                aliases.append(ref.alias)
                secrets_used.append(child_env[name])

            if env_file:
                text = Path(env_file).read_text(encoding="utf-8")
                rendered: list[str] = []
                for entry in parse_env_file(text):
                    if entry.ref is None:
                        child_env.setdefault(entry.name, entry.raw)
                        rendered.append(f"{entry.name}={entry.raw}")
                        continue
                    value = resolve(entry.ref)
                    child_env[entry.name] = value
                    aliases.append(entry.ref.alias)
                    secrets_used.append(value)
                    rendered.append(f"{entry.name}={value}")
                temp_path = self._materialize(rendered)
                child_env[ENV_FILE_VAR] = str(temp_path)

            limit = int(timeout or self.timeout_seconds)
            try:
                proc = subprocess.run(
                    command,
                    env=child_env,
                    cwd=str(cwd) if cwd else None,
                    input=stdin_data,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=limit,
                )
                code, raw_out, raw_err, timed_out = proc.returncode, proc.stdout, proc.stderr, False
            except subprocess.TimeoutExpired as exc:
                code = 124
                raw_out = _decode(exc.stdout)
                raw_err = _decode(exc.stderr) + f"\nvaultwarden-broker: timed out after {limit}s"
                timed_out = True
            except FileNotFoundError:
                return RunResult(
                    exit_code=127,
                    stderr=f"vaultwarden-broker: command not found: {command[0]}",
                    aliases=aliases,
                    secrets=secrets_used,
                )
            except OSError as exc:
                return RunResult(
                    exit_code=126,
                    stderr=f"vaultwarden-broker: cannot start command: {exc.strerror or exc}",
                    aliases=aliases,
                    secrets=secrets_used,
                )

            scrubber = Scrubber(secrets_used)
            out = scrubber.scrub(raw_out)
            err = scrubber.scrub(raw_err)
            label = aliases[0] if len(set(aliases)) == 1 else (f"batch:{len(set(aliases))}" if aliases else "")
            self._audit(caller, label, "ok", f"exit={code}", started)
            return RunResult(
                exit_code=code,
                stdout=out,
                stderr=err,
                aliases=aliases,
                secrets=list(secrets_used),
                redactions=scrubber.redactions,
                timed_out=timed_out,
                env_file_path=str(temp_path) if temp_path else None,
            )

        except Exception as exc:  # PolicyDenied / ProviderError / InjectionError
            reason = getattr(exc, "reason", exc.__class__.__name__)
            result = "deny" if exc.__class__.__name__ == "PolicyDenied" else "error"
            self._audit(caller, aliases[0] if aliases else "", result, str(reason), started)
            if result == "deny":
                raise
            raise
        finally:
            if temp_path is not None:
                try:
                    os.unlink(temp_path)
                except OSError:  # pragma: no cover - best effort
                    pass


def _decode(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data
