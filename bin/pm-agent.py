#!/usr/bin/env python3
"""Deterministic board-wide supervisor for cron, service timers, or a watch loop."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import re
import secrets
import selectors
import shlex
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types
import warnings
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterator


SKILL_DIR = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(SKILL_DIR / "src"))
sys.path.insert(0, str(SKILL_DIR / "bin"))

from startup_factory_cli.config_values import (  # noqa: E402
    ConfigValueError,
    parse_config_bytes,
    value_for,
)

COMMAND_TIMEOUT_SECONDS = 120
COMMAND_KILL_GRACE_SECONDS = 5
RELEASE_TIMEOUT_SECONDS = 7200
RELEASE_WORKER_INLINE_GRACE_SECONDS = 0.75
RELEASE_WORKER_LAUNCH_GRACE_SECONDS = 30
RELEASE_WORKER_HEARTBEAT_STALE_SECONDS = 10
# release-feature.py may spend up to two bounded grace periods terminating an
# active provider hook in its own session.  Stale-worker recovery must let that
# trusted SIGTERM handler finish before it escalates the outer release group.
RELEASE_ORPHAN_TERM_GRACE_SECONDS = 10
RELEASE_RESULT_LOCK_TIMEOUT_SECONDS = 2.0
RELEASE_RESULT_LOCK_POLL_SECONDS = 0.02
ACTIVE_TRUSTED_PATH = "/usr/bin:/bin"
TRUSTED_GIT = "/usr/bin/git"
RELEASE_WORKER = Path(__file__).resolve().with_name("release-worker.py")
MAX_PROTECTED_HANDOFF_FILE_BYTES = 16 * 1024 * 1024
MAX_HEALTH_STDOUT_BYTES = 16 * 1024 * 1024
MAX_HEALTH_STDERR_BYTES = 256 * 1024
HEALTH_COMMAND_TIMEOUT_SECONDS = 30
HEALTH_CHILD_KILL_GRACE_SECONDS = 2
HEALTH_CHILD_POLL_SECONDS = 0.02
HEALTH_SNAPSHOT_SCHEMA = "agent-health-snapshot-v1"
HEALTH_SNAPSHOT_KEYS = {
    "schemaVersion",
    "generatedAt",
    "repositoryId",
    "intervalSeconds",
    "presentationOnly",
    "nonAgentProcessesOmitted",
    "agents",
    "boards",
    "warnings",
}
HEALTH_BOARD_SCHEMA = "board-status-v1"
HEALTH_BOARD_VERDICTS = {"WORKING", "IDLE", "STALLED", "DRAINED"}
HEALTH_BOARD_KEYS = {
    "schemaVersion",
    "team",
    "verdict",
    "queued",
    "working",
    "review",
    "blocked",
    "outstanding",
    "undrainedArtifacts",
    "liveAgents",
    "stalledAgents",
    "lastPassAt",
    "secondsSinceLastPass",
    "idleMinutes",
    "presentationOnly",
}
HEALTH_ROW_KEYS = {
    "team",
    "category",
    "instance",
    "role",
    "taskId",
    "attempt",
    "lifecycleState",
    "verdict",
    "activity",
    "progressPercent",
    "progressSource",
    "elapsedSeconds",
    "updatedAt",
    "nextActionBy",
}
RELEASE_SNAPSHOT_FILES = {
    "release-feature.py": Path("bin/release-feature.py"),
    "authority_config.py": Path("bin/authority_config.py"),
    "config-value.py": Path("bin/config-value.py"),
    "config_values.py": Path("src/startup_factory_cli/config_values.py"),
    "authority-bootstrap.sh": Path("bin/authority-bootstrap.sh"),
    "policy-check.py": Path("bin/policy-check.py"),
    "tracker-ops.sh": Path("bin/tracker-ops.sh"),
    "finalize-integrations.sh": Path("bin/finalize-integrations.sh"),
    "team-context.py": Path("bin/team-context.py"),
    "team_policy.py": Path("bin/team_policy.py"),
    "task-hold.py": Path("bin/task-hold.py"),
    "outbox_capability.py": Path("bin/outbox_capability.py"),
    "broker_evidence.py": Path("bin/broker_evidence.py"),
    "delivery_profile.py": Path("bin/delivery_profile.py"),
    "retrospective.py": Path("bin/retrospective.py"),
    "runtime-state.py": Path("bin/runtime-state.py"),
    "ticket_content_security.py": Path("bin/ticket_content_security.py"),
    "secret_safety.py": Path("src/startup_factory_cli/secret_safety.py"),
    "task_metadata.py": Path("bin/task_metadata.py"),
    "product_acceptance.py": Path("bin/product_acceptance.py"),
    "teamwork-path.py": Path("bin/teamwork-path.py"),
    "launch-lane-lock.py": Path("bin/launch-lane-lock.py"),
    "review_evidence.py": Path("bin/review_evidence.py"),
    "execution_descriptor.py": Path("bin/execution_descriptor.py"),
    "sandbox_acceptance.py": Path("bin/sandbox_acceptance.py"),
    "host_git.py": Path("bin/host_git.py"),
    "execution_backend.py": Path("src/startup_factory_cli/execution_backend.py"),
    "sandbox_deployment.py": Path("src/startup_factory_cli/sandbox_deployment.py"),
    "sandbox_enrollment.py": Path("src/startup_factory_cli/sandbox_enrollment.py"),
    "sandbox_qualification.py": Path("src/startup_factory_cli/sandbox_qualification.py"),
    "sandbox_qualification_evidence.py": Path("src/startup_factory_cli/sandbox_qualification_evidence.py"),
    "sandbox_registry.py": Path("src/startup_factory_cli/sandbox_registry.py"),
    "statuses.config.json": Path("config/statuses.config.json"),
    "guardrails.config.json": Path("config/guardrails.config.json"),
    "team.config.md": Path("config/team.config.md"),
    "project-management.config.md": Path("config/project-management.config.md"),
    "automation.config.json": Path("config/automation.config.json"),
}
BUILTIN_TRACKER_ADAPTERS = {"Linear", "Jira", "GitHubIssues", "GitLabIssues", "Markdown"}


class MonitorError(RuntimeError):
    pass


_AUTHORITY_RESOLVER: types.ModuleType | None = None


def authority_resolver() -> types.ModuleType:
    """Load securely captured resolver bytes without consulting import paths."""
    global _AUTHORITY_RESOLVER
    if _AUTHORITY_RESOLVER is not None:
        return _AUTHORITY_RESOLVER
    path = Path(__file__).resolve().with_name("authority_config.py")
    raw, _digest = capture_protected_file(path, "authority configuration resolver")
    module = types.ModuleType("startup_factory_authority_config")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    _AUTHORITY_RESOLVER = module
    return module


def unprivileged_git_environment(source: dict[str, str] | None = None) -> dict[str, str]:
    """Keep scheduler/tracker/cloud credentials out of Git filters and hooks."""
    source = source or dict(os.environ)
    child = {
        name: source[name]
        for name in ("TMPDIR", "LANG", "LC_ALL")
        if name in source
    }
    child["PATH"] = ACTIVE_TRUSTED_PATH
    child["GIT_CONFIG_GLOBAL"] = os.devnull
    child["GIT_CONFIG_NOSYSTEM"] = "1"
    child["PYTHONNOUSERSITE"] = "1"
    child["PYTHONSAFEPATH"] = "1"
    return child


def supervisor_child_environment(source: dict[str, str] | None = None) -> dict[str, str]:
    """Preserve adapter credentials while removing process-startup injection controls."""
    source = source or dict(os.environ)
    forbidden = {
        "BASH_ENV", "ENV", "CDPATH", "GLOBIGNORE", "SHELLOPTS", "PYTHONHOME",
        "PYTHONPATH", "PYTHONSTARTUP", "PYTHONINSPECT", "PYTHONUSERBASE",
        "NODE_OPTIONS", "RUBYOPT", "RUBYLIB", "PERL5OPT", "PERL5LIB",
    }
    child = {
        name: value
        for name, value in source.items()
        if name not in forbidden
        and not name.startswith("PYTHON")
        and not name.startswith(("LD_", "DYLD_", "BASH_FUNC_", "GIT_CONFIG"))
    }
    child["PYTHONNOUSERSITE"] = "1"
    child["PYTHONSAFEPATH"] = "1"
    child["PATH"] = ACTIVE_TRUSTED_PATH
    return child


def health_child_environment(source: dict[str, str] | None = None) -> dict[str, str]:
    """Build the credential-free environment used only by the health observer."""
    source = dict(os.environ) if source is None else source
    child = {
        name: source[name]
        for name in ("TMPDIR", "LANG", "LC_ALL")
        if name in source
    }
    child["PATH"] = ACTIVE_TRUSTED_PATH
    child["PYTHONNOUSERSITE"] = "1"
    child["PYTHONSAFEPATH"] = "1"
    return child


def git_argv(*args: str) -> list[str]:
    return [TRUSTED_GIT, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", *args]


def tool_path(env_name: str, default_name: str) -> str:
    return os.environ.get(env_name) or str(SKILL_DIR / "bin" / default_name)


def isolated_release_command(skill_root: Path, script: Path) -> list[str]:
    bootstrap = (
        "import runpy,sys;"
        "root=sys.argv.pop(1);script=sys.argv.pop(1);"
        "sys.path.insert(0,root);"
        "runpy.run_path(script,run_name='__main__')"
    )
    return [
        str(Path(sys.executable).resolve()),
        "-I", "-S", "-E", "-s", "-c", bootstrap,
        str(skill_root), str(script),
    ]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat(timespec="seconds")


def strict_json(text: str) -> object:
    def object_from_pairs(pairs: list[tuple[str, object]]) -> dict:
        value: dict[str, object] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError(f"duplicate JSON key: {key}")
            value[key] = item
        return value

    def reject_constant(value: str) -> object:
        raise ValueError(f"non-finite JSON number: {value}")

    return json.loads(
        text,
        object_pairs_hook=object_from_pairs,
        parse_constant=reject_constant,
    )


def load_json(path: Path, label: str) -> dict:
    try:
        value = strict_json(path.read_text())
    except (OSError, ValueError) as exc:
        raise MonitorError(f"cannot load {label} {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise MonitorError(f"{label} must be a JSON object: {path}")
    return value


def canonical_trusted_directories(
    trusted_path: object,
    project: Path | None = None,
) -> list[Path]:
    """Validate PATH directories and collapse protected system symlink aliases."""
    entries = trusted_path.split(":") if isinstance(trusted_path, str) else []
    if (
        not isinstance(trusted_path, str)
        or not trusted_path
        or any(not item.startswith("/") or item in {"/", ".", ".."} for item in entries)
    ):
        raise MonitorError("trustedPath must contain only non-root absolute directory entries")
    canonical: list[Path] = []
    for item in entries:
        directory = Path(item)
        current = Path(directory.anchor)
        for part in directory.parts[1:]:
            current /= part
            try:
                info = current.lstat()
            except OSError as exc:
                raise MonitorError(
                    f"trustedPath directory is unavailable: {directory}: {exc}"
                ) from exc
            if stat.S_ISLNK(info.st_mode):
                # Support OS-owned aliases such as usrmerge /bin -> /usr/bin,
                # but never a scheduler/agent-owned replaceable symlink.
                if info.st_uid != 0:
                    raise MonitorError(
                        f"trustedPath symlink components must be root-owned: {directory}"
                    )
                continue
            if not stat.S_ISDIR(info.st_mode):
                raise MonitorError(f"trustedPath entry is not a directory: {directory}")
            if info.st_uid not in {0, os.geteuid()} or stat.S_IMODE(info.st_mode) & 0o022:
                raise MonitorError(
                    "trustedPath components must be supervisor/root-owned and not "
                    f"group/world writable: {directory}"
                )
        try:
            resolved = directory.resolve(strict=True)
            final_info = resolved.lstat()
        except OSError as exc:
            raise MonitorError(f"trustedPath directory is unavailable: {directory}: {exc}") from exc
        if not stat.S_ISDIR(final_info.st_mode):
            raise MonitorError(f"trustedPath entry is not a directory: {directory}")
        # resolve(strict=True) removes every alias. Revalidate the canonical
        # chain so a protected symlink cannot point into writable storage.
        current = Path(resolved.anchor)
        for part in resolved.parts[1:]:
            current /= part
            info = current.lstat()
            if (
                stat.S_ISLNK(info.st_mode)
                or not stat.S_ISDIR(info.st_mode)
                or info.st_uid not in {0, os.geteuid()}
                or stat.S_IMODE(info.st_mode) & 0o022
            ):
                raise MonitorError(
                    "trustedPath canonical components must be supervisor/root-owned, "
                    f"non-symlink directories and not group/world writable: {resolved}"
                )
        if project is not None:
            try:
                resolved.relative_to(project)
            except ValueError:
                pass
            else:
                raise MonitorError(f"trustedPath entry must live outside the agent repository: {directory}")
        if resolved not in canonical:
            canonical.append(resolved)
    return canonical


def configure_trusted_tools(config: dict, project: Path | None = None) -> None:
    """Resolve supervisor tools only from protected, absolute PATH entries."""
    global ACTIVE_TRUSTED_PATH, TRUSTED_GIT
    canonical = canonical_trusted_directories(
        config.get("trustedPath", "/usr/bin:/bin"), project
    )
    for directory in canonical:
        candidate = directory / "git"
        try:
            info = candidate.lstat()
        except FileNotFoundError:
            continue
        if (
            not candidate.is_symlink()
            and stat.S_ISREG(info.st_mode)
            and info.st_uid in {0, os.geteuid()}
            and not stat.S_IMODE(info.st_mode) & 0o022
        ):
            ACTIVE_TRUSTED_PATH = ":".join(str(path) for path in canonical)
            TRUSTED_GIT = str(candidate.resolve())
            return
    raise MonitorError(
        "trustedPath contains no supervisor/root-owned, non-writable, non-symlink Git executable"
    )


def required_project_root() -> Path:
    """Establish the scheduler-selected checkout without executing repository-selected tools."""
    raw = os.environ.get("STARTUP_FACTORY_PROJECT_ROOT")
    if not raw:
        raise MonitorError(
            "STARTUP_FACTORY_PROJECT_ROOT must name the absolute target checkout"
        )
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute() or candidate.is_symlink():
        raise MonitorError(
            "STARTUP_FACTORY_PROJECT_ROOT must be an absolute, non-symlink directory"
        )
    try:
        root = candidate.resolve(strict=True)
        info = root.lstat()
    except OSError as exc:
        raise MonitorError(f"cannot inspect STARTUP_FACTORY_PROJECT_ROOT: {exc}") from exc
    if not stat.S_ISDIR(info.st_mode):
        raise MonitorError("STARTUP_FACTORY_PROJECT_ROOT must be a directory")
    return root


def require_external_automation_config(config_path: Path, project: Path) -> None:
    try:
        config_path.relative_to(project)
    except ValueError:
        return
    raise MonitorError("automation config must live outside the agent repository")


def verify_project_checkout(project: Path) -> None:
    """Verify the bootstrap path with Git only after its executable is trusted."""
    try:
        result = subprocess.run(
            git_argv("rev-parse", "--show-toplevel"),
            cwd=project,
            capture_output=True,
            text=True,
            env=unprivileged_git_environment(),
            timeout=COMMAND_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        raise MonitorError("git project-root verification exceeded its operation deadline") from exc
    if result.returncode:
        raise MonitorError(f"project root is not a Git checkout: {result.stderr.strip()}")
    try:
        reported = Path(result.stdout.strip()).resolve(strict=True)
    except OSError as exc:
        raise MonitorError(f"Git returned an invalid project root: {exc}") from exc
    if reported != project:
        raise MonitorError(
            "STARTUP_FACTORY_PROJECT_ROOT must be the exact Git checkout root"
        )


def contained(root: Path, relative: str, label: str) -> Path:
    relative_path = Path(relative)
    if not relative or relative_path.is_absolute() or ".." in relative_path.parts:
        raise MonitorError(f"{label} must be a non-empty repository-relative path")
    candidate = root.joinpath(*relative_path.parts)
    current = root.resolve()
    for part in relative_path.parts:
        current = current / part
        if current.is_symlink():
            raise MonitorError(f"{label} must not traverse symlinks: {current}")
    path = candidate.resolve()
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise MonitorError(f"{label} escapes the repository: {relative}") from exc
    return path


def managed_path(root: Path, *parts: str, label: str) -> Path:
    """Return a child path while rejecting every existing symlink component."""
    root = root.resolve()
    candidate = root.joinpath(*parts)
    try:
        relative = candidate.relative_to(root)
    except ValueError as exc:
        raise MonitorError(f"{label} escapes its managed root") from exc
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise MonitorError(f"{label} must not traverse symlinks: {current}")
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise MonitorError(f"{label} escapes its managed root") from exc
    return resolved


def run(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    label: str,
    check: bool = True,
    timeout_seconds: int | None = None,
) -> subprocess.CompletedProcess[str]:
    deadline = timeout_seconds or COMMAND_TIMEOUT_SECONDS
    try:
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
    except OSError as exc:
        raise MonitorError(f"{label} could not start: {exc.strerror or 'operating-system error'}") from exc
    try:
        stdout, stderr = process.communicate(timeout=deadline)
    except subprocess.TimeoutExpired as exc:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            stdout, stderr = process.communicate(timeout=COMMAND_KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = process.communicate()
        raise MonitorError(
            f"{label} exceeded the {deadline}s operation deadline"
        ) from exc
    result = subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)
    if result.stdout.strip():
        print(result.stdout.rstrip())
    if result.returncode and result.stderr.strip():
        print(result.stderr.rstrip(), file=sys.stderr)
    if check and result.returncode:
        raise MonitorError(f"{label} failed with exit {result.returncode}")
    return result


class Lease:
    def __init__(self, path: Path, stale_seconds: int):
        self.path = path
        self.stale_seconds = stale_seconds
        self.owned = False

    def _owner_alive(self, value: dict) -> bool:
        if value.get("host") != socket.gethostname():
            return False
        try:
            pid = int(value.get("pid"))
            os.kill(pid, 0)
            return True
        except (TypeError, ValueError, ProcessLookupError, PermissionError):
            return False

    def acquire(self) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.path.mkdir(mode=0o700)
        except FileExistsError:
            owner_path = self.path / "owner.json"
            try:
                owner = load_json(owner_path, "monitor lease")
                acquired = datetime.fromisoformat(str(owner.get("acquiredAt")))
                if acquired.tzinfo is None:
                    acquired = acquired.replace(tzinfo=timezone.utc)
                age = (utc_now() - acquired).total_seconds()
            except (MonitorError, TypeError, ValueError):
                owner, age = {}, self.stale_seconds + 1
            if self._owner_alive(owner) or age <= self.stale_seconds:
                return False
            # The lease directory is generated and must contain only this file.
            entries = list(self.path.iterdir())
            if any(entry.name != "owner.json" or not entry.is_file() or entry.is_symlink() for entry in entries):
                raise MonitorError(f"refusing unsafe stale-lease recovery at {self.path}")
            for entry in entries:
                entry.unlink()
            self.path.rmdir()
            self.path.mkdir(mode=0o700)
        owner = {"schemaVersion": 1, "pid": os.getpid(), "host": socket.gethostname(), "acquiredAt": iso_now()}
        (self.path / "owner.json").write_text(json.dumps(owner, indent=2) + "\n")
        self.owned = True
        return True

    def release(self) -> None:
        if not self.owned:
            return
        owner = self.path / "owner.json"
        if owner.is_file() and not owner.is_symlink():
            owner.unlink()
        self.path.rmdir()
        self.owned = False


def atomic_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + f".tmp.{os.getpid()}")
    temp.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    os.replace(temp, path)


def selected_team_config(project: Path, skill: Path) -> Path:
    try:
        return authority_resolver().configured_team_config(
            project, skill, os.environ.get("STARTUP_FACTORY_TEAM_CONFIG")
        ).resolve()
    except RuntimeError as exc:
        raise MonitorError(str(exc)) from exc


def read_teamwork_root(project: Path) -> str:
    team_config = selected_team_config(project, SKILL_DIR)
    raw, _ = capture_protected_file(team_config, "team config")
    try:
        value = value_for(parse_config_bytes(raw, "team config"), "TEAMWORK_ROOT")
    except ConfigValueError as exc:
        raise MonitorError(f"team config: {exc}") from exc
    return value or ".teamwork"


def parse_key_values(text: str, path: Path) -> dict[str, str | None]:
    try:
        parsed = parse_config_bytes(text.encode("utf-8"), str(path))
    except (ConfigValueError, UnicodeEncodeError) as exc:
        raise MonitorError(f"invalid configuration {path}: {exc}") from exc
    return {key: value_for(parsed, key) for key in parsed}


def read_key_values(path: Path) -> dict[str, str | None]:
    try:
        text = path.read_text()
    except OSError as exc:
        raise MonitorError(f"cannot read project-management config {path}: {exc}") from exc
    return parse_key_values(text, path)


def integer_setting(
    config: dict,
    name: str,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    value = config.get(name, default)
    if type(value) is not int or not minimum <= value <= maximum:
        raise MonitorError(
            f"{name} must be an integer from {minimum} to {maximum}"
        )
    return value


def scan_interval_seconds(config: dict) -> int:
    """Return the board scan interval, preferring the minute-based contract."""
    has_minutes = "scanIntervalMinutes" in config
    has_legacy_seconds = "pollSeconds" in config
    if has_minutes and has_legacy_seconds:
        raise MonitorError(
            "set only scanIntervalMinutes; pollSeconds is a legacy compatibility setting"
        )
    if has_minutes:
        return integer_setting(config, "scanIntervalMinutes", 3, 1, 1440) * 60
    if has_legacy_seconds:
        return integer_setting(config, "pollSeconds", 180, 1, 86400)
    return 3 * 60


def healthcheck_interval_seconds(config: dict) -> int:
    """Return the observer cadence without coupling it to portfolio scanning."""
    return integer_setting(config, "healthcheckIntervalMinutes", 5, 1, 1440) * 60


def parse_health_time(raw: object, label: str) -> datetime:
    if not isinstance(raw, str) or not raw:
        raise MonitorError(f"health snapshot {label} must be an ISO-8601 string")
    try:
        value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise MonitorError(f"health snapshot {label} is not valid ISO-8601") from exc
    if value.tzinfo is None:
        raise MonitorError(f"health snapshot {label} must include a timezone")
    return value.astimezone(timezone.utc)


def validate_health_snapshot(
    raw: bytes,
    *,
    repository_id: str,
    interval_seconds: int,
    started_at: datetime,
    finished_at: datetime,
) -> dict:
    """Validate the complete typed observer envelope before it can be published."""
    if len(raw) > MAX_HEALTH_STDOUT_BYTES:
        raise MonitorError("health snapshot exceeds the bounded output limit")
    try:
        text = raw.decode("utf-8")
        value = strict_json(text)
    except (UnicodeDecodeError, ValueError) as exc:
        raise MonitorError(f"health collector returned invalid JSON: {exc}") from exc
    if not isinstance(value, dict) or set(value) != HEALTH_SNAPSHOT_KEYS:
        raise MonitorError("health collector returned an unsupported snapshot envelope")
    if value.get("schemaVersion") != HEALTH_SNAPSHOT_SCHEMA:
        raise MonitorError("health collector returned an unsupported snapshot schema")
    if value.get("repositoryId") != repository_id:
        raise MonitorError("health collector returned a snapshot for another project")
    if value.get("intervalSeconds") != interval_seconds:
        raise MonitorError("health collector returned the wrong observer interval")
    if value.get("presentationOnly") is not True:
        raise MonitorError("health snapshot must remain presentation-only")
    omitted = value.get("nonAgentProcessesOmitted")
    if type(omitted) is not int or omitted < 0:
        raise MonitorError("health snapshot has an invalid non-agent omission count")
    warnings = value.get("warnings")
    if not isinstance(warnings, list) or any(not isinstance(item, str) for item in warnings):
        raise MonitorError("health snapshot warnings must be a string list")
    agents = value.get("agents")
    if not isinstance(agents, list):
        raise MonitorError("health snapshot agents must be a list")
    for row in agents:
        if not isinstance(row, dict) or set(row) != HEALTH_ROW_KEYS:
            raise MonitorError("health snapshot contains an unsupported agent row")
        for field in ("team", "category", "instance", "role", "lifecycleState", "verdict", "updatedAt"):
            if not isinstance(row.get(field), str) or not row[field]:
                raise MonitorError(f"health snapshot agent {field} must be a non-empty string")
        for field in ("taskId", "activity", "progressSource", "nextActionBy"):
            if row.get(field) is not None and not isinstance(row[field], str):
                raise MonitorError(f"health snapshot agent {field} must be a string or null")
        attempt = row.get("attempt")
        if attempt is not None and (type(attempt) is not int or attempt < 1):
            raise MonitorError("health snapshot agent attempt must be a positive integer or null")
        progress = row.get("progressPercent")
        if progress is not None and (type(progress) is not int or not 0 <= progress <= 100):
            raise MonitorError("health snapshot agent progress must be 0..100 or null")
        if (progress is None) != (row.get("progressSource") is None):
            raise MonitorError("health snapshot agent progress source does not match progress")
        if progress is not None and row.get("progressSource") != "self-reported":
            raise MonitorError("health snapshot agent progress source is unsupported")
        elapsed = row.get("elapsedSeconds")
        if elapsed is not None and (type(elapsed) is not int or elapsed < 0):
            raise MonitorError("health snapshot agent elapsed time must be non-negative or null")
        parse_health_time(row["updatedAt"], "agent updatedAt")
        if row.get("nextActionBy") is not None:
            parse_health_time(row["nextActionBy"], "agent nextActionBy")
    boards = value.get("boards")
    if not isinstance(boards, list):
        raise MonitorError("health snapshot boards must be a list")
    for board in boards:
        if not isinstance(board, dict) or set(board) != HEALTH_BOARD_KEYS:
            raise MonitorError("health snapshot contains an unsupported board row")
        if board.get("schemaVersion") != HEALTH_BOARD_SCHEMA:
            raise MonitorError("health snapshot board uses an unsupported schema")
        if not isinstance(board.get("team"), str) or not board["team"]:
            raise MonitorError("health snapshot board team must be a non-empty string")
        if board.get("verdict") not in HEALTH_BOARD_VERDICTS:
            raise MonitorError("health snapshot board verdict is unsupported")
        if board.get("presentationOnly") is not True:
            raise MonitorError("health snapshot board must remain presentation-only")
        for field in (
            "queued", "working", "review", "blocked", "outstanding",
            "undrainedArtifacts", "liveAgents", "stalledAgents", "idleMinutes",
        ):
            if type(board.get(field)) is not int or board[field] < 0:
                raise MonitorError(f"health snapshot board {field} must be a non-negative integer")
        since = board.get("secondsSinceLastPass")
        if since is not None and (type(since) is not int or since < 0):
            raise MonitorError("health snapshot board pass age must be non-negative or null")
        last_pass = board.get("lastPassAt")
        if last_pass is not None:
            parse_health_time(last_pass, "board lastPassAt")
        if (last_pass is None) != (since is None):
            raise MonitorError("health snapshot board pass age does not match its timestamp")
    generated_at = parse_health_time(value.get("generatedAt"), "generatedAt")
    earliest = started_at.astimezone(timezone.utc) - timedelta(seconds=1)
    latest = finished_at.astimezone(timezone.utc) + timedelta(seconds=1)
    if not earliest <= generated_at <= latest:
        raise MonitorError("health collector returned a non-current generation time")
    return value


def validate_pm_automation(project: Path) -> tuple[str, Path]:
    path = Path(
        os.environ.get("STARTUP_FACTORY_PM_CONFIG")
        or SKILL_DIR / "config" / "project-management.config.md"
    )
    resolved = validate_protected_config_path(path, "project-management config")
    try:
        resolved.relative_to(project)
    except ValueError:
        pass
    else:
        raise MonitorError("project-management config must live outside the agent repository")
    raw, _ = capture_protected_file(resolved, "project-management config")
    try:
        values = parse_key_values(raw.decode("utf-8"), resolved)
    except UnicodeDecodeError as exc:
        raise MonitorError("project-management config must be UTF-8 text") from exc
    if values.get("TEAM_MODE") != "true":
        raise MonitorError("portfolio automation requires TEAM_MODE=true")
    try:
        adapter = authority_resolver().configured_tracker_adapter(
            resolved,
            os.environ.get("TRACKER_ADAPTER")
            if "TRACKER_ADAPTER" in os.environ
            else None,
        )
    except RuntimeError as exc:
        raise MonitorError(str(exc)) from exc
    if adapter == "Linear":
        if values.get("LINEAR_ACCESS") != "rest":
            raise MonitorError("Linear cron/service automation requires LINEAR_ACCESS=rest")
        if not values.get("LINEAR_DEFAULT_TEAM"):
            raise MonitorError("Linear portfolio automation requires an explicit LINEAR_DEFAULT_TEAM scope")
    if adapter == "Jira":
        if values.get("JIRA_ACCESS") != "rest":
            raise MonitorError("Jira cron/service automation requires JIRA_ACCESS=rest")
        if not values.get("JIRA_PROJECT_KEY"):
            raise MonitorError("Jira portfolio automation requires an explicit JIRA_PROJECT_KEY scope")
        jira_task_type = str(values.get("JIRA_TASK_ISSUE_TYPE") or "")
        if not jira_task_type or jira_task_type.casefold() == "epic":
            raise MonitorError(
                "Jira portfolio automation requires a non-Epic JIRA_TASK_ISSUE_TYPE child scope"
            )
    if adapter == "GitHubIssues":
        if values.get("GITHUB_USE_MCP") == "true":
            raise MonitorError("GitHub cron/service automation requires GITHUB_USE_MCP=false")
        repository = values.get("GITHUB_REPO") or ""
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
            raise MonitorError(
                "GitHub portfolio automation requires an explicit GITHUB_REPO=owner/repository scope"
            )
    if adapter == "GitLabIssues" and not values.get("GITLAB_PROJECT"):
        raise MonitorError("GitLab portfolio automation requires an explicit GITLAB_PROJECT scope")
    return adapter, resolved


def meaningful_command(value: str | None) -> bool:
    """Reject empty and explicit no-op commands as autonomous safety evidence."""
    normalized = re.sub(r"\s+", " ", str(value or "").strip()).rstrip(";").strip().lower()
    return bool(normalized) and normalized not in {":", "true", "/bin/true", "exit 0"}


def validate_agent_sandbox_runner(project: Path, values: dict[str, str | None]) -> None:
    backend = values.get("AGENT_EXECUTION_BACKEND") or "protected-runner"
    if backend not in {"protected-runner", "docker-sandboxes"}:
        raise MonitorError("AGENT_EXECUTION_BACKEND must be protected-runner or docker-sandboxes")
    if backend == "docker-sandboxes":
        validate_docker_sandbox_deployment(project, values)
        return
    raw = values.get("AGENT_SANDBOX_RUNNER") or ""
    runner = Path(raw)
    if not raw:
        raise MonitorError(
            "autonomous launch requires AGENT_SANDBOX_RUNNER to name a protected external executable"
        )
    if not runner.is_absolute():
        raise MonitorError("AGENT_SANDBOX_RUNNER must be an absolute path")
    try:
        metadata = runner.lstat()
    except OSError as exc:
        raise MonitorError(f"cannot stat AGENT_SANDBOX_RUNNER {runner}: {exc}") from exc
    if stat.S_ISLNK(metadata.st_mode):
        raise MonitorError("AGENT_SANDBOX_RUNNER must not be a symlink")
    if not stat.S_ISREG(metadata.st_mode):
        raise MonitorError("AGENT_SANDBOX_RUNNER must be a regular file")
    if not metadata.st_mode & 0o111 or not os.access(runner, os.X_OK):
        raise MonitorError("AGENT_SANDBOX_RUNNER must be executable")
    if stat.S_IMODE(metadata.st_mode) & 0o022:
        raise MonitorError("AGENT_SANDBOX_RUNNER must not be group- or world-writable")
    if metadata.st_uid != 0:
        raise MonitorError("AGENT_SANDBOX_RUNNER must be root-owned")
    try:
        resolved = runner.resolve(strict=True)
    except OSError as exc:
        raise MonitorError(f"cannot resolve AGENT_SANDBOX_RUNNER {runner}: {exc}") from exc
    if resolved != runner:
        raise MonitorError(
            "AGENT_SANDBOX_RUNNER must use its canonical absolute path"
        )
    for boundary, label in (
        (project.resolve(strict=True), "agent repository"),
        (SKILL_DIR.resolve(strict=True), "installed runtime"),
    ):
        try:
            resolved.relative_to(boundary)
        except ValueError:
            pass
        else:
            raise MonitorError(
                f"AGENT_SANDBOX_RUNNER must be external to the {label}"
            )
    try:
        executor_can_write = os.access(resolved, os.W_OK, effective_ids=True)
    except (NotImplementedError, TypeError):
        executor_can_write = os.access(resolved, os.W_OK)
    if executor_can_write:
        raise MonitorError(
            "AGENT_SANDBOX_RUNNER must not be writable by the executor"
        )
    ancestor = resolved.parent
    while True:
        try:
            ancestor_metadata = ancestor.lstat()
        except OSError as exc:
            raise MonitorError(
                f"cannot inspect AGENT_SANDBOX_RUNNER ancestor {ancestor}: {exc}"
            ) from exc
        if stat.S_ISLNK(ancestor_metadata.st_mode) or not stat.S_ISDIR(
            ancestor_metadata.st_mode
        ):
            raise MonitorError(
                f"AGENT_SANDBOX_RUNNER ancestor must be a real directory: {ancestor}"
            )
        if stat.S_IMODE(ancestor_metadata.st_mode) & 0o022:
            raise MonitorError(
                "AGENT_SANDBOX_RUNNER ancestor must not be group- or "
                f"world-writable: {ancestor}"
            )
        if ancestor_metadata.st_uid != 0:
            raise MonitorError(
                f"AGENT_SANDBOX_RUNNER ancestor must be root-owned: {ancestor}"
            )
        try:
            executor_can_write = os.access(
                ancestor, os.W_OK, effective_ids=True
            )
        except (NotImplementedError, TypeError):
            executor_can_write = os.access(ancestor, os.W_OK)
        if executor_can_write:
            raise MonitorError(
                "AGENT_SANDBOX_RUNNER ancestor must not be writable by the "
                f"executor: {ancestor}"
            )
        if ancestor == ancestor.parent:
            break
        ancestor = ancestor.parent


def validate_docker_sandbox_deployment(project: Path, values: dict[str, str | None]) -> None:
    """Docker uses its enrolled persistent controller, without a native fallback."""
    if values.get("AGENT_SANDBOX_ENFORCED") != "true":
        raise MonitorError("Docker autonomous launch requires AGENT_SANDBOX_ENFORCED=true")
    raw = values.get("AGENT_SANDBOX_DEPLOYMENT")
    if not raw or not Path(raw).is_absolute():
        raise MonitorError("Docker autonomous launch requires an absolute protected AGENT_SANDBOX_DEPLOYMENT")
    try:
        from startup_factory_cli.execution_backend import load_profile
        from startup_factory_cli.sandbox_deployment import load_deployment
        from startup_factory_cli.sandbox_qualification_evidence import verify_deployment_enrollment
        from startup_factory_cli.sandbox_registry import SandboxRegistry
        deployment = load_deployment(Path(raw))
        profile = load_profile(Path(deployment.profile_path))
        if os.getuid() != deployment.controller_uid or os.geteuid() != deployment.controller_uid:
            raise MonitorError("Docker autonomous launch must use the enrolled dedicated controller UID")
        if Path(deployment.bundle_root) != SKILL_DIR.resolve(strict=True):
            raise MonitorError("PM supervisor is not the enrolled root-protected Docker bundle")
        if Path(sys.executable).resolve(strict=True) != Path(deployment.programs["python"]["path"]):
            raise MonitorError("PM supervisor interpreter differs from the enrolled Python pin")
        if values.get("BROKER_LIFECYCLE_ROOT") != deployment.lifecycle_root:
            raise MonitorError("PM supervisor lifecycle root differs from the enrolled Docker deployment")
        ambient = os.environ.get("STARTUP_FACTORY_LIFECYCLE_STATE_ROOT")
        if ambient is not None and ambient != deployment.lifecycle_root:
            raise MonitorError("ambient lifecycle root differs from the enrolled Docker deployment")
        repository = project.resolve(strict=True)
        if repository != project:
            raise MonitorError("Docker project must use its canonical absolute path")
        project_id = "sha256:" + hashlib.sha256(str(repository).encode()).hexdigest()
        projects = [entry for entry in deployment.projects
            if entry["projectId"] == project_id and Path(entry["repository"]) == repository]
        if len(projects) != 1:
            raise MonitorError("PM project is outside the Docker deployment allowlist")
        # Verification rechecks the exact protected deployment, profile/runtime
        # and Python hashes, private state roots and all mandatory live evidence.
        with SandboxRegistry(Path(deployment.registry_root), profile.namespace) as registry:
            verify_deployment_enrollment(deployment, profile, Path(deployment.receipt_path), registry)
    except MonitorError:
        raise
    except Exception as exc:
        raise MonitorError("Docker deployment/enrollment verification refused autonomous startup") from exc


def validate_lifecycle_state_root(
    project: Path, values: dict[str, str | None]
) -> Path:
    del values  # The resolver re-reads the exact protected config bytes.
    team_config = selected_team_config(project, SKILL_DIR)
    ambient = (
        os.environ.get("STARTUP_FACTORY_LIFECYCLE_STATE_ROOT")
        if "STARTUP_FACTORY_LIFECYCLE_STATE_ROOT" in os.environ
        else None
    )
    try:
        resolved = authority_resolver().configured_lifecycle_root(
            team_config, project, SKILL_DIR, ambient, required=True
        )
    except RuntimeError as exc:
        raise MonitorError(str(exc)) from exc
    if resolved is None:
        raise MonitorError("autonomous launch requires BROKER_LIFECYCLE_ROOT")
    if not os.access(resolved, os.R_OK | os.W_OK | os.X_OK):
        raise MonitorError("lifecycle state root is not accessible to the broker executor")
    return resolved


def validate_team_safety(automation: dict, project: Path) -> Path:
    for key in ("requireAgentSandbox", "requireSingleTrackerWriter"):
        if automation.get(key) is not True:
            raise MonitorError(
                f"{key} is a mandatory autonomous safety invariant and cannot be disabled or omitted"
            )
    team_config = selected_team_config(project, SKILL_DIR)
    try:
        team_config.relative_to(project)
    except ValueError:
        pass
    else:
        raise MonitorError("autonomous team config must live outside the agent repository")
    raw, _ = capture_protected_file(team_config, "team config")
    try:
        values = parse_key_values(raw.decode("utf-8"), team_config)
    except UnicodeDecodeError as exc:
        raise MonitorError("team config must be UTF-8 text") from exc
    if values.get("AGENT_SANDBOX_ENFORCED") != "true":
        raise MonitorError(
            "autonomous launch requires AGENT_SANDBOX_ENFORCED=true so all agent execution uses the protected runner"
        )
    validate_agent_sandbox_runner(project, values)
    lifecycle_root = validate_lifecycle_state_root(project, values)
    if values.get("TRACKER_WRITERS") != "broker":
        raise MonitorError(
            "autonomous launch requires TRACKER_WRITERS=broker so no LLM agent receives tracker credentials"
        )
    if not meaningful_command(values.get("WORKTREE_SETUP")):
        raise MonitorError(
            "autonomous launch requires a meaningful WORKTREE_SETUP command; bare worktrees are not eligible"
        )
    configured_validations = [
        values.get(key)
        for key in (
            "VALIDATE_SCRIPT",
            "VALIDATE_BUILD",
            "VALIDATE_TEST",
            "VALIDATE_LINT",
            "VALIDATE_FORMAT",
        )
    ]
    if not any(meaningful_command(command) for command in configured_validations):
        raise MonitorError(
            "autonomous launch requires at least one meaningful VALIDATE_SCRIPT/BUILD/TEST/LINT/FORMAT command"
        )
    return lifecycle_root


def capture_protected_file(
    path: Path,
    label: str,
    expected_digest: str | None = None,
) -> tuple[bytes, str]:
    """Read stable bytes through one no-follow descriptor and verify ownership/mode."""
    if not path.is_absolute():
        raise MonitorError(f"{label} must be an absolute path")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise MonitorError(f"cannot securely open {label}: {exc}") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise MonitorError(f"{label} must be a non-symlink regular file")
        if before.st_size < 0 or before.st_size > MAX_PROTECTED_HANDOFF_FILE_BYTES:
            raise MonitorError(
                f"{label} exceeds the {MAX_PROTECTED_HANDOFF_FILE_BYTES}-byte handoff limit"
            )
        if before.st_uid not in {0, os.geteuid()} or stat.S_IMODE(before.st_mode) & 0o022:
            raise MonitorError(
                f"{label} must be owned by the supervisor/root and not group/world writable"
            )
        chunks: list[bytes] = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        value = b"".join(chunks)
        after = os.fstat(descriptor)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
        ):
            raise MonitorError(f"{label} changed while it was being captured")
    finally:
        os.close(descriptor)
    observed = "sha256:" + hashlib.sha256(value).hexdigest()
    if expected_digest is not None:
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", expected_digest):
            raise MonitorError(f"{label} needs a pinned sha256 digest")
        if observed != expected_digest:
            raise MonitorError(f"{label} digest does not match the protected deployment config")
    return value, observed


def validate_protected_config_path(path: Path, label: str) -> Path:
    """Authenticate a supervisor-selected external config and its parent chain."""
    if not path.is_absolute():
        raise MonitorError(f"{label} must be an absolute, non-symlink protected file")
    candidate = Path(os.path.abspath(path))
    if candidate.is_symlink():
        raise MonitorError(f"{label} must be an absolute, non-symlink protected file")
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise MonitorError(f"cannot resolve {label}: {exc}") from exc
    if resolved != candidate:
        raise MonitorError(f"{label} must use its canonical non-symlink path")
    for shared in (Path("/tmp"), Path("/private/tmp")):
        try:
            resolved.relative_to(shared)
        except ValueError:
            pass
        else:
            raise MonitorError(
                f"{label} must not live below a shared temporary directory"
            )
    current = Path(resolved.anchor)
    for part in resolved.parent.parts[1:]:
        current /= part
        try:
            info = current.lstat()
        except OSError as exc:
            raise MonitorError(f"cannot inspect {label} parent {current}: {exc}") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise MonitorError(f"{label} parent chain must contain non-symlink directories")
        mode = stat.S_IMODE(info.st_mode)
        sticky_shared_ancestor = (
            current != resolved.parent
            and info.st_uid == 0
            and bool(mode & stat.S_ISVTX)
        )
        homebrew_group_write = (
            info.st_uid == os.geteuid()
            and str(resolved).startswith("/opt/homebrew/")
            and not mode & 0o002
        )
        if info.st_uid not in {0, os.geteuid()} or (
            mode & 0o022 and not sticky_shared_ancestor and not homebrew_group_write
        ):
            raise MonitorError(
                f"{label} parent chain must be supervisor/root-owned and not group/world writable: {current}"
            )
    return resolved


def private_directory(path: Path, label: str) -> Path:
    try:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        raise MonitorError(f"cannot create {label}: {exc}") from exc
    try:
        info = path.lstat()
    except OSError as exc:
        raise MonitorError(f"cannot inspect {label}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise MonitorError(f"{label} must be a non-symlink directory")
    if info.st_uid not in {0, os.geteuid()} or stat.S_IMODE(info.st_mode) & 0o077:
        raise MonitorError(f"{label} must be private (0700) and owned by the supervisor/root")
    return path.resolve()


def install_protected_snapshot(path: Path, value: bytes, digest: str, mode: int, label: str) -> None:
    if path.exists() or path.is_symlink():
        existing, _ = capture_protected_file(path, label, digest)
        if existing != value:
            raise MonitorError(f"{label} differs from its authenticated source bytes")
        return
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, mode)
    except FileExistsError:
        existing, _ = capture_protected_file(path, label, digest)
        if existing != value:
            raise MonitorError(f"{label} differs from its authenticated source bytes")
        return
    except OSError as exc:
        raise MonitorError(f"cannot create {label}: {exc}") from exc
    try:
        offset = 0
        while offset < len(value):
            written = os.write(descriptor, value[offset:])
            if written <= 0:
                raise MonitorError(f"cannot finish writing {label}")
            offset += written
        os.fchmod(descriptor, mode)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    capture_protected_file(path, label, digest)


def minimal_release_environment(config: dict) -> dict[str, str]:
    allowed: set[str] = {"TMPDIR", "LANG", "LC_ALL"}
    for field in (
        "planningEnvironmentAllowlist",
        "trackerEnvironmentAllowlist",
        "environmentAllowlist",
    ):
        names = config.get(field, [])
        if not isinstance(names, list) or not all(
            isinstance(name, str) and re.fullmatch(r"[A-Z_][A-Z0-9_]*", name)
            for name in names
        ):
            raise MonitorError(f"deployment config {field} must be an array of environment names")
        allowed.update(names)
    forbidden = {
        "HOME", "BASH_ENV", "ENV", "PYTHONHOME", "PYTHONPATH", "NODE_OPTIONS",
        "RUBYOPT", "PERL5OPT",
    }
    unsafe = sorted(
        name for name in allowed
        if name in forbidden
        or name.startswith(("PYTHON", "LD_", "DYLD_", "BASH_FUNC_", "GIT_CONFIG"))
    )
    if unsafe:
        raise MonitorError(
            "deployment environment allowlists contain loader/control variables: "
            + ", ".join(unsafe)
        )
    child = {name: os.environ[name] for name in sorted(allowed) if name in os.environ}
    child["PATH"] = ACTIVE_TRUSTED_PATH
    child["PYTHONNOUSERSITE"] = "1"
    child["PYTHONSAFEPATH"] = "1"
    return child


def validate_supervisor_install(project: Path) -> Path:
    supervisor_candidate = Path(__file__)
    supervisor_lexical = Path(os.path.abspath(supervisor_candidate))
    if (
        supervisor_candidate.is_symlink()
        or supervisor_lexical != Path(os.path.realpath(supervisor_lexical))
    ):
        raise MonitorError("automation supervisor must not traverse symlinks")
    supervisor = supervisor_candidate.resolve()
    try:
        supervisor.relative_to(project)
    except ValueError:
        pass
    else:
        raise MonitorError(
            "autonomous cron requires pm-agent.py from a protected external installation outside the agent repository"
        )
    capture_protected_file(supervisor, "automation supervisor")
    interpreter = Path(sys.executable).resolve()
    try:
        interpreter.relative_to(project)
    except ValueError:
        pass
    else:
        raise MonitorError("automation supervisor Python must live outside the agent repository")
    capture_protected_file(interpreter, "automation supervisor Python")
    if RELEASE_WORKER.is_symlink():
        raise MonitorError("detached release worker must not be a symlink")
    worker = RELEASE_WORKER.resolve()
    try:
        worker.relative_to(project)
    except ValueError:
        pass
    else:
        raise MonitorError(
            "autonomous cron requires release-worker.py from a protected external installation"
        )
    capture_protected_file(worker, "detached release worker")
    for filename, label in (
        ("process-lifecycle.py", "release lifecycle supervisor"),
        ("launch-lane-lock.py", "release team admission fence"),
        ("agent-health.py", "agent health collector"),
        ("heartbeat-status.py", "agent heartbeat classifier"),
        ("teamwork-path.py", "agent health path policy"),
        ("authority_config.py", "authority configuration resolver"),
    ):
        candidate = worker.with_name(filename)
        if candidate.is_symlink():
            raise MonitorError(f"protected external {filename} must not be a symlink")
        helper = candidate.resolve()
        try:
            helper.relative_to(project)
        except ValueError:
            pass
        else:
            raise MonitorError(
                f"autonomous health publication requires {filename} from a protected external installation"
            )
        capture_protected_file(helper, label)
    return interpreter


def load_protected_automation_config(path: Path) -> tuple[dict, Path]:
    resolved = validate_protected_config_path(path, "automation config")
    raw, _ = capture_protected_file(resolved, "automation config")
    try:
        config = strict_json(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise MonitorError(f"automation config is invalid JSON: {exc}") from exc
    if not isinstance(config, dict):
        raise MonitorError("automation config must be a JSON object")
    return config, resolved


def bootstrap_automation() -> tuple[dict, Path, Path, Path]:
    """Authenticate scheduler inputs before consuming any config-controlled value."""
    config_path = Path(
        os.environ.get("STARTUP_FACTORY_AUTOMATION_CONFIG")
        or SKILL_DIR / "config" / "automation.config.json"
    )
    config, config_path = load_protected_automation_config(config_path)
    if config.get("schemaVersion") != 1:
        raise MonitorError("automation config schemaVersion must be 1")
    project = required_project_root()
    require_external_automation_config(config_path, project)
    configure_trusted_tools(config, project)
    verify_project_checkout(project)
    interpreter = validate_supervisor_install(project)
    return config, config_path, project, interpreter


def _git_value(project: Path, *arguments: str) -> str:
    try:
        result = subprocess.run(
            git_argv(*arguments),
            cwd=project,
            capture_output=True,
            text=True,
            env=unprivileged_git_environment(),
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise MonitorError(f"cannot inspect canonical Git project: {exc}") from exc
    value = result.stdout.strip()
    if result.returncode or not value:
        raise MonitorError("cannot inspect canonical Git project")
    return value


def canonical_project_context(project: Path) -> tuple[Path, str]:
    """Return the primary worktree and stable identity shared by linked worktrees."""
    common_raw = _git_value(
        project, "rev-parse", "--path-format=absolute", "--git-common-dir"
    )
    if "\n" in common_raw:
        raise MonitorError("canonical Git common directory is ambiguous")
    try:
        common = Path(common_raw).resolve(strict=True)
        common_info = common.stat()
    except OSError as exc:
        raise MonitorError(f"cannot inspect canonical Git common directory: {exc}") from exc
    if not stat.S_ISDIR(common_info.st_mode):
        raise MonitorError("canonical Git common directory must be a directory")
    listing = _git_value(project, "worktree", "list", "--porcelain")
    primary_raw = next(
        (
            line.removeprefix("worktree ")
            for line in listing.splitlines()
            if line.startswith("worktree ")
        ),
        None,
    )
    if primary_raw is None:
        raise MonitorError("Git did not report a primary worktree")
    primary_lexical = Path(os.path.abspath(primary_raw))
    if primary_lexical != Path(os.path.realpath(primary_lexical)):
        raise MonitorError("primary Git worktree must not traverse symlinks")
    try:
        primary = primary_lexical.resolve(strict=True)
    except OSError as exc:
        raise MonitorError(f"cannot inspect primary Git worktree: {exc}") from exc
    if Path(_git_value(primary, "rev-parse", "--show-toplevel")).resolve() != primary:
        raise MonitorError("Git primary worktree root is inconsistent")
    primary_common = Path(
        _git_value(primary, "rev-parse", "--path-format=absolute", "--git-common-dir")
    ).resolve(strict=True)
    if primary_common != common:
        raise MonitorError("primary worktree does not share the selected project identity")
    material = (
        os.fsencode(common)
        + b"\0"
        + str(common_info.st_dev).encode("ascii")
        + b"\0"
        + str(common_info.st_ino).encode("ascii")
    )
    return primary, hashlib.sha256(material).hexdigest()


def _strict_config_integer(
    values: dict[str, str | None], name: str, default: int, minimum: int, maximum: int
) -> int:
    raw = values.get(name)
    if raw is None or raw == "":
        return default
    if not re.fullmatch(r"[0-9]+", raw):
        raise MonitorError(f"{name} must be an integer from {minimum} to {maximum}")
    value = int(raw)
    if not minimum <= value <= maximum:
        raise MonitorError(f"{name} must be an integer from {minimum} to {maximum}")
    return value


def health_runtime_context(project: Path) -> tuple[Path, Path, str, int, int]:
    """Resolve health-only inputs without tracker, workflow, or release preflight."""
    primary, _repository_id = canonical_project_context(project)
    team_config = selected_team_config(primary, SKILL_DIR)
    for boundary in (project, primary):
        try:
            team_config.relative_to(boundary)
        except ValueError:
            continue
        raise MonitorError("health publication requires an external protected team config")
    raw, _ = capture_protected_file(team_config, "team config")
    try:
        values = parse_key_values(raw.decode("utf-8"), team_config)
    except UnicodeDecodeError as exc:
        raise MonitorError("team config must be UTF-8 text") from exc
    lifecycle_root = validate_lifecycle_state_root(primary, values)
    teamwork_root = values.get("TEAMWORK_ROOT") or ".teamwork"
    contained(primary, teamwork_root, "TEAMWORK_ROOT")
    stuck_minutes = _strict_config_integer(
        values, "STUCK_AFTER_MINUTES", 15, 1, 1440
    )
    start_grace_seconds = _strict_config_integer(
        values, "START_GRACE_SECONDS", 60, 1, 86400
    )
    return primary, lifecycle_root, teamwork_root, stuck_minutes, start_grace_seconds


def _directory_flags() -> int:
    return (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )


def _open_named_directory(parent_descriptor: int, name: str, *, create: bool) -> int:
    try:
        descriptor = os.open(name, _directory_flags(), dir_fd=parent_descriptor)
    except FileNotFoundError:
        if not create:
            raise
        try:
            os.mkdir(name, 0o700, dir_fd=parent_descriptor)
        except FileExistsError:
            pass
        try:
            descriptor = os.open(name, _directory_flags(), dir_fd=parent_descriptor)
        except OSError as exc:
            raise MonitorError(f"cannot safely open health cache directory {name}: {exc}") from exc
    except OSError as exc:
        raise MonitorError(f"cannot safely open health cache directory {name}: {exc}") from exc
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid not in {0, os.geteuid()}
            or stat.S_IMODE(info.st_mode) & 0o022
        ):
            raise MonitorError(
                f"health cache directory {name} must be supervisor/root-owned and not group/world writable"
            )
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _open_health_cache_directory(primary: Path) -> int:
    lexical = Path(os.path.abspath(primary))
    if lexical != Path(os.path.realpath(lexical)):
        raise MonitorError("health cache primary worktree must not traverse symlinks")
    try:
        named = primary.stat(follow_symlinks=False)
        descriptor = os.open(primary, _directory_flags())
    except OSError as exc:
        raise MonitorError(f"cannot safely open health cache project root: {exc}") from exc
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISDIR(opened.st_mode)
            or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino)
        ):
            raise MonitorError("health cache project root changed while being opened")
        for name in (".teamwork", "pm-agent"):
            child = _open_named_directory(descriptor, name, create=True)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


@contextmanager
def health_publication_lock(primary: Path) -> Iterator[int]:
    """Serialize health collect+commit independently of the board-scan lease."""
    directory = _open_health_cache_directory(primary)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        lock = os.open("agent-health.lock", flags, 0o600, dir_fd=directory)
    except OSError as exc:
        os.close(directory)
        raise MonitorError(f"cannot safely open health publication lock: {exc}") from exc
    try:
        info = os.fstat(lock)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid not in {0, os.geteuid()}
            or stat.S_IMODE(info.st_mode) & 0o077
        ):
            raise MonitorError("health publication lock must be a private regular file")
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield directory
    except OSError as exc:
        raise MonitorError(f"health publication lock failed: {exc}") from exc
    finally:
        try:
            fcntl.flock(lock, fcntl.LOCK_UN)
        finally:
            os.close(lock)
            os.close(directory)


def _read_cache_at(directory: int) -> bytes | None:
    # O_NONBLOCK makes the open itself bounded for attacker-planted FIFOs. The
    # descriptor is still rejected after fstat unless it is a private regular
    # file; regular-file reads are unaffected by this flag.
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        descriptor = os.open("agent-health.json", flags, dir_fd=directory)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise MonitorError(f"cannot safely inspect existing health snapshot: {exc}") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise MonitorError("existing health snapshot must be a regular file")
        if (
            before.st_uid not in {0, os.geteuid()}
            or stat.S_IMODE(before.st_mode) & 0o077
        ):
            raise MonitorError("existing health snapshot must be a private supervisor-owned file")
        if before.st_size > MAX_HEALTH_STDOUT_BYTES:
            raise MonitorError("existing health snapshot exceeds the bounded cache limit")
        chunks: list[bytes] = []
        remaining = MAX_HEALTH_STDOUT_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        value = b"".join(chunks)
        after = os.fstat(descriptor)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise MonitorError("existing health snapshot changed while being read")
        return value if len(value) <= MAX_HEALTH_STDOUT_BYTES else None
    finally:
        os.close(descriptor)


def _existing_generation(raw: bytes | None, snapshot: dict) -> datetime | None:
    if raw is None:
        return None
    try:
        existing = strict_json(raw.decode("utf-8"))
        if (
            not isinstance(existing, dict)
            or existing.get("schemaVersion") != HEALTH_SNAPSHOT_SCHEMA
            or existing.get("repositoryId") != snapshot["repositoryId"]
            or existing.get("presentationOnly") is not True
        ):
            return None
        value = parse_health_time(existing.get("generatedAt"), "existing generatedAt")
    except (UnicodeDecodeError, ValueError, MonitorError):
        return None
    candidate = parse_health_time(snapshot["generatedAt"], "generatedAt")
    return value if value >= candidate else None


def _atomic_health_snapshot_at(directory: int, snapshot: dict) -> bool:
    if _existing_generation(_read_cache_at(directory), snapshot) is not None:
        return False
    value = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(value) > MAX_HEALTH_STDOUT_BYTES:
        raise MonitorError("health snapshot exceeds the bounded cache limit")
    temp_name = f".agent-health.json.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    descriptor = None
    try:
        descriptor = os.open(temp_name, flags, 0o600, dir_fd=directory)
        written = 0
        while written < len(value):
            count = os.write(descriptor, value[written:])
            if count <= 0:
                raise OSError("health snapshot write made no progress")
            written += count
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        os.replace(
            temp_name,
            "agent-health.json",
            src_dir_fd=directory,
            dst_dir_fd=directory,
        )
        # Rename is the publication commit point: readers already see the new
        # complete document. A later directory-fsync error is a durability
        # warning, not a truthful basis for claiming the old bytes survived.
        try:
            os.fsync(directory)
        except OSError as exc:
            warnings.warn(
                "health snapshot committed, but directory durability could not be confirmed: "
                f"{exc}",
                RuntimeWarning,
                stacklevel=2,
            )
        return True
    except OSError as exc:
        raise MonitorError(f"cannot atomically publish health snapshot: {exc}") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        try:
            os.unlink(temp_name, dir_fd=directory)
        except FileNotFoundError:
            pass


def atomic_health_snapshot(primary: Path, snapshot: dict) -> bool:
    with health_publication_lock(primary) as directory:
        return _atomic_health_snapshot_at(directory, snapshot)


def validate_release_deadline(config: dict) -> None:
    if config.get("mode") not in {"automatic", "approval-required"}:
        raise MonitorError("enabled deployment mode must be automatic or approval-required")
    defaults = {
        "plan": 300,
        "apply": 1800,
        "status": 120,
        "verify": 600,
        "rollback": 900,
        "verifyCi": 60,
        "verifyDelivery": 60,
        "verifyApproval": 60,
    }
    configured = config.get("timeoutsSeconds", {})
    if not isinstance(configured, dict):
        raise MonitorError("deployment timeoutsSeconds must be an object")
    values: dict[str, int] = {}
    for name, default in defaults.items():
        value = configured.get(name, default)
        if type(value) is not int or not 1 <= value <= 86400:
            raise MonitorError(f"deployment timeoutsSeconds.{name} must be an integer from 1 to 86400")
        values[name] = value
    attestor = "verifyDelivery" if config.get("mode") == "automatic" else "verifyApproval"
    # Worst recoverable pass: plan + the initial and two apply-boundary CI
    # verifications + authority attestor + pre/post status polls, apply,
    # independent verify, safe rollback, and bounded supervisor overhead.
    required = (
        values["plan"]
        + (3 * values["verifyCi"])
        + values[attestor]
        + (4 * values["status"])
        + values["apply"]
        + values["verify"]
        + values["rollback"]
        + 300
    )
    if RELEASE_TIMEOUT_SECONDS < required:
        raise MonitorError(
            f"releaseTimeoutSeconds must be at least {required} for the configured full release/rollback path"
        )


def validate_release_handoff(
    project: Path,
    *,
    automation_config_path: Path | None = None,
    pm_config_path: Path | None = None,
    dry_run: bool = False,
) -> tuple[list[str] | None, str | None, dict[str, str] | None]:
    """Authenticate and snapshot an external executor before its first instruction."""
    project = project.resolve()
    raw_config_path = os.environ.get("STARTUP_FACTORY_DEPLOYMENT_CONFIG")
    if not raw_config_path:
        # Repository-local defaults are documentation/templates, not a
        # production trust boundary. Do not execute any release program until
        # the scheduler supplies a protected external deployment config.
        return None, None, None
    config_path = Path(raw_config_path).expanduser()
    if not config_path.is_absolute() or config_path.is_symlink():
        raise MonitorError(
            "production handoff requires an absolute, non-symlink protected deployment config"
        )
    try:
        config_path.resolve().relative_to(project)
    except ValueError:
        pass
    else:
        raise MonitorError("production deployment config must live outside the agent repository")
    raw_config, config_digest = capture_protected_file(
        config_path, "deployment config"
    )
    try:
        config = strict_json(raw_config.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise MonitorError(f"deployment config is invalid JSON: {exc}") from exc
    if not isinstance(config, dict) or config.get("schemaVersion") != 1:
        raise MonitorError("deployment config must be a schemaVersion 1 object")
    if type(config.get("enabled")) is not bool:
        raise MonitorError("deployment config enabled must be true or false")
    if not config["enabled"]:
        return None, str(config_path.resolve()), minimal_release_environment(config)
    validate_release_deadline(config)

    raw_state_root = config.get("stateRoot")
    if not isinstance(raw_state_root, str) or not raw_state_root:
        raise MonitorError("enabled production handoff requires an absolute stateRoot")
    state_root_path = Path(raw_state_root).expanduser()
    if not state_root_path.is_absolute() or state_root_path.is_symlink():
        raise MonitorError("stateRoot must be an absolute, non-symlink private directory")
    try:
        state_root_path.resolve().relative_to(project)
    except ValueError:
        pass
    else:
        raise MonitorError("stateRoot must live outside the agent repository")
    if state_root_path.exists():
        try:
            state_info = state_root_path.lstat()
        except OSError as exc:
            raise MonitorError(f"cannot inspect stateRoot: {exc}") from exc
        if stat.S_ISLNK(state_info.st_mode) or not stat.S_ISDIR(state_info.st_mode):
            raise MonitorError("stateRoot must be a non-symlink private directory")
        if state_info.st_uid not in {0, os.geteuid()} or stat.S_IMODE(state_info.st_mode) & 0o077:
            raise MonitorError("stateRoot must be private (0700) and owned by the supervisor/root")

    candidate = Path(
        tool_path("STARTUP_FACTORY_RELEASE_FEATURE", "release-feature.py")
    ).expanduser()
    if not candidate.is_absolute() or candidate.is_symlink() or not candidate.is_file():
        raise MonitorError(
            "enabled production handoff requires STARTUP_FACTORY_RELEASE_FEATURE to name an absolute, non-symlink external executor"
        )
    resolved = candidate.resolve()
    try:
        resolved.relative_to(project)
    except ValueError:
        pass
    else:
        raise MonitorError(
            "enabled production handoff refuses the repository-local release executor; install the pinned skill outside the target project"
        )

    source_root = resolved.parent.parent
    if resolved != (source_root / RELEASE_SNAPSHOT_FILES["release-feature.py"]).resolve():
        raise MonitorError(
            "STARTUP_FACTORY_RELEASE_FEATURE must name bin/release-feature.py in the external skill install"
        )
    release_env = minimal_release_environment(config)
    snapshot_files = dict(RELEASE_SNAPSHOT_FILES)
    pm_config = validate_protected_config_path(
        pm_config_path
        or Path(
            os.environ.get("STARTUP_FACTORY_PM_CONFIG")
            or source_root / "config" / "project-management.config.md"
        ),
        "project-management config",
    )
    automation_config = validate_protected_config_path(
        automation_config_path
        or Path(
            os.environ.get("STARTUP_FACTORY_AUTOMATION_CONFIG")
            or source_root / "config" / "automation.config.json"
        ),
        "automation config",
    )
    for policy_path, label in (
        (pm_config, "project-management config"),
        (automation_config, "automation config"),
    ):
        try:
            policy_path.relative_to(project)
        except ValueError:
            pass
        else:
            raise MonitorError(f"{label} must live outside the agent repository")
    read_key_values(pm_config)  # Preserve duplicate/config readability checks.
    try:
        tracker_adapter = authority_resolver().configured_tracker_adapter(
            pm_config,
            release_env.get("TRACKER_ADAPTER")
            if "TRACKER_ADAPTER" in release_env
            else None,
        )
    except RuntimeError as exc:
        raise MonitorError(str(exc)) from exc
    release_env["TRACKER_ADAPTER"] = tracker_adapter
    if not isinstance(tracker_adapter, str) or not re.fullmatch(
        r"[A-Za-z][A-Za-z0-9_-]{0,63}", tracker_adapter
    ):
        raise MonitorError("release snapshot requires a valid configured tracker adapter")
    if tracker_adapter not in BUILTIN_TRACKER_ADAPTERS:
        snapshot_files[f"tracker-backend.{tracker_adapter}.py"] = Path(
            "extensions", "tracker-backends", f"{tracker_adapter}.py"
        )

    configured = config.get("trustedCodeDigests")
    if not isinstance(configured, dict) or set(configured) != set(snapshot_files):
        raise MonitorError(
            "trustedCodeDigests must contain the exact protected release helper set"
        )
    policy_sources = {
        "project-management.config.md": pm_config,
        "automation.config.json": automation_config,
        "team.config.md": selected_team_config(project, source_root),
    }
    captured: dict[str, tuple[bytes, str]] = {}
    for name, relative in snapshot_files.items():
        expected_digest = configured.get(name)
        if not isinstance(expected_digest, str) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", expected_digest
        ):
            raise MonitorError(f"external release helper {name} needs a pinned sha256 digest")
        captured[name] = capture_protected_file(
            policy_sources.get(name, source_root / relative),
            f"external release helper {name}",
            expected_digest,
        )

    if dry_run:
        release_env["STARTUP_FACTORY_TEAM_POLICY_SOURCE_ROOT"] = str(source_root)
        release_env["STARTUP_FACTORY_PM_CONFIG"] = str(pm_config)
        release_env["STARTUP_FACTORY_AUTOMATION_CONFIG"] = str(automation_config)
        if "STARTUP_FACTORY_TEAM_CONFIG" in os.environ:
            release_env["STARTUP_FACTORY_TEAM_CONFIG"] = str(policy_sources["team.config.md"])
        return (
            isolated_release_command(resolved.parent, resolved),
            str(config_path.resolve()),
            release_env,
        )

    state_root = private_directory(state_root_path, "stateRoot")
    snapshot_parent = private_directory(
        state_root / "supervisor-entrypoints", "supervisor entrypoint directory"
    )
    snapshot = private_directory(
        snapshot_parent / config_digest.removeprefix("sha256:"),
        "authenticated release snapshot",
    )
    snapshot_directories = {
        (snapshot / relative).parent for relative in snapshot_files.values()
    }
    for directory in sorted(snapshot_directories, key=lambda item: (len(item.parts), str(item))):
        private_directory(directory, "authenticated release snapshot directory")
    for name, relative in snapshot_files.items():
        value, digest = captured[name]
        executable = relative.suffix == ".sh" or name == "release-feature.py"
        install_protected_snapshot(
            snapshot / relative,
            value,
            digest,
            0o500 if executable else 0o400,
            f"authenticated release snapshot {name}",
        )
    snapshot_config = snapshot / "config" / "deployment.config.json"
    install_protected_snapshot(
        snapshot_config,
        raw_config,
        config_digest,
        0o400,
        "authenticated deployment config snapshot",
    )
    release_env["STARTUP_FACTORY_TEAM_POLICY_SOURCE_ROOT"] = str(snapshot)
    release_env["STARTUP_FACTORY_PM_CONFIG"] = str(
        snapshot / RELEASE_SNAPSHOT_FILES["project-management.config.md"]
    )
    release_env["STARTUP_FACTORY_AUTOMATION_CONFIG"] = str(
        snapshot / RELEASE_SNAPSHOT_FILES["automation.config.json"]
    )
    release_env.pop("STARTUP_FACTORY_TEAM_CONFIG", None)
    return (
        isolated_release_command(
            snapshot / "bin",
            snapshot / RELEASE_SNAPSHOT_FILES["release-feature.py"],
        ),
        str(snapshot_config),
        release_env,
    )


RELEASE_JOB_IDENTITY_FIELDS = {
    "jobId",
    "repository",
    "runId",
    "team",
    "featureId",
    "attempt",
    "commandDigest",
}


def command_digest(argv: list[str]) -> str:
    if not argv or any(not isinstance(item, str) or not item for item in argv):
        raise MonitorError("release worker command must be a non-empty string array")
    encoded = json.dumps(
        argv, sort_keys=False, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def release_job_identity(
    entry: dict,
    repository: Path,
    attempt: int,
    release_argv: list[str],
) -> dict:
    if type(attempt) is not int or not 1 <= attempt <= 1_000_000:
        raise MonitorError("release attempt must be an integer from 1 to 1000000")
    material = {
        "repository": str(repository.resolve()),
        "runId": str(entry.get("runId") or ""),
        "team": str(entry.get("team") or ""),
        "featureId": str(entry.get("featureId") or ""),
        "attempt": attempt,
        "commandDigest": command_digest(release_argv),
    }
    job_hash = hashlib.sha256(
        json.dumps(
            material, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()
    return {"jobId": "release-" + job_hash[:32], **material}


def validate_release_job_identity_shape(identity: object) -> dict:
    if not isinstance(identity, dict) or set(identity) != RELEASE_JOB_IDENTITY_FIELDS:
        raise MonitorError("release job identity has an unsupported schema")
    if (
        not isinstance(identity.get("repository"), str)
        or not identity["repository"]
        or not isinstance(identity.get("runId"), str)
        or not identity["runId"]
        or not isinstance(identity.get("team"), str)
        or not identity["team"]
        or not isinstance(identity.get("featureId"), str)
        or not identity["featureId"]
        or type(identity.get("attempt")) is not int
        or not 1 <= identity["attempt"] <= 1_000_000
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", str(identity.get("commandDigest") or ""))
    ):
        raise MonitorError("release job identity does not match its registered run")
    material = {name: identity[name] for name in RELEASE_JOB_IDENTITY_FIELDS - {"jobId"}}
    expected = "release-" + hashlib.sha256(
        json.dumps(
            material, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()[:32]
    if identity.get("jobId") != expected:
        raise MonitorError("release job identity digest mismatch")
    return identity


def validate_release_job_identity(
    identity: object,
    entry: dict,
    repository: Path,
) -> dict:
    validated = validate_release_job_identity_shape(identity)
    if (
        validated["repository"] != str(repository.resolve())
        or validated["runId"] != str(entry.get("runId") or "")
        or validated["team"] != str(entry.get("team") or "")
        or validated["featureId"] != str(entry.get("featureId") or "")
    ):
        raise MonitorError("release job identity does not match its registered run")
    return validated


def acquire_release_result_lock(directory: int) -> None:
    """Bound writer serialization so a stopped worker cannot wedge the monitor."""
    deadline = time.monotonic() + RELEASE_RESULT_LOCK_TIMEOUT_SECONDS
    while True:
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except (BlockingIOError, InterruptedError) as exc:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise MonitorError(
                    "timed out acquiring the release result writer fence"
                ) from exc
            time.sleep(min(RELEASE_RESULT_LOCK_POLL_SECONDS, remaining))


def atomic_private_json(path: Path, value: dict) -> None:
    is_release_result = (
        path.name == "result.json"
        and re.fullmatch(r"release-[0-9a-f]{32}", path.parent.name) is not None
    )
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    descriptor = -1
    directory = -1
    temporary = ""
    try:
        directory = os.open(
            path.parent,
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
        if is_release_result:
            info = os.fstat(directory)
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid not in {0, os.geteuid()}
                or stat.S_IMODE(info.st_mode) != 0o700
            ):
                raise MonitorError("release job directory must be private mode 0700")
            candidate_identity = value.get("identity") if isinstance(value, dict) else None
            if not isinstance(candidate_identity, dict):
                raise MonitorError("release job result has no protected identity")
            validate_release_job_result(value, candidate_identity)
            # result.json is atomically replaced, so its inode cannot be the
            # stable lock target.  The private job-directory inode persists for
            # the whole attempt and is the shared PM/worker writer fence.
            acquire_release_result_lock(directory)

        if path.is_symlink():
            raise MonitorError(f"refusing to replace protected symlink {path}")
        if is_release_result and path.exists():
            current = validate_release_job_result(
                load_private_json(path, "current release job result"),
                value["identity"],
            )
            if (
                current["state"] in {"completed", "cancelled"}
                and current != value
            ):
                raise MonitorError(
                    "refusing to replace an existing terminal release job result"
                )

        descriptor, temporary = tempfile.mkstemp(
            prefix=f".{path.name}.", dir=path.parent
        )
        os.fchmod(descriptor, 0o600)
        offset = 0
        while offset < len(data):
            offset += os.write(descriptor, data[offset:])
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        os.replace(temporary, path)
        temporary = ""
        os.fsync(directory)
    except OSError as exc:
        raise MonitorError(f"cannot protect release job state {path}: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
        if directory >= 0:
            os.close(directory)


def load_private_json(path: Path, label: str) -> dict:
    try:
        info = path.lstat()
    except OSError as exc:
        raise MonitorError(f"cannot inspect {label}: {exc}") from exc
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid not in {0, os.geteuid()}
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise MonitorError(f"{label} must be an owner-only regular file")
    raw, _ = capture_protected_file(path, label)
    try:
        value = strict_json(raw.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise MonitorError(f"{label} is invalid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise MonitorError(f"{label} must be a JSON object")
    return value


def release_jobs_root(lifecycle_root: Path) -> Path:
    return private_directory(lifecycle_root / "release-jobs", "release job root")


def release_job_directory(lifecycle_root: Path, identity: dict) -> Path:
    job_id = str(identity.get("jobId") or "")
    if not re.fullmatch(r"release-[0-9a-f]{32}", job_id):
        raise MonitorError("release job has an unsafe identity")
    return release_jobs_root(lifecycle_root) / job_id


def validate_release_job_result(value: dict, identity: dict) -> dict:
    allowed = {
        "schemaVersion", "identity", "state", "createdAt", "workerPid",
        "startedAt", "heartbeatAt", "releasePid", "releaseMayHaveStartedAt",
        "authorityRevokedAt", "exitCode", "completedAt", "cancelledAt", "timedOut",
        "workerError",
    }
    if set(value) - allowed or value.get("schemaVersion") != 1:
        raise MonitorError("release job result has an unsupported schema")
    if value.get("identity") != identity:
        raise MonitorError("release job result identity mismatch")
    state = value.get("state")
    if state not in ("launching", "running", "completed", "cancelled"):
        raise MonitorError("release job result has an unknown state")
    for field in ("workerPid", "releasePid"):
        if field in value and (
            type(value[field]) is not int or value[field] <= 1
        ):
            raise MonitorError(f"release job result has an unsafe {field}")
    for field in (
        "createdAt", "startedAt", "heartbeatAt", "releaseMayHaveStartedAt",
        "authorityRevokedAt", "completedAt", "cancelledAt"
    ):
        if field in value and (
            not isinstance(value[field], str) or not value[field]
        ):
            raise MonitorError(f"release job result has an invalid {field}")
    if state in {"completed", "cancelled"}:
        if type(value.get("exitCode")) is not int or not isinstance(value.get("completedAt"), str):
            raise MonitorError("terminal release job result is incomplete")
    elif "exitCode" in value or "completedAt" in value:
        raise MonitorError("non-terminal release job result contains terminal fields")
    if "timedOut" in value and value["timedOut"] is not True:
        raise MonitorError("release job timedOut must be true when present")
    if "workerError" in value and not isinstance(value["workerError"], str):
        raise MonitorError("release job workerError must be a string")
    if "authorityRevokedAt" in value and state != "completed":
        raise MonitorError(
            "only a completed release job may carry revoked-authority evidence"
        )
    return value


def read_release_job_result(job_dir: Path, identity: dict) -> dict:
    result = validate_release_job_result(
        load_private_json(job_dir / "result.json", "release job result"), identity
    )
    cancel_path = job_dir / "cancel.json"
    if cancel_path.exists() or cancel_path.is_symlink():
        cancellation = load_private_json(
            cancel_path, "release cancellation request"
        )
        if (
            set(cancellation)
            != {"schemaVersion", "identity", "requestedAt", "reason"}
            or cancellation.get("schemaVersion") != 1
            or cancellation.get("identity") != identity
            or not isinstance(cancellation.get("requestedAt"), str)
            or not cancellation["requestedAt"]
            or cancellation.get("reason")
            not in ("tracker-authority-changed", "run-paused")
        ):
            raise MonitorError("release cancellation request is ambiguous")
        # The request is protected authority evidence in its own right. The
        # worker can finish between the supervisor's non-terminal read and its
        # cancel write, or between its last poll and terminal result write.
        # Never let a later ToDo transition erase that already-observed loss of
        # authority for a terminal attempt.
        if result["state"] == "completed":
            result = dict(result)
            result.setdefault("authorityRevokedAt", cancellation["requestedAt"])
    return result


def reestablish_terminal_release_result_durability(
    job_dir: Path, identity: dict, expected: dict
) -> dict:
    """Make crash-visible terminal evidence durable before tombstone retirement."""
    validate_release_job_directory(job_dir, identity)
    # Keep the immutable on-disk result distinct from the read-time authority
    # view, which may add cancellation evidence from cancel.json.  Durability
    # recovery must republish the exact terminal value that won, never turn a
    # derived view into a second terminal writer.
    raw_result = validate_release_job_result(
        load_private_json(job_dir / "result.json", "release job result"), identity
    )
    revalidated = read_release_job_result(job_dir, identity)
    if (
        revalidated != expected
        or not terminal_release_result_proves_cleanup(raw_result)
    ):
        raise MonitorError(
            "terminal release job result changed before durability recovery"
        )
    # A prior writer may have renamed these exact terminal bytes into place and
    # then crashed (or received an error) before the parent-directory fsync.
    # Republishing the raw value fsyncs its inode and the job directory
    # again.  Any error is deliberately raised before the retained lifecycle
    # tombstone can be forgotten, so a later restart can retry this boundary.
    atomic_private_json(job_dir / "result.json", raw_result)
    validate_release_job_directory(job_dir, identity)
    persisted = read_release_job_result(job_dir, identity)
    if persisted != revalidated:
        raise MonitorError(
            "terminal release job result changed during durability recovery"
        )
    return persisted


def validate_release_job_directory(
    job_dir: Path, identity: dict | None = None
) -> Path:
    if identity is not None and job_dir.name != identity["jobId"]:
        raise MonitorError("release job directory does not match its protected identity")
    try:
        info = job_dir.lstat()
    except OSError as exc:
        raise MonitorError(f"release job directory is unavailable: {exc}") from exc
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid not in {0, os.geteuid()}
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise MonitorError("release job directory must be private mode 0700")
    return job_dir


def last_consumed_release_attempt(entry: dict, repository: Path) -> int:
    last = entry.get("lastReleaseJob")
    if last is None:
        return 0
    required = {"schemaVersion", "identity", "state", "exitCode", "completedAt"}
    allowed = required | {"authorityRevokedAt"}
    if (
        not isinstance(last, dict)
        or not required.issubset(last)
        or not set(last).issubset(allowed)
        or last.get("schemaVersion") != 1
        or last.get("state") not in {"completed", "cancelled"}
        or type(last.get("exitCode")) is not int
        or not isinstance(last.get("completedAt"), str)
        or (
            "authorityRevokedAt" in last
            and (
                not isinstance(last["authorityRevokedAt"], str)
                or not last["authorityRevokedAt"]
                or last.get("state") != "completed"
            )
        )
    ):
        raise MonitorError("last release job metadata is malformed")
    identity = validate_release_job_identity(last.get("identity"), entry, repository)
    return identity["attempt"]


def discover_release_job(
    entry: dict, repository: Path, lifecycle_root: Path
) -> dict | None:
    """Recover a job created before the PM registry's atomic save completed."""
    accounted_attempt = last_consumed_release_attempt(entry, repository)
    registered_attempt = entry.get("releaseAttempt", 0)
    if type(registered_attempt) is not int or not 0 <= registered_attempt <= 1_000_000:
        raise MonitorError("registered release attempt counter is malformed")
    candidates: list[tuple[dict, Path, dict]] = []
    root = release_jobs_root(lifecycle_root)
    try:
        children = sorted(root.iterdir(), key=lambda child: child.name)
    except OSError as exc:
        raise MonitorError(f"cannot enumerate protected release jobs: {exc}") from exc
    for job_dir in children:
        if not re.fullmatch(r"release-[0-9a-f]{32}", job_dir.name):
            raise MonitorError("protected release job root contains an unknown entry")
        validate_release_job_directory(job_dir)
        result_path = job_dir / "result.json"
        if not result_path.exists() and not result_path.is_symlink():
            try:
                if any(job_dir.iterdir()):
                    raise MonitorError(
                        "incomplete release job directory contains unexpected state"
                    )
            except OSError as exc:
                raise MonitorError(
                    f"cannot inspect incomplete release job directory: {exc}"
                ) from exc
            # The supervisor may have stopped between creating the deterministic
            # directory and its initial launch record. It is inert and can only
            # be completed by a future start with the same derived identity.
            continue
        try:
            raw = load_private_json(result_path, "release job result")
        except MonitorError:
            # A protected job directory is authoritative state. Corruption or a
            # half-created foreign entry must stop deployment reconciliation.
            raise
        identity = validate_release_job_identity_shape(raw.get("identity"))
        validate_release_job_directory(job_dir, identity)
        result = validate_release_job_result(raw, identity)
        if (
            identity["repository"] != str(repository.resolve())
            or identity["runId"] != str(entry.get("runId") or "")
            or identity["team"] != str(entry.get("team") or "")
            or identity["featureId"] != str(entry.get("featureId") or "")
            or identity["attempt"] <= accounted_attempt
        ):
            continue
        candidates.append((identity, job_dir, result))
    if len(candidates) > 1:
        raise MonitorError(
            "multiple unconsumed release jobs match one run; refusing ambiguous recovery"
        )
    if not candidates:
        if registered_attempt > accounted_attempt:
            raise MonitorError(
                "release attempt registry has no matching protected job state"
            )
        return None
    identity, _job_dir, result = candidates[0]
    entry["releaseAttempt"] = max(registered_attempt, identity["attempt"])
    entry["releaseJob"] = {
        "schemaVersion": 1,
        "identity": identity,
        "startedAt": str(
            result.get("createdAt")
            or result.get("startedAt")
            or result.get("completedAt")
            or iso_now()
        ),
    }
    entry["releaseJobState"] = "recovered-registry-gap"
    return entry["releaseJob"]


def release_lifecycle_command(
    action: str,
    *,
    lifecycle_root: Path,
    repository: Path,
    identity: dict,
    generation: dict | None = None,
    signal_name: str | None = None,
) -> subprocess.CompletedProcess[str]:
    if action not in {"inspect", "probe", "signal", "terminate", "forget"}:
        raise MonitorError("invalid release lifecycle action")
    argv = [
        str(Path(sys.executable).resolve()),
        "-I", "-S", "-E", "-s",
        str(RELEASE_WORKER.with_name("process-lifecycle.py")),
        action,
        "--root", str(lifecycle_root),
        "--repo", str(repository),
        "--team", identity["team"],
        "--category", "release",
        "--instance", identity["jobId"],
    ]
    input_text: str | None = None
    if generation is not None:
        created_at = generation.get("createdAt")
        launch_token = generation.get("launchToken")
        if (
            not isinstance(created_at, str)
            or not created_at.endswith("Z")
            or not isinstance(launch_token, str)
            or re.fullmatch(r"[0-9a-f]{64}", launch_token) is None
        ):
            raise MonitorError("invalid exact release lifecycle generation")
        argv += ["--expected-created-at", created_at, "--expect-token-stdin"]
        input_text = launch_token + "\n"
    elif action not in {"inspect", "probe"}:
        raise MonitorError("release lifecycle mutation requires an exact generation")
    if action == "signal":
        if signal_name != "TERM":
            raise MonitorError("invalid release lifecycle signal")
        argv += ["--signal", signal_name]
    elif signal_name is not None:
        raise MonitorError("release lifecycle signal supplied for a non-signal action")
    try:
        options = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "env": {
                "PATH": ACTIVE_TRUSTED_PATH,
                "PYTHONNOUSERSITE": "1",
                "PYTHONSAFEPATH": "1",
            },
            "timeout": 10,
            "check": False,
        }
        if input_text is None:
            options["stdin"] = subprocess.DEVNULL
        else:
            options["input"] = input_text
        return subprocess.run(argv, **options)
    except (OSError, subprocess.SubprocessError) as exc:
        raise MonitorError("protected release lifecycle command failed") from exc


RELEASE_LIFECYCLE_RECORD_KEYS = {
    "schemaVersion", "repositoryId", "team", "category", "instance", "kind",
    "pid", "processIdentity", "launchToken", "createdAt", "tmuxSession",
    "tmuxWindow", "tmuxPane", "processGroupId", "sessionId", "tmuxPanePid",
    "auth",
}


def exact_release_lifecycle_generation(
    inspected: subprocess.CompletedProcess[str], identity: dict, release_pid: int
) -> tuple[dict, str]:
    if len(inspected.stdout.encode("utf-8")) > 4096:
        raise MonitorError("protected release lifecycle record is too large")
    try:
        record = strict_json(inspected.stdout)
    except (UnicodeError, ValueError) as exc:
        raise MonitorError("protected release lifecycle record is malformed") from exc
    if (
        not isinstance(record, dict)
        or set(record) != RELEASE_LIFECYCLE_RECORD_KEYS
        or record.get("schemaVersion") != 3
        or record.get("team") != identity["team"]
        or record.get("category") != "release"
        or record.get("instance") != identity["jobId"]
        or record.get("kind") not in {"background", "completed-background"}
        or record.get("pid") != release_pid
        or record.get("processGroupId") != release_pid
        or record.get("sessionId") != release_pid
        or not isinstance(record.get("processIdentity"), str)
        or not record["processIdentity"]
        or not isinstance(record.get("repositoryId"), str)
        or re.fullmatch(r"[0-9a-f]{64}", record["repositoryId"]) is None
        or not isinstance(record.get("launchToken"), str)
        or re.fullmatch(r"[0-9a-f]{64}", record["launchToken"]) is None
        or not isinstance(record.get("createdAt"), str)
        or not record["createdAt"].endswith("Z")
        or not isinstance(record.get("auth"), str)
        or re.fullmatch(r"[0-9a-f]{64}", record["auth"]) is None
        or any(
            record.get(name) is not None
            for name in ("tmuxSession", "tmuxWindow", "tmuxPane", "tmuxPanePid")
        )
    ):
        raise MonitorError(
            "protected release lifecycle record does not match its release PID anchor"
        )
    return (
        {
            "createdAt": record["createdAt"],
            "launchToken": record["launchToken"],
            "pid": record["pid"],
        },
        record["kind"],
    )


def terminal_release_result_proves_cleanup(result: dict) -> bool:
    return (
        result.get("state") in {"completed", "cancelled"}
        and type(result.get("exitCode")) is int
        and isinstance(result.get("completedAt"), str)
        and bool(result["completedAt"])
    )


def forget_release_generation(
    lifecycle_root: Path, repository: Path, identity: dict, generation: dict
) -> None:
    forgotten = release_lifecycle_command(
        "forget", lifecycle_root=lifecycle_root, repository=repository,
        identity=identity, generation=generation
    )
    if forgotten.returncode:
        raise MonitorError("could not retire exact stale release lifecycle record")


def confirm_inspected_release_generation(
    lifecycle_root: Path,
    repository: Path,
    identity: dict,
    result: dict,
    generation: dict,
    release_pid: int,
) -> str | None:
    """Disambiguate exact probe rc=3 without treating record absence as death."""
    inspected = release_lifecycle_command(
        "inspect", lifecycle_root=lifecycle_root, repository=repository,
        identity=identity
    )
    if inspected.returncode == 3:
        if terminal_release_result_proves_cleanup(result):
            return None
        raise MonitorError(
            "protected release lifecycle record disappeared before exact recovery"
        )
    if inspected.returncode != 0:
        raise MonitorError("protected release lifecycle record is invalid")
    observed, kind = exact_release_lifecycle_generation(
        inspected, identity, release_pid
    )
    if observed != generation:
        raise MonitorError(
            "exact protected release lifecycle generation changed while stopping"
        )
    return kind


def stop_orphan_release_group(
    lifecycle_root: Path, repository: Path, identity: dict, result: dict,
    *, retain_record: bool = False,
) -> dict | None:
    inspected = release_lifecycle_command(
        "inspect", lifecycle_root=lifecycle_root, repository=repository,
        identity=identity
    )
    if inspected.returncode == 3:
        # A missing record is safe only before the worker durably admitted that
        # the launch barrier may have opened.  release-worker persists the PID
        # before registration and persists releaseMayHaveStartedAt before the
        # go write, so this covers a crash in the PID -> register window without
        # weakening fail-closed recovery after launch authorization.
        if (
            result.get("releaseMayHaveStartedAt")
            and not terminal_release_result_proves_cleanup(result)
        ):
            raise MonitorError(
                "protected release lifecycle record disappeared before exact recovery"
            )
        return None
    if inspected.returncode != 0:
        raise MonitorError("protected release lifecycle record is invalid")
    release_pid = result.get("releasePid")
    if type(release_pid) is not int or release_pid <= 1:
        raise MonitorError(
            "protected release lifecycle record has no release PID anchor"
        )
    generation, kind = exact_release_lifecycle_generation(
        inspected, identity, release_pid
    )
    if kind == "background":
        probe = release_lifecycle_command(
            "probe", lifecycle_root=lifecycle_root, repository=repository,
            identity=identity, generation=generation
        )
        if probe.returncode not in {0, 3}:
            raise MonitorError(
                "protected release lifecycle identity changed before exact recovery"
            )
        generation_live = probe.returncode == 0
        if not generation_live:
            kind = confirm_inspected_release_generation(
                lifecycle_root, repository, identity, result, generation, release_pid
            )
            if kind is None:
                return None
        if generation_live:
            term = release_lifecycle_command(
                "signal", lifecycle_root=lifecycle_root, repository=repository,
                identity=identity, generation=generation, signal_name="TERM"
            )
            if term.returncode not in {0, 3}:
                raise MonitorError("could not terminate exact stale release process group")
            deadline = time.monotonic() + RELEASE_ORPHAN_TERM_GRACE_SECONDS
            generation_live = term.returncode == 0
            if not generation_live:
                kind = confirm_inspected_release_generation(
                    lifecycle_root, repository, identity, result,
                    generation, release_pid
                )
                if kind is None:
                    return None
            while generation_live and time.monotonic() < deadline:
                probe = release_lifecycle_command(
                    "probe", lifecycle_root=lifecycle_root, repository=repository,
                    identity=identity, generation=generation
                )
                if probe.returncode == 3:
                    generation_live = False
                    kind = confirm_inspected_release_generation(
                        lifecycle_root, repository, identity, result,
                        generation, release_pid
                    )
                    if kind is None:
                        return None
                    break
                if probe.returncode != 0:
                    raise MonitorError(
                        "exact protected release lifecycle generation changed while stopping"
                    )
                time.sleep(0.05)
        if generation_live:
            terminated = release_lifecycle_command(
                "terminate", lifecycle_root=lifecycle_root, repository=repository,
                identity=identity, generation=generation
            )
            if terminated.returncode != 0:
                raise MonitorError("could not terminate exact stale release process group")
    if retain_record:
        return generation
    forget_release_generation(lifecycle_root, repository, identity, generation)
    return None


def result_age_seconds(result: dict) -> float:
    raw = result.get("heartbeatAt") or result.get("startedAt") or result.get("createdAt")
    try:
        stamp = datetime.fromisoformat(str(raw))
    except (TypeError, ValueError) as exc:
        raise MonitorError("release job liveness timestamp is invalid") from exc
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return max(0.0, (utc_now() - stamp).total_seconds())


def recover_stale_release_job(
    entry: dict,
    repository: Path,
    lifecycle_root: Path,
    identity: dict,
    job_dir: Path,
    result: dict,
) -> dict:
    if result["state"] == "launching":
        stale = result_age_seconds(result) > RELEASE_WORKER_LAUNCH_GRACE_SECONDS
    elif result["state"] == "running":
        stale = result_age_seconds(result) > RELEASE_WORKER_HEARTBEAT_STALE_SECONDS
    else:
        return result
    if not stale:
        return result
    request_release_job_cancel(job_dir, identity, "run-paused")
    # Keep the authenticated dead/completed record until the recovered terminal
    # result is durable.  If this monitor dies at either boundary, the next pass
    # can recover from the tombstone or trust the already-terminal result.
    generation = stop_orphan_release_group(
        lifecycle_root, repository, identity, result, retain_record=True
    )
    release_may_have_started = bool(result.get("releaseMayHaveStartedAt"))
    recovered = {
        "schemaVersion": 1,
        "identity": identity,
        "state": "completed" if release_may_have_started else "cancelled",
        "exitCode": 125 if release_may_have_started else 130,
        "completedAt": iso_now(),
        "workerError": (
            "detached release worker lost liveness after launch; deployment outcome requires reconciliation"
            if release_may_have_started
            else "detached release worker lost liveness before launch"
        ),
    }
    if release_may_have_started:
        recovered["releaseMayHaveStartedAt"] = result["releaseMayHaveStartedAt"]
        recovered["authorityRevokedAt"] = iso_now()
    else:
        recovered["cancelledAt"] = iso_now()
    if "releasePid" in result:
        # Preserve the private PID anchor in the durable terminal result.  If
        # this monitor dies before exact forget, the next pass can still bind
        # the retained authenticated tombstone to the same guardian.
        recovered["releasePid"] = result["releasePid"]
    atomic_private_json(job_dir / "result.json", recovered)
    if generation is not None:
        forget_release_generation(
            lifecycle_root, repository, identity, generation
        )
    entry["releaseJobState"] = "recovered-stale-worker"
    return recovered


def active_release_job(entry: dict, repository: Path, lifecycle_root: Path) -> tuple[dict, Path, dict] | None:
    metadata = entry.get("releaseJob")
    if metadata is None:
        metadata = discover_release_job(entry, repository, lifecycle_root)
        if metadata is None:
            return None
    if (
        not isinstance(metadata, dict)
        or set(metadata) != {"schemaVersion", "identity", "startedAt"}
        or metadata.get("schemaVersion") != 1
        or not isinstance(metadata.get("startedAt"), str)
    ):
        raise MonitorError("registered release job metadata is malformed")
    identity = validate_release_job_identity(metadata.get("identity"), entry, repository)
    job_dir = release_job_directory(lifecycle_root, identity)
    validate_release_job_directory(job_dir, identity)
    result = read_release_job_result(job_dir, identity)
    if terminal_release_result_proves_cleanup(result):
        # A visible terminal result may come from a writer that crashed after
        # rename but before its parent-directory fsync.  Revalidate and
        # identically republish it before completing idempotent retirement in
        # the terminal-result -> forget window.
        result = reestablish_terminal_release_result_durability(
            job_dir, identity, result
        )
        stop_orphan_release_group(
            lifecycle_root, repository, identity, result
        )
    else:
        result = recover_stale_release_job(
            entry, repository, lifecycle_root, identity, job_dir, result
        )
    return identity, job_dir, result


def start_or_attach_release_job(
    entry: dict,
    *,
    repository: Path,
    lifecycle_root: Path,
    release_argv: list[str],
    release_environment: dict[str, str],
) -> tuple[dict, Path, dict]:
    previous_attempt = entry.get("releaseAttempt", 0)
    if type(previous_attempt) is not int or not 0 <= previous_attempt < 1_000_000:
        raise MonitorError("registered release attempt counter is malformed")
    existing = active_release_job(entry, repository, lifecycle_root)
    if existing is not None:
        identity, job_dir, result = existing
        if identity["commandDigest"] != command_digest(release_argv):
            raise MonitorError("release command changed while a detached job is active")
        return existing

    attempt = previous_attempt + 1
    identity = release_job_identity(entry, repository, attempt, release_argv)
    job_dir = release_job_directory(lifecycle_root, identity)
    created = False
    try:
        job_dir.mkdir(mode=0o700)
        created = True
    except FileExistsError:
        info = job_dir.lstat()
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISDIR(info.st_mode)
            or info.st_uid not in {0, os.geteuid()}
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise MonitorError("existing release job directory is unsafe")
    result_path = job_dir / "result.json"
    if not created and not result_path.exists() and not result_path.is_symlink():
        try:
            if any(job_dir.iterdir()):
                raise MonitorError(
                    "incomplete release job directory contains unexpected state"
                )
        except OSError as exc:
            raise MonitorError(f"cannot inspect incomplete release job: {exc}") from exc
        created = True
    if created:
        atomic_private_json(
            result_path,
            {
                "schemaVersion": 1,
                "identity": identity,
                "state": "launching",
                "createdAt": iso_now(),
            },
        )
    result = read_release_job_result(job_dir, identity)
    entry["releaseAttempt"] = attempt
    entry["releaseJob"] = {
        "schemaVersion": 1,
        "identity": identity,
        "startedAt": str(result.get("createdAt") or result.get("startedAt") or iso_now()),
    }

    worker_process: subprocess.Popen | None = None
    if created:
        worker_log = job_dir / "worker.log"
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(worker_log, flags, 0o600)
        except OSError as exc:
            raise MonitorError(f"cannot open protected release worker log: {exc}") from exc
        worker_argv = [
            str(Path(sys.executable).resolve()),
            "-I", "-S", "-E", "-s",
            str(RELEASE_WORKER),
            "--result", str(result_path),
            "--log", str(job_dir / "release.log"),
            "--timeout", str(RELEASE_TIMEOUT_SECONDS),
            "--identity-json", json.dumps(identity, sort_keys=True, separators=(",", ":")),
            "--lifecycle-root", str(lifecycle_root),
            "--repository", str(repository),
            "--",
            *release_argv,
        ]
        try:
            worker_process = subprocess.Popen(
                worker_argv,
                cwd=repository,
                env=release_environment,
                stdin=subprocess.DEVNULL,
                stdout=descriptor,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as exc:
            atomic_private_json(
                result_path,
                {
                    "schemaVersion": 1,
                    "identity": identity,
                    "state": "completed",
                    "createdAt": result.get("createdAt", iso_now()),
                    "exitCode": 125,
                    "completedAt": iso_now(),
                    "workerError": "detached release worker could not start",
                },
            )
            raise MonitorError("detached release worker could not start") from exc
        finally:
            os.close(descriptor)

    deadline = time.monotonic() + (RELEASE_WORKER_INLINE_GRACE_SECONDS if created else 0)
    while True:
        result = read_release_job_result(job_dir, identity)
        if result["state"] in {"completed", "cancelled"} or time.monotonic() >= deadline:
            break
        if worker_process is not None and worker_process.poll() is not None:
            time.sleep(0.05)
        else:
            time.sleep(0.05)
    if result["state"] == "launching":
        try:
            created_at = datetime.fromisoformat(str(result["createdAt"]))
            if created_at.tzinfo is None:
                created_at = created_at.replace(tzinfo=timezone.utc)
        except (KeyError, TypeError, ValueError) as exc:
            raise MonitorError("release job launch timestamp is invalid") from exc
        if (utc_now() - created_at).total_seconds() > RELEASE_WORKER_LAUNCH_GRACE_SECONDS:
            raise MonitorError("detached release worker never established its running state")
    return identity, job_dir, result


def request_release_job_cancel(job_dir: Path, identity: dict, reason: str) -> None:
    if reason not in {"tracker-authority-changed", "run-paused"}:
        raise MonitorError("unsupported release cancellation reason")
    path = job_dir / "cancel.json"
    expected = {
        "schemaVersion": 1,
        "identity": identity,
        "requestedAt": iso_now(),
        "reason": reason,
    }
    if path.exists() or path.is_symlink():
        current = load_private_json(path, "release cancellation request")
        if (
            current.get("schemaVersion") != 1
            or current.get("identity") != identity
            or current.get("reason") not in {"tracker-authority-changed", "run-paused"}
        ):
            raise MonitorError("existing release cancellation request is ambiguous")
        return
    atomic_private_json(path, expected)


def finish_release_job(entry: dict, result: dict, *, authority_valid: bool) -> None:
    entry.pop("releaseJob", None)
    entry.pop("releaseJobState", None)
    entry["lastReleaseJob"] = {
        "schemaVersion": 1,
        "identity": result["identity"],
        "state": result["state"],
        "exitCode": result["exitCode"],
        "completedAt": result["completedAt"],
    }
    if "authorityRevokedAt" in result:
        entry["lastReleaseJob"]["authorityRevokedAt"] = result[
            "authorityRevokedAt"
        ]
    entry["lastReconciledAt"] = iso_now()
    if result["state"] == "cancelled":
        entry["state"] = "running" if entry.get("eligibility") == "eligible" else "paused"
        return
    if "authorityRevokedAt" in result or not authority_valid:
        entry["state"] = "deployment-blocked"
        raise MonitorError(
            "production release overlapped revoked tracker authority; protected reconciliation is required"
        )
    if result["exitCode"] == 0:
        entry["state"] = "deployed"
        entry["deployedAt"] = iso_now()
    elif result["exitCode"] == 4:
        entry["state"] = "awaiting-deployment"
    else:
        entry["state"] = "deployment-blocked"
        raise MonitorError(
            f"production release for {safe_log_value(entry.get('featureId'))} stopped with exit {result['exitCode']}"
        )


def resolve_status_kinds(automation: dict, key: str) -> tuple[list[str], list[str]]:
    """Resolve adapter-neutral task status kinds to canonical board names."""
    board = load_json(SKILL_DIR / "config" / "statuses.config.json", "status config")
    kinds = automation.get(key)
    if not isinstance(kinds, list) or not kinds:
        raise MonitorError(f"{key} must be a non-empty list of task status kinds")
    if any(not isinstance(kind, str) or not kind or kind != kind.strip() for kind in kinds):
        raise MonitorError(f"{key} must contain canonical non-empty task status kinds")
    if len(set(kinds)) != len(kinds):
        raise MonitorError(f"{key} must not contain duplicate task status kinds")
    by_kind: dict[str, list[str]] = defaultdict(list)
    for status in board.get("tasks", {}).get("statuses", []):
        if status.get("kind"):
            by_kind[str(status["kind"])].append(str(status.get("name")))
    names: list[str] = []
    for kind in kinds:
        matches = by_kind.get(kind, [])
        if len(matches) != 1:
            raise MonitorError(f"status kind '{kind}' must resolve to exactly one [task] status (found {matches})")
        names.append(matches[0])
    return kinds, names


def validate_blocked_task_policy(automation: dict) -> None:
    """Require the non-negotiable human-controlled, task-scoped hold policy."""
    policy = automation.get("blockedTaskPolicy")
    if not isinstance(policy, dict):
        raise MonitorError("blockedTaskPolicy must be an object")
    required = {
        "scope": "task",
        "exitAuthority": "human",
        "automaticResume": False,
        "resumeFromKind": "queued",
        "dependentPropagation": "lead-confirmed-just-in-time",
        "continueIndependentWork": True,
        "refreshAllCommunication": True,
        "freshAttemptOnResume": True,
    }
    missing = sorted(set(required) - set(policy))
    unknown = sorted(set(policy) - set(required))
    if missing:
        raise MonitorError(
            "blockedTaskPolicy is missing required setting(s): " + ", ".join(missing)
        )
    if unknown:
        raise MonitorError(
            "blockedTaskPolicy contains unknown setting(s): " + ", ".join(unknown)
        )
    for key, expected in required.items():
        actual = policy[key]
        if type(actual) is not type(expected) or actual != expected:
            expected_text = json.dumps(expected, separators=(",", ":"))
            raise MonitorError(
                f"blockedTaskPolicy.{key} must be {expected_text} for autonomous delivery"
            )


def resolve_portfolio_policy(automation: dict) -> tuple[list[str], frozenset[str]]:
    """Validate observation/launch separation and return canonical status names."""
    if "scanStatusKinds" in automation:
        raise MonitorError(
            "scanStatusKinds was replaced by observeStatusKinds and launchStatusKinds"
        )
    observe_kinds, observe_names = resolve_status_kinds(automation, "observeStatusKinds")
    launch_kinds, launch_names = resolve_status_kinds(automation, "launchStatusKinds")
    if set(observe_kinds) != {"queued", "blocked"} or len(observe_kinds) != 2:
        raise MonitorError(
            "observeStatusKinds must contain exactly queued and blocked"
        )
    if launch_kinds != ["queued"]:
        raise MonitorError("launchStatusKinds must contain only queued")
    if not set(launch_names).issubset(observe_names):
        raise MonitorError("launchStatusKinds must be a subset of observeStatusKinds")
    validate_blocked_task_policy(automation)
    return observe_names, frozenset(launch_names)


def has_launch_eligible_task(items: list[dict], launch_statuses: frozenset[str]) -> bool:
    """Return whether an authoritative normalized snapshot contains queued work."""
    eligible = False
    if not all(isinstance(item, dict) for item in items):
        raise MonitorError("tracker task record must be an object")
    from task_metadata import triage_tasks

    board = load_json(SKILL_DIR / "config" / "statuses.config.json", "status config")
    intake = triage_tasks(items, board)
    for item in items:
        status = item.get("status")
        if not isinstance(status, str) or not status or status != status.strip():
            raise MonitorError("tracker task status must be a canonical non-empty name")
        if status in launch_statuses:
            identifier = str(item.get("taskId") or "")
            result = intake[identifier]
            if result["decision"] == "ready":
                eligible = True
            else:
                print(f"pm-agent: deferred {safe_log_value(identifier)} "
                      f"({result['decision']}, {result['reason']})")
    return eligible


def ignored_task_labels(automation: dict, config_path: Path) -> tuple[str, ...]:
    """Return canonical case-insensitive labels excluded from autonomous work."""
    del automation  # The resolver re-reads the authenticated config path.
    ambient = (
        os.environ.get("STARTUP_FACTORY_IGNORED_TASK_LABELS_JSON")
        if "STARTUP_FACTORY_IGNORED_TASK_LABELS_JSON" in os.environ
        else None
    )
    try:
        labels = authority_resolver().configured_ignored_labels(config_path, ambient)
    except RuntimeError as exc:
        raise MonitorError(str(exc)) from exc
    return tuple(label.casefold() for label in labels)


def partition_automated_tasks(
    items: list[dict], ignored_labels: tuple[str, ...]
) -> tuple[list[dict], list[dict]]:
    """Split normalized tracker records into autonomous and human-owned work."""
    ignored = set(ignored_labels)
    automated: list[dict] = []
    human_owned: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            raise MonitorError("tracker task record must be an object")
        labels = item.get("labels")
        if not isinstance(labels, list) or any(not isinstance(label, str) for label in labels):
            raise MonitorError("tracker task labels must be a list of label names")
        canonical = {label.strip().casefold() for label in labels}
        if any(not label for label in canonical):
            raise MonitorError("tracker task labels must not contain empty names")
        (human_owned if canonical & ignored else automated).append(item)
    return automated, human_owned


def feature_status_for_kind(kind: str) -> str:
    board = load_json(SKILL_DIR / "config" / "statuses.config.json", "status config")
    matches = [
        str(status.get("name"))
        for status in board.get("features", {}).get("statuses", [])
        if status.get("kind") == kind and not status.get("terminal")
    ]
    if len(matches) != 1:
        raise MonitorError(
            f"feature status kind '{kind}' must resolve to exactly one non-terminal status (found {matches})"
        )
    return matches[0]


def reopen_feature(
    project: Path,
    env: dict[str, str],
    feature_id: str,
    *,
    dry_run: bool,
    outcome_source: str | None = None,
) -> str:
    target = feature_status_for_kind("queued")
    if dry_run:
        print(
            f"plan: would reopen terminal feature {safe_log_value(feature_id)} to [{target}] "
            "before generation dispatch"
        )
        return target
    broker_env = dict(env)
    broker_env["STARTUP_FACTORY_PM_SUPERVISOR"] = "1"
    run(
        [
            tool_path("STARTUP_FACTORY_TRACKER_OPS", "tracker-ops.sh"),
            "feature-reopen",
            feature_id,
            target,
            *(["--outcome-source", outcome_source] if outcome_source else []),
        ],
        cwd=project,
        env=broker_env,
        label=f"feature reopen for {safe_log_value(feature_id)}",
    )
    return target


def revision_key(raw: object) -> tuple[int, object] | None:
    """Return a comparable chronological/revision key, or None if ordering is unsafe."""
    if raw is None or isinstance(raw, bool):
        return None
    value = str(raw).strip()
    if not value:
        return None
    try:
        return (1, int(value))
    except ValueError:
        pass
    markdown_offset = re.fullmatch(r"markdown-offset:(\d+)", value)
    if markdown_offset:
        return (1, int(markdown_offset.group(1)))
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return (2, parsed.timestamp())
    except ValueError:
        return None


def latest_metadata(items: list[dict], key: str) -> tuple[str | None, str | None]:
    """Resolve the newest explicit metadata occurrence without trusting scan order."""
    pattern = re.compile(
        r"^\s*" + re.escape(key) + r"\s*:\s*([^\r\n#]+?)\s*$",
        re.IGNORECASE | re.MULTILINE,
    )
    occurrences: list[tuple[tuple[int, object], str]] = []
    unordered = False
    for item in items:
        # A tracker issue's updatedAt normally changes for status/assignee edits,
        # so it cannot prove when description metadata itself was authored.
        # Treat descriptions as the baseline. Subsequent routing changes belong
        # in timestamped/revisioned comments, which every unattended adapter
        # must export exhaustively.
        sources: list[tuple[str, object]] = [
            (str(item.get("description") or ""), "baseline")
        ]
        for comment in item.get("comments") or []:
            if not isinstance(comment, dict):
                continue
            revision = comment.get("revision")
            # A Markdown comment can carry an advisory time alongside its file offset.
            if not (isinstance(revision, str) and revision.startswith("markdown-offset:")):
                revision = comment.get("updatedAt") or comment.get("createdAt") or revision
            sources.append(
                (
                    str(comment.get("body") or ""),
                    revision,
                )
            )
        for text, raw_revision in sources:
            matches = list(pattern.finditer(text))
            if not matches:
                continue
            order = (0, 0) if raw_revision == "baseline" else revision_key(raw_revision)
            if order is None:
                unordered = True
            else:
                # Array and line order are serialization details, not evidence
                # that one value superseded another at the same revision. Keep
                # every value so a tied contradiction fails closed. Repeated
                # identical values remain harmless.
                occurrences.extend(
                    (order, match.group(1).strip().lower()) for match in matches
                )
    if unordered:
        return None, f"{key} metadata lacks a sortable timestamp/revision"
    if not occurrences:
        return None, None
    newest = max(order for order, _ in occurrences)
    newest_values = {value for order, value in occurrences if order == newest}
    if len(newest_values) != 1:
        return None, f"conflicting latest {key} metadata: " + ", ".join(sorted(newest_values))
    return next(iter(newest_values)), None


def route(items: list[dict], config: dict) -> tuple[str | None, str | None]:
    metadata = config.get("metadata") or {}
    opt_key = str(metadata.get("optInKey") or "automation")
    preset_key = str(metadata.get("teamPresetKey") or "team-preset")
    opt_value, opt_error = latest_metadata(items, opt_key)
    if opt_error:
        return None, opt_error
    if opt_value not in {None, "enabled", "disabled"}:
        return None, f"unknown {opt_key} metadata value: {opt_value} (accepted: enabled, disabled)"
    if opt_value == "disabled":
        return None, "automation disabled by [task] metadata"
    if config.get("requireMetadataOptIn") and opt_value != "enabled":
        return None, "automation opt-in metadata is required"
    preset, preset_error = latest_metadata(items, preset_key)
    if preset_error:
        return None, preset_error
    allowed = set(config.get("allowedTeamPresets") or [])
    preset = preset or str(config.get("defaultTeamPreset") or "")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", preset or "") or preset not in allowed:
        return None, f"unknown or disallowed team preset: {preset or '<empty>'}"
    if not (SKILL_DIR / "teams" / f"{preset}.md").is_file():
        return None, f"team preset has no definition: {preset}"
    return preset, None


def route_failure_needs_escalation(reason: str) -> bool:
    return reason not in {
        "automation disabled by [task] metadata",
        "automation opt-in metadata is required",
    }


def pause_registered_run(entry: dict, reason: str, *, out_of_scope: bool = False) -> None:
    """Persist an execution pause without losing the state to resume from."""
    state = str(entry.get("state") or "discovered")
    if state != "deployed" and state != "paused":
        entry["resumeState"] = state
        entry["state"] = "paused"
        entry["pausedAt"] = iso_now()
    entry["eligibility"] = "out-of-scope" if out_of_scope else "paused"
    entry["pauseReason"] = safe_log_value(reason, 240)
    entry["eligibilityCheckedAt"] = iso_now()


def resume_registered_run(entry: dict) -> None:
    """Resume only when a fresh scan proves the original immutable route eligible."""
    entry["eligibility"] = "eligible"
    entry["eligibilityCheckedAt"] = iso_now()
    entry.pop("pauseReason", None)
    if entry.get("state") == "paused":
        entry["state"] = str(entry.pop("resumeState", None) or "discovered")
        entry["resumedAt"] = iso_now()


def safe_run_identity(
    feature_id: str, title: str | None, prefix: str, generation: int = 1
) -> tuple[str, str]:
    if type(generation) is not int or generation < 1:
        raise MonitorError("generation must be a positive integer")
    digest = hashlib.sha256(feature_id.encode()).hexdigest()
    source = title or "feature"
    slug = re.sub(r"[^a-z0-9]+", "-", source.lower()).strip("-")[:24] or "feature"
    clean_prefix = re.sub(r"[^a-z0-9-]+", "-", prefix.lower()).strip("-")[:20].rstrip("-")
    if not clean_prefix:
        clean_prefix = "factory"
    base_team = f"{clean_prefix}-{slug}-{digest[:10]}"[:63].rstrip("-")
    if generation == 1:
        run_id = digest[:20]
        team = base_team
    else:
        run_id = hashlib.sha256(
            (feature_id + "\0generation:" + str(generation)).encode()
        ).hexdigest()[:20]
        suffix = f"-g{generation}"
        team = base_team[: 63 - len(suffix)].rstrip("-") + suffix
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", team):
        raise MonitorError("generated an unsafe team identifier")
    return run_id, team


def safe_log_value(value: object, limit: int = 160) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(value)).strip()[:limit] or "<empty>"


def escalation_body(reason: str) -> str:
    reason = safe_log_value(reason, 240)
    return (
        "[escalation]\n"
        "question: Which configured team preset should own this [feature]?\n"
        f"context: Portfolio automation stopped before launch because {reason}.\n"
        "options:\n"
        "- Add one valid team-preset metadata line; the next pass will launch it.\n"
        "- Set automation: disabled; the supervisor will leave the [feature] untouched.\n"
        "default-if-silent: do not execute; remain blocked\n\n"
        "— pm-agent"
    )


def failure_escalation_body(kind: str) -> str:
    # Intentionally omit raw exceptions, paths, command output, and identifiers.
    return (
        "[escalation]\n"
        "question: Should the team lead retry after inspecting the protected supervisor logs?\n"
        f"context: {safe_log_value(kind, 120)}. No production action was authorized by this comment.\n"
        "options:\n"
        "- Correct the configuration or failed gate, then let the next supervisor pass retry.\n"
        "- Set automation: disabled while a human investigates.\n"
        "default-if-silent: do not bypass the failed gate; remain blocked\n\n"
        "— pm-agent"
    )


def post_once(task_id: str, delivery_id: str, body: str, *, root: Path, env: dict[str, str]) -> None:
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as handle:
        handle.write(body)
        body_path = Path(handle.name)
    try:
        run(
            [tool_path("STARTUP_FACTORY_TRACKER_OPS", "tracker-ops.sh"), "comment-once", task_id, delivery_id, str(body_path)],
            cwd=root,
            env=env,
            label=f"escalation on {safe_log_value(task_id)}",
        )
    finally:
        body_path.unlink(missing_ok=True)


def escalate_routing_failure(
    feature_id: str,
    items: list[dict],
    reason: str,
    *,
    root: Path,
    env: dict[str, str],
    dry_run: bool,
) -> None:
    if not route_failure_needs_escalation(reason):
        return
    if dry_run:
        print(f"plan: would post routing escalation for feature {safe_log_value(feature_id)}")
        return
    task_id = min(
        (str(item.get("taskId")) for item in items if item.get("taskId")),
        default="",
    )
    if not task_id:
        print("pm-agent: cannot escalate routing failure without a taskId", file=sys.stderr)
        return
    delivery = "pm-route-" + hashlib.sha256((feature_id + reason).encode()).hexdigest()[:20]
    post_once(task_id, delivery, escalation_body(reason), root=root, env=env)


def resolve_base_commit(project: Path, base_ref: str, env: dict[str, str]) -> str:
    commit = run(
        git_argv("rev-parse", "--verify", f"{base_ref}^{{commit}}"),
        cwd=project,
        env=unprivileged_git_environment(env),
        label="base ref lookup",
    ).stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise MonitorError("base ref did not resolve to a full commit hash")
    return commit


def filesystem_identity(path: Path, label: str) -> str:
    try:
        info = path.lstat()
    except OSError as exc:
        raise MonitorError(f"cannot inspect {label}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise MonitorError(f"{label} must be a non-symlink directory")
    return f"{info.st_dev}:{info.st_ino}"


def git_is_ancestor(project: Path, ancestor: str, descendant: str, env: dict[str, str], label: str) -> bool:
    try:
        result = subprocess.run(
            git_argv("merge-base", "--is-ancestor", ancestor, descendant),
            cwd=project,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=COMMAND_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        raise MonitorError(f"{label} exceeded its operation deadline") from exc
    if result.returncode not in {0, 1}:
        raise MonitorError(f"{label} failed")
    return result.returncode == 0


def ensure_worktree(
    project: Path,
    run_path: Path,
    team: str,
    base_ref: str,
    base_commit: str,
    env: dict[str, str],
    *,
    start_commit: str | None = None,
    predecessor_team: str | None = None,
) -> dict[str, str]:
    git_env = unprivileged_git_environment(env)
    if not re.fullmatch(r"[0-9a-f]{40}", base_commit):
        raise MonitorError("registered run has an invalid immutable base commit")
    base_tip = resolve_base_commit(project, base_ref, env)
    if not git_is_ancestor(
        project, base_commit, base_tip, git_env, "base ancestry check"
    ):
        raise MonitorError("trusted base ref no longer contains the registered immutable base commit")
    start_commit = start_commit or base_commit
    if not re.fullmatch(r"[0-9a-f]{40}", start_commit):
        raise MonitorError("registered run has an invalid immutable start commit")
    if not git_is_ancestor(
        project, base_commit, start_commit, git_env, "generation ancestry check"
    ):
        raise MonitorError("generation start commit does not descend from the registered immutable base commit")
    if predecessor_team is not None and not re.fullmatch(
        r"[a-z0-9][a-z0-9-]{0,62}", predecessor_team
    ):
        raise MonitorError("registered run has an unsafe predecessor team identifier")
    try:
        branch = subprocess.run(
            git_argv("show-ref", "--verify", "--quiet", f"refs/heads/{team}"),
            cwd=project, env=git_env,
            timeout=COMMAND_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        raise MonitorError("feature branch lookup exceeded its operation deadline") from exc
    if run_path.exists() and branch.returncode:
        if not predecessor_team:
            raise MonitorError(
                f"pre-existing integration workspace {run_path} has no source feature branch '{team}'"
            )
        observed_branch = run(
            git_argv("branch", "--show-current"), cwd=run_path, env=git_env,
            label="predecessor integration worktree branch check",
        ).stdout.strip()
        observed_commit = run(
            git_argv("rev-parse", "--verify", "HEAD^{commit}"), cwd=run_path, env=git_env,
            label="predecessor integration worktree commit check",
        ).stdout.strip()
        dirty = run(
            git_argv("status", "--porcelain", "--untracked-files=no", "--ignore-submodules=all"),
            cwd=run_path,
            env=git_env,
            label="predecessor integration worktree clean check",
        ).stdout.strip()
        if observed_branch != predecessor_team or observed_commit != start_commit or dirty:
            raise MonitorError(
                "generation workspace cannot rotate: predecessor branch/commit/cleanliness does not match the deployed run"
            )
        run(
            git_argv("switch", "-c", team, start_commit),
            cwd=run_path,
            env=git_env,
            label="generation feature branch creation",
        )
        branch = subprocess.CompletedProcess([], 0)
    if not run_path.exists() and not branch.returncode:
        raise MonitorError(
            f"pre-existing unregistered feature branch '{team}' cannot seed an autonomous run"
        )
    if branch.returncode:
        run(
            git_argv("branch", team, start_commit),
            cwd=project,
            env=git_env,
            label="feature branch creation",
        )
    expected_commit = run(
        git_argv("rev-parse", "--verify", f"refs/heads/{team}^{{commit}}"),
        cwd=project, env=git_env, label="feature branch commit lookup",
    ).stdout.strip()
    if not git_is_ancestor(
        project, base_commit, expected_commit, git_env, "feature ancestry check"
    ):
        raise MonitorError("feature branch does not descend from the registered immutable base commit")
    if not git_is_ancestor(
        project, start_commit, expected_commit, git_env, "generation start ancestry check"
    ):
        raise MonitorError("feature branch does not descend from its immutable generation start commit")

    if not run_path.exists():
        run_path.parent.mkdir(parents=True, exist_ok=True)
        run(
            git_argv("worktree", "add", str(run_path), team),
            cwd=project, env=git_env, label="integration worktree creation",
        )

    project_common_raw = run(
        git_argv("rev-parse", "--git-common-dir"), cwd=project, env=git_env,
        label="project Git common-directory lookup",
    ).stdout.strip()
    run_common_raw = run(
        git_argv("rev-parse", "--git-common-dir"), cwd=run_path, env=git_env,
        label="integration worktree common-directory lookup",
    ).stdout.strip()
    project_common = Path(project_common_raw)
    if not project_common.is_absolute():
        project_common = project / project_common
    run_common = Path(run_common_raw)
    if not run_common.is_absolute():
        run_common = run_path / run_common
    if project_common.resolve() != run_common.resolve():
        raise MonitorError(
            f"integration worktree {run_path} does not belong to the project Git common directory"
        )
    git_dir_raw = run(
        git_argv("rev-parse", "--git-dir"), cwd=run_path, env=git_env,
        label="integration worktree Git-directory lookup",
    ).stdout.strip()
    git_dir = Path(git_dir_raw)
    if not git_dir.is_absolute():
        git_dir = run_path / git_dir
    git_dir = git_dir.resolve()

    observed_root = Path(
        run(
            git_argv("rev-parse", "--show-toplevel"), cwd=run_path, env=git_env,
            label="integration worktree root lookup",
        ).stdout.strip()
    ).resolve()
    if observed_root != run_path.resolve():
        raise MonitorError(
            f"integration worktree {run_path} resolves to a different Git worktree root"
        )
    observed_branch = run(
        git_argv("branch", "--show-current"), cwd=run_path, env=git_env,
        label="integration worktree branch check",
    ).stdout.strip()
    if observed_branch != team:
        raise MonitorError(
            f"integration worktree {run_path} is on '{observed_branch}', expected '{team}'"
        )
    observed_commit = run(
        git_argv("rev-parse", "--verify", "HEAD^{commit}"), cwd=run_path, env=git_env,
        label="integration worktree commit check",
    ).stdout.strip()
    if observed_commit != expected_commit:
        raise MonitorError(
            f"integration worktree {run_path} HEAD does not match the project feature branch"
        )

    try:
        registry = subprocess.run(
            git_argv("worktree", "list", "--porcelain", "-z"),
            cwd=project,
            env=git_env,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        raise MonitorError(
            "project worktree registration lookup exceeded its operation deadline"
        ) from exc
    if registry.returncode:
        raise MonitorError("project worktree registration lookup failed")
    records: list[dict[str, str]] = []
    for block in registry.stdout.split("\0\0"):
        record: dict[str, str] = {}
        for field in block.split("\0"):
            key, separator, value = field.partition(" ")
            if separator and key in {"worktree", "HEAD", "branch"}:
                record[key] = value
        if record:
            records.append(record)
    matching = [
        record for record in records
        if record.get("worktree")
        and Path(record["worktree"]).resolve() == run_path.resolve()
    ]
    expected_branch = f"refs/heads/{team}"
    if (
        len(matching) != 1
        or matching[0].get("branch") != expected_branch
        or matching[0].get("HEAD") != expected_commit
    ):
        raise MonitorError(
            f"integration worktree {run_path} is not registered to {expected_branch} at the expected commit"
        )
    common_dir = run_common.resolve()
    return {
        "gitDir": str(git_dir),
        "gitDirId": filesystem_identity(git_dir, "integration worktree Git directory"),
        "gitCommonDir": str(common_dir),
        "gitCommonDirId": filesystem_identity(common_dir, "project Git common directory"),
        "head": expected_commit,
    }


def terminal_task_names() -> set[str]:
    board = load_json(SKILL_DIR / "config" / "statuses.config.json", "status config")
    return {
        str(status["name"])
        for status in board.get("tasks", {}).get("statuses", [])
        if status.get("terminal") and status.get("requiresCommit")
    }


def all_integrated(snapshot: Path) -> bool:
    try:
        payload = load_json(snapshot, "tracker snapshot")
    except MonitorError:
        return False
    tasks = payload.get("tasks") or []
    terminal = terminal_task_names()
    return bool(tasks) and bool(terminal) and all(task.get("status") in terminal for task in tasks)


def reconcile_run(
    entry: dict,
    *,
    project: Path,
    automation_root: Path,
    lifecycle_root: Path,
    env: dict[str, str],
    release_command: list[str] | None,
    deployment_config: str | None,
    release_environment: dict[str, str] | None,
    dry_run: bool,
) -> None:
    if entry.get("state") == "paused" or entry.get("eligibility") != "eligible":
        raise MonitorError("refusing to reconcile a paused or out-of-scope registered run")
    feature_id = str(entry.get("featureId") or "")
    team = str(entry.get("team") or "")
    preset = str(entry.get("preset") or "")
    base_ref = str(entry.get("baseRef") or "")
    base_commit = str(entry.get("baseCommit") or "")
    start_commit = str(entry.get("startCommit") or base_commit)
    if not feature_id:
        raise MonitorError("registered run has no feature identifier")
    run_id = str(entry.get("runId") or "")
    if not re.fullmatch(r"[a-f0-9]{20}", run_id):
        raise MonitorError("registered run has an unsafe run identifier")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", team):
        raise MonitorError("registered run has an unsafe team identifier")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", preset):
        raise MonitorError("registered run has an unsafe preset identifier")
    if (
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}", base_ref)
        or ".." in base_ref
        or "//" in base_ref
        or base_ref.endswith(("/", ".", ".lock"))
    ):
        raise MonitorError("registered run has an unsafe base ref")
    if not re.fullmatch(r"[0-9a-f]{40}", base_commit):
        raise MonitorError("registered run has no valid immutable baseCommit")
    if not re.fullmatch(r"[0-9a-f]{40}", start_commit):
        raise MonitorError("registered run has no valid immutable startCommit")
    workspace_id = str(entry.get("workspaceId") or run_id)
    if not re.fullmatch(r"[a-f0-9]{20}", workspace_id):
        raise MonitorError("registered run has an unsafe workspace identifier")
    expected_repo = managed_path(
        automation_root, "runs", workspace_id, "repo", label="registered run workspace"
    )
    repo = Path(str(entry.get("repository") or "")).expanduser().resolve()
    if repo != expected_repo:
        raise MonitorError("registered run repository does not match its derived isolated workspace")
    if dry_run:
        print(f"plan: reconcile {safe_log_value(feature_id)} with {preset} as {team} in {repo}")
        return
    ensure_worktree(
        project,
        repo,
        team,
        base_ref,
        base_commit,
        env,
        start_commit=start_commit,
        predecessor_team=str(entry.get("predecessorTeam") or "") or None,
    )
    if not entry.get("launchedAt"):
        run(
            [tool_path("STARTUP_FACTORY_LAUNCH_TEAM", "launch-team.sh"), "gate-team", preset, team, feature_id],
            cwd=repo,
            env=env,
            label=f"team launch for {safe_log_value(feature_id)}",
        )
        entry["launchedAt"] = iso_now()
        entry["state"] = "running"
    run(
        [tool_path("STARTUP_FACTORY_DISPATCH", "dispatch.sh"), team, feature_id, "--once"],
        cwd=repo,
        env=env,
        label=f"dispatch for {safe_log_value(feature_id)}",
    )
    teamwork = read_teamwork_root(project)
    team_workspace = repo / teamwork / team
    integrated = all_integrated(team_workspace / "tasks.json")
    current_job = active_release_job(entry, repo, lifecycle_root)
    if not integrated:
        if current_job is not None:
            identity, job_dir, result = current_job
            if result["state"] in {"completed", "cancelled"}:
                finish_release_job(entry, result, authority_valid=False)
            else:
                request_release_job_cancel(
                    job_dir, identity, "tracker-authority-changed"
                )
                entry["state"] = "release-cancelling"
                entry["lastReconciledAt"] = iso_now()
                return
        entry["state"] = "running"
        entry["lastReconciledAt"] = iso_now()
        return
    entry["state"] = "ready-to-deploy"
    if current_job is not None:
        _identity, _job_dir, result = current_job
        if result["state"] in {"completed", "cancelled"}:
            finish_release_job(entry, result, authority_valid=True)
        else:
            entry["state"] = "releasing"
            entry["lastReconciledAt"] = iso_now()
        return
    if release_command is None:
        entry["state"] = "awaiting-deployment"
        entry["lastReconciledAt"] = iso_now()
        return
    # Dispatch and integration operate on an agent-writable checkout. Bind the
    # release handoff to the same registered Git directories immediately before
    # the protected executor starts; the executor ignores later .git-pointer swaps.
    git_identity = ensure_worktree(
        project,
        repo,
        team,
        base_ref,
        base_commit,
        env,
        start_commit=start_commit,
        predecessor_team=str(entry.get("predecessorTeam") or "") or None,
    )
    release_argv = [
        *release_command,
        "--repository", str(repo),
        "--workspace", str(team_workspace),
        "--team", team,
        "--feature", feature_id,
        "--expected-git-dir", git_identity["gitDir"],
        "--expected-git-dir-id", git_identity["gitDirId"],
        "--expected-git-common-dir", git_identity["gitCommonDir"],
        "--expected-git-common-dir-id", git_identity["gitCommonDirId"],
    ]
    if deployment_config:
        release_argv += ["--config", deployment_config]
    _identity, _job_dir, result = start_or_attach_release_job(
        entry,
        repository=repo,
        lifecycle_root=lifecycle_root,
        release_argv=release_argv,
        release_environment={
            **(release_environment or env),
            # The isolated release-side finalizer must consult the same
            # protected hold authority as dispatch and the tracker broker.
            "STARTUP_FACTORY_LIFECYCLE_STATE_ROOT": str(lifecycle_root),
            "STARTUP_FACTORY_IGNORED_TASK_LABELS_JSON": env.get(
                "STARTUP_FACTORY_IGNORED_TASK_LABELS_JSON", '["human-work"]'
            ),
        },
    )
    if result["state"] in {"completed", "cancelled"}:
        finish_release_job(entry, result, authority_valid=True)
    else:
        entry["state"] = "releasing"
        entry["lastReconciledAt"] = iso_now()


def scan_board(project: Path, env: dict[str, str], statuses: list[str], outfile: Path) -> dict:
    argv = [tool_path("STARTUP_FACTORY_TRACKER_OPS", "tracker-ops.sh"), "scan", str(outfile)]
    for status in statuses:
        argv += ["--status", status]
    run(argv, cwd=project, env=env, label="portfolio scan")
    payload = load_json(outfile, "portfolio scan")
    if payload.get("schemaVersion") != 1 or not isinstance(payload.get("items"), list):
        raise MonitorError("tracker scan returned an unsupported schema")
    return payload


def export_registered_feature(project: Path, env: dict[str, str], feature_id: str, outfile: Path) -> list[dict]:
    run(
        [tool_path("STARTUP_FACTORY_TRACKER_OPS", "tracker-ops.sh"), "export", feature_id, str(outfile)],
        cwd=project,
        env=env,
        label=f"registered feature authorization snapshot for {safe_log_value(feature_id)}",
    )
    payload = load_json(outfile, "registered feature authorization snapshot")
    if str(payload.get("featureId") or "") != feature_id or not isinstance(payload.get("tasks"), list):
        raise MonitorError("registered feature authorization snapshot has an unsupported schema")
    return payload["tasks"]


def outcome_time(value: object) -> datetime:
    if isinstance(value, str):
        try:
            stamp = datetime.fromisoformat(value.removesuffix("Z") + ("+00:00" if value.endswith("Z") else ""))
            if stamp.tzinfo is not None:
                return stamp.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            pass
    raise MonitorError("outcome timestamp requires an explicit timezone")


def outcome_number(value: object) -> bool:
    return type(value) in (float, int) and -1e15 <= value <= 1e15


def outcome_report(
    job_id: str, contract: str, started: datetime, goal: dict, window: int, actual: int | float,
) -> dict:
    """Derive both new and replayed receipts from the same protected goal."""
    seconds = goal["windowSeconds"]
    baseline, target = goal["baseline"], goal["target"]
    direction = 1 if target > baseline else -1
    achieved = direction * (actual - target) >= 0
    recurrence = direction * (actual - baseline) <= 0
    end = started + timedelta(seconds=window * seconds)
    return {
        "jobId": job_id, "contract": contract, "window": window,
        "decision": "achieved" if achieved else "regressed" if recurrence else "missed",
        "metric": goal["metric"], "baseline": baseline, "target": target, "actual": actual,
        "window_start": (end - timedelta(seconds=seconds)).isoformat(), "window_end": end.isoformat(),
        "regressed": recurrence,
    }


def check_outcome(
    entry: dict, goal: dict, project: Path, lifecycle_root: Path,
    env: dict[str, str], config: dict, ignored_labels: tuple[str, ...], *, dry_run: bool,
) -> None:
    """Consume one completed measurement window for a protected release."""
    fields = {"taskId", "metric", "target", "baseline", "windowSeconds", "observationFile"}
    if (
        not isinstance(goal, dict) or set(goal) - {"allowPreviousWindow"} != fields
        or type(goal.get("allowPreviousWindow", False)) is not bool
        or not isinstance(goal["taskId"], str) or not goal["taskId"].strip()
        or not isinstance(goal["metric"], str)
        or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,62}", goal["metric"])
        or not outcome_number(goal["baseline"]) or not outcome_number(goal["target"])
        or goal["target"] == goal["baseline"]
        or type(goal["windowSeconds"]) is not int or not 60 <= goal["windowSeconds"] <= 31536000
        or not isinstance(goal["observationFile"], str) or "\0" in goal["observationFile"]
    ):
        raise MonitorError("invalid outcome configuration")
    if (entry.get("state") != "deployed" or not isinstance(entry.get("lastReleaseJob"), dict)
            or not isinstance(entry.get("repository"), str) or not entry["repository"]):
        raise MonitorError("outcome check requires a deployed generation with a release job")
    identity = validate_release_job_identity(
        entry["lastReleaseJob"].get("identity"), entry, Path(entry["repository"])
    )
    job_dir = lifecycle_root / "release-jobs" / identity["jobId"]
    validate_release_job_directory(job_dir.parent)
    validate_release_job_directory(job_dir, identity)
    release = read_release_job_result(job_dir, identity)
    if (release["state"] != "completed" or release["exitCode"] != 0
            or {"authorityRevokedAt", "workerError", "timedOut"} & release.keys()
            or release["completedAt"] != entry["lastReleaseJob"].get("completedAt")):
        raise MonitorError("outcome requires a verified successful release")

    feature = entry["featureId"]
    label = safe_log_value(feature)
    started = outcome_time(release["completedAt"])
    now = utc_now()
    seconds = goal["windowSeconds"]
    window = (now - started) // timedelta(seconds=seconds)
    receipt = job_dir / "outcome.json"
    contract = hashlib.sha256(json.dumps(goal, sort_keys=True).encode()).hexdigest()
    previous_window = 0
    if receipt.exists() or receipt.is_symlink():
        previous = load_private_json(receipt, "outcome receipt")
        previous_window = previous.get("window")
        if (
            type(previous_window) is not int or not 1 <= previous_window <= window
            or type(previous.get("regressed")) is not bool
            or not all(outcome_number(previous.get(key)) for key in ("baseline", "target", "actual"))
            or previous != outcome_report(
                identity["jobId"], contract, started, goal, previous_window, previous["actual"]
            )
        ):
            raise MonitorError("outcome receipt does not match the protected goal")
        entry["outcome"] = previous
        if previous["regressed"] or window == previous_window:
            return
    if window < 1:
        return

    # Freeze the original observation before the first tracker write. An
    # interrupted handoff must finish even if the monitor rolls to a new window.
    pending = job_dir / "outcome-pending.json"
    resuming = pending.exists() or pending.is_symlink()
    if resuming:
        handoff = load_private_json(pending, "pending outcome")
        observation = handoff.get("observation")
        if handoff.get("contract") != contract or not isinstance(observation, dict):
            raise MonitorError("pending outcome does not match the protected goal")
    else:
        path = Path(goal["observationFile"])
        if not path.is_absolute():
            raise MonitorError("outcome observations require an absolute path")
        if not path.exists() and not path.is_symlink():
            print(f"pm-agent: {label} awaiting observation for window {window}")
            return
        path = validate_protected_config_path(path, "outcome observation")
        require_external_automation_config(path, project)
        observation = load_private_json(path, "outcome observation")
    if (
        set(observation) != {"jobId", "featureId", "metric", "window", "windowSeconds", "observedAt", "actual"}
        or observation["jobId"] != identity["jobId"] or observation["featureId"] != feature
        or observation["metric"] != goal["metric"]
        or type(observation["windowSeconds"]) is not int or observation["windowSeconds"] != seconds
        or type(observation["window"]) is not int or observation["window"] < 1
        or not outcome_number(observation["actual"])
    ):
        raise MonitorError("outcome observation does not match the release and metric")
    observed = outcome_time(observation["observedAt"])
    if observed > now or (observed - started) // timedelta(seconds=seconds) != observation["window"]:
        raise MonitorError("observation is outside its reporting interval")
    if resuming:
        if not previous_window < observation["window"] <= window:
            raise MonitorError("pending outcome is outside the unrecorded reporting interval")
        window = observation["window"]
    elif (goal.get("allowPreviousWindow") and previous_window < observation["window"] == window - 1):
        window = observation["window"]
    elif observation["window"] != window:
        print(f"pm-agent: {label} awaiting fresh observation for window {window}")
        return
    report = outcome_report(identity["jobId"], contract, started, goal, window, observation["actual"])
    recurrence = report["regressed"]
    print(f"pm-agent: {label} outcome {report['decision']} in window {window}")
    if resuming and not recurrence:
        raise MonitorError("pending outcome is not a recurrence")
    if recurrence:
        # Keep the original integrated work and receipts intact. A new task
        # goes through design and review in the next feature generation.
        tracker_env = dict(env, STARTUP_FACTORY_IGNORED_TASK_LABELS_JSON=json.dumps(list(ignored_labels)))
        with tempfile.TemporaryDirectory(prefix="sf-outcome-") as directory:
            items = export_registered_feature(project, tracker_env, feature, Path(directory) / "snapshot.json")
        items, _ = partition_automated_tasks(items, ignored_labels)
        observed_preset, reason = route(items, config)
        board = load_json(SKILL_DIR / "config" / "statuses.config.json", "status config")
        complete = {s["name"] for s in board["tasks"]["statuses"] if s.get("terminal") and s.get("requiresCommit")}
        anchors = [item for item in items if item.get("taskId") == goal["taskId"]]
        if (reason or observed_preset != entry.get("preset") or len(anchors) != 1
                or anchors[0].get("status") not in complete):
            raise MonitorError("outcome action lacks an authorized integrated source")
        def verify_release_authority():
            if read_release_job_result(job_dir, identity) != release:
                raise MonitorError("release authority changed during outcome check")

        verify_release_authority()
        if not dry_run:
            if not resuming:
                atomic_private_json(pending, {"contract": contract, "observation": observation})
                verify_release_authority()
            delivery = "outcome-" + identity["jobId"]
            post_once(
                goal["taskId"], delivery,
                "[outcome-regression]\nThe measured outcome returned to baseline or worse. "
                "Open a fresh investigation and preserve the original integration evidence.\n\n— pm-agent",
                root=project, env=tracker_env,
            )
            verify_release_authority()
            reopen_feature(project, tracker_env, feature, dry_run=False, outcome_source=goal["taskId"])
            verify_release_authority()
            if env.get("TRACKER_ADAPTER") == "Markdown":
                run(
                    [tool_path("STARTUP_FACTORY_TRACKER_OPS", "tracker-ops.sh"),
                     "outcome-followup", feature, goal["taskId"], delivery],
                    cwd=project, env=dict(tracker_env, STARTUP_FACTORY_PM_SUPERVISOR="1"),
                    label="record outcome investigation",
                )
                verify_release_authority()
    if not dry_run:
        atomic_private_json(receipt, report)
        if recurrence:
            pending.unlink(missing_ok=True)
        entry["outcome"] = report


def one_pass(*, dry_run: bool) -> int:
    global COMMAND_TIMEOUT_SECONDS, RELEASE_TIMEOUT_SECONDS
    config, config_path, project, _interpreter = bootstrap_automation()
    timeout = config.get("operationTimeoutSeconds", 120)
    if type(timeout) is not int or not 5 <= timeout <= 3600:
        raise MonitorError("operationTimeoutSeconds must be an integer from 5 to 3600")
    COMMAND_TIMEOUT_SECONDS = timeout
    release_timeout = config.get("releaseTimeoutSeconds", 7200)
    if type(release_timeout) is not int or not 60 <= release_timeout <= 86400:
        raise MonitorError("releaseTimeoutSeconds must be an integer from 60 to 86400")
    RELEASE_TIMEOUT_SECONDS = release_timeout
    enabled = config.get("enabled")
    if type(enabled) is not bool:
        raise MonitorError("enabled must be true or false")
    if not enabled and not dry_run:
        print("pm-agent: disabled (set enabled=true in config/automation.config.json)")
        return 0
    tracker_adapter, pm_config_path = validate_pm_automation(project)
    lifecycle_root = validate_team_safety(config, project)
    ignored_labels = ignored_task_labels(config, config_path)
    release_command, deployment_config, release_environment = validate_release_handoff(
        project,
        automation_config_path=config_path,
        pm_config_path=pm_config_path,
        dry_run=dry_run,
    )
    automation_root = contained(project, str(config.get("workspaceRoot") or ""), "workspaceRoot")
    env = supervisor_child_environment()
    env["TRACKER_ADAPTER"] = tracker_adapter
    env["STARTUP_FACTORY_AUTOMATION_CONFIG"] = str(config_path)
    env["STARTUP_FACTORY_PM_CONFIG"] = str(pm_config_path)
    env["TRACKER_PROJECT_ROOT"] = str(project)
    env["STARTUP_FACTORY_RETROSPECTIVE_PROJECT_ROOT"] = str(project)
    env["STARTUP_FACTORY_LIFECYCLE_STATE_ROOT"] = str(lifecycle_root)
    lease = Lease(
        managed_path(automation_root, "monitor.lock", label="monitor lease"),
        integer_setting(config, "leaseSeconds", 900, 5, 86400),
    )
    if not dry_run and not lease.acquire():
        print("pm-agent: another live pass owns the monitor lease; skipping")
        return 0
    try:
        statuses, launch_statuses = resolve_portfolio_policy(config)
        if dry_run:
            with tempfile.TemporaryDirectory(prefix="startup-factory-scan-") as temp:
                scan = scan_board(project, env, statuses, Path(temp) / "scan.json")
        else:
            automation_root.mkdir(parents=True, exist_ok=True)
            scan = scan_board(
                project,
                env,
                statuses,
                managed_path(automation_root, "last-scan.json", label="portfolio scan snapshot"),
            )

        registry_path = managed_path(automation_root, "state.json", label="run registry")
        if registry_path.exists():
            registry = load_json(registry_path, "run registry")
        else:
            registry = {"schemaVersion": 1, "features": {}}
        if registry.get("schemaVersion") != 1 or not isinstance(registry.get("features"), dict):
            raise MonitorError("run registry has an unsupported schema")
        reconcile_registered = config.get("reconcileRegisteredRuns", True)
        if not isinstance(reconcile_registered, bool):
            raise MonitorError("reconcileRegisteredRuns must be true or false")

        groups: dict[str, list[dict]] = defaultdict(list)
        discovered_items, ignored_discovery_items = partition_automated_tasks(
            scan.get("items") or [], ignored_labels
        )
        for item in ignored_discovery_items:
            print(
                f"pm-agent: ignored human-owned task {safe_log_value(item.get('taskId'))}"
            )
        for item in discovered_items:
            feature_id = item.get("featureId")
            if feature_id is None:
                continue
            groups[str(feature_id)].append(item)

        automated_orphans, ignored_orphans = partition_automated_tasks(
            scan.get("orphans") or [], ignored_labels
        )
        for orphan in ignored_orphans:
            print(
                f"pm-agent: ignored human-owned orphan task {safe_log_value(orphan.get('taskId'))}"
            )
        for orphan in automated_orphans:
            task_id = str(orphan.get("taskId") or "")
            if not task_id:
                print("pm-agent: ignored malformed orphan without taskId", file=sys.stderr)
                continue
            if dry_run:
                print(f"plan: would quarantine and escalate orphan task {safe_log_value(task_id)}")
            else:
                delivery = "pm-orphan-" + hashlib.sha256(task_id.encode()).hexdigest()[:20]
                post_once(
                    task_id,
                    delivery,
                    escalation_body("the [task] has no parent [feature]"),
                    root=project,
                    env=env,
                )

        features: dict[str, dict] = registry["features"]
        for registry_feature_id, entry in features.items():
            if not isinstance(entry, dict):
                raise MonitorError(f"run registry entry {safe_log_value(registry_feature_id)} must be an object")
            if str(entry.get("featureId") or "") != str(registry_feature_id):
                raise MonitorError(
                    f"run registry key {safe_log_value(registry_feature_id)} does not match its featureId"
                )
            generation = entry.get("generation", 1)
            if type(generation) is not int or generation < 1:
                raise MonitorError(
                    f"run registry entry {safe_log_value(registry_feature_id)} has an invalid generation"
                )
            history = entry.get("history", [])
            if not isinstance(history, list) or any(not isinstance(item, dict) for item in history):
                raise MonitorError(
                    f"run registry entry {safe_log_value(registry_feature_id)} has invalid generation history"
                )
            if not re.fullmatch(r"[0-9a-f]{40}", str(entry.get("baseCommit") or "")):
                raise MonitorError(
                    f"run registry entry {safe_log_value(registry_feature_id)} has no valid immutable baseCommit"
                )
            if not re.fullmatch(
                r"[0-9a-f]{40}",
                str(entry.get("startCommit") or entry.get("baseCommit") or ""),
            ):
                raise MonitorError(
                    f"run registry entry {safe_log_value(registry_feature_id)} has no valid immutable startCommit"
                )
            if not re.fullmatch(
                r"[0-9a-f]{20}",
                str(entry.get("workspaceId") or entry.get("runId") or ""),
            ):
                raise MonitorError(
                    f"run registry entry {safe_log_value(registry_feature_id)} has an invalid workspaceId"
                )
        registered_at_start = set(features)
        outcome_errors: list[str] = []
        interrupted_outcomes: set[str] = set()
        goals = config.get("outcomes", {})
        if not isinstance(goals, dict):
            raise MonitorError("outcomes must map feature IDs to protected goals")
        for feature_id in sorted(registered_at_start.intersection(goals)):
            entry = features[feature_id]
            if entry.get("state") != "deployed":
                continue
            try:
                check_outcome(entry, goals[feature_id], project, lifecycle_root, env,
                              config, ignored_labels, dry_run=dry_run)
            except (MonitorError, OSError, ValueError, RecursionError) as exc:
                interrupted_outcomes.add(feature_id)
                outcome_errors.append(f"outcome check for {safe_log_value(feature_id)}: {exc}")

        # A durable registration is not a durable authorization. Re-evaluate
        # every unfinished run from an exhaustive feature export before dispatch
        # or release. The queued/blocked scan is discovery-only: an active run
        # must not be paused merely because its tasks progressed to working/review.
        for feature_id in sorted(registered_at_start):
            entry = features[feature_id]
            if entry.get("state") == "deployed":
                continue
            temporary_authorization = False
            if dry_run:
                handle = tempfile.NamedTemporaryFile(prefix="startup-factory-auth-", suffix=".json", delete=False)
                handle.close()
                authorization_path = Path(handle.name)
                temporary_authorization = True
            else:
                authorization_dir = managed_path(
                    automation_root, "authorizations", label="authorization snapshots"
                )
                authorization_dir.mkdir(parents=True, exist_ok=True)
                authorization_path = managed_path(
                    authorization_dir,
                    f"{entry.get('runId')}.json",
                    label="authorization snapshot",
                )
            try:
                items = export_registered_feature(project, env, feature_id, authorization_path)
            except MonitorError as exc:
                reason = "the [feature] cannot be read from the authoritative tracker scope"
                pause_registered_run(entry, reason, out_of_scope=True)
                entry["authorizationError"] = str(exc)
                print(f"pm-agent: paused {safe_log_value(feature_id)}: {reason}")
                continue
            finally:
                if temporary_authorization:
                    authorization_path.unlink(missing_ok=True)
            if not items:
                reason = "the authoritative [feature] export contains no tasks"
                pause_registered_run(entry, reason, out_of_scope=True)
                print(f"pm-agent: paused {safe_log_value(feature_id)}: {reason}")
                continue
            items, human_owned = partition_automated_tasks(items, ignored_labels)
            if not items:
                # A reservation label added to the last autonomous task is an
                # active stop signal, not merely a routing exclusion. Reconcile
                # the full authoritative feature once so task-hold establishes
                # fences, stops exact workers, and revokes their capabilities
                # before this registered run is paused.
                repository = Path(str(entry.get("repository") or "")).expanduser().resolve()
                expected_repository = managed_path(
                    automation_root,
                    "runs",
                    str(entry.get("workspaceId") or entry.get("runId")),
                    "repo",
                    label="registered run workspace",
                )
                if repository != expected_repository or not repository.is_dir():
                    raise MonitorError(
                        "cannot stop human-owned tasks: registered run workspace is unavailable"
                    )
                stop_env = dict(env)
                stop_env["STARTUP_FACTORY_IGNORED_TASK_LABELS_JSON"] = json.dumps(
                    list(ignored_labels), separators=(",", ":")
                )
                run(
                    [
                        tool_path("STARTUP_FACTORY_DISPATCH", "dispatch.sh"),
                        str(entry.get("team") or ""),
                        feature_id,
                        "--once",
                    ],
                    cwd=repository,
                    env=stop_env,
                    label=f"human-work stop reconciliation for {safe_log_value(feature_id)}",
                )
                reason = "every [task] is labeled for human work"
                pause_registered_run(entry, reason, out_of_scope=True)
                print(f"pm-agent: paused {safe_log_value(feature_id)}: {reason}")
                continue
            if human_owned:
                print(
                    f"pm-agent: {safe_log_value(feature_id)} excludes "
                    f"{len(human_owned)} human-owned task(s)"
                )
            if (not entry.get("launchedAt") and not entry.get("releaseJob")
                    and all(item.get("status") in launch_statuses for item in items)
                    and not has_launch_eligible_task(items, launch_statuses)):
                pause_registered_run(entry, "no queued work passed triage")
                continue
            observed_preset, reason = route(items, config)
            if reason:
                pause_registered_run(entry, reason)
                print(f"pm-agent: paused {safe_log_value(feature_id)}: {safe_log_value(reason)}")
                if entry.get("state") != "deployed":
                    try:
                        escalate_routing_failure(
                            feature_id,
                            items,
                            reason,
                            root=project,
                            env=env,
                            dry_run=dry_run,
                        )
                    except MonitorError as exc:
                        entry["trackerEscalationError"] = str(exc)
                continue
            if observed_preset != entry.get("preset"):
                reason = (
                    f"team preset changed from {entry.get('preset') or '<empty>'} "
                    f"to {observed_preset or '<empty>'}; the existing run cannot be rerouted in place"
                )
                pause_registered_run(entry, reason)
                print(f"pm-agent: paused {safe_log_value(feature_id)}: {safe_log_value(reason)}")
                if entry.get("state") != "deployed":
                    try:
                        escalate_routing_failure(
                            feature_id,
                            items,
                            reason,
                            root=project,
                            env=env,
                            dry_run=dry_run,
                        )
                    except MonitorError as exc:
                        entry["trackerEscalationError"] = str(exc)
                continue
            resume_registered_run(entry)
            entry["escalationTaskId"] = min(
                (str(item.get("taskId")) for item in items if item.get("taskId")),
                default=str(entry.get("escalationTaskId") or ""),
            )

        # Pausing a registered run also revokes any detached production handoff.
        # The long-running worker owns its exact release process group and polls
        # this protected cancellation request; the board-scan lease never waits
        # for provider cleanup.
        if not dry_run:
            for feature_id in sorted(registered_at_start):
                entry = features[feature_id]
                if entry.get("state") == "deployed" or entry.get("eligibility") == "eligible":
                    continue
                repository = Path(str(entry.get("repository") or "")).expanduser().resolve()
                current_job = active_release_job(entry, repository, lifecycle_root)
                if current_job is None:
                    continue
                identity, job_dir, result = current_job
                if result["state"] in {"completed", "cancelled"}:
                    finish_release_job(entry, result, authority_valid=False)
                else:
                    request_release_job_cancel(job_dir, identity, "run-paused")
                    entry["releaseJobState"] = "cancelling"
                    entry["lastReconciledAt"] = iso_now()

        new_feature_ids: set[str] = set()
        new_count = 0
        limit = integer_setting(config, "maxFeaturesPerPass", 1, 1, 1000)
        for feature_id in sorted(groups):
            if feature_id in interrupted_outcomes:
                continue
            previous = features.get(feature_id)
            if previous is not None and previous.get("state") != "deployed":
                continue
            discovery_items = groups[feature_id]
            if not has_launch_eligible_task(discovery_items, launch_statuses):
                print(
                    f"pm-agent: observed {safe_log_value(feature_id)} but did not cold-start it: "
                    "no launch-eligible queued [task]"
                )
                continue
            if new_count >= limit:
                print(f"pm-agent: cold-start limit reached; deferring {feature_id}")
                continue
            title = next(
                (str(item.get("featureTitle")) for item in discovery_items if item.get("featureTitle")),
                None,
            )
            generation = int(previous.get("generation") or 1) + 1 if previous else 1
            run_key, team = safe_run_identity(
                feature_id,
                title,
                str(config.get("branchPrefix") or "factory"),
                generation,
            )
            temporary_authorization = False
            if dry_run:
                handle = tempfile.NamedTemporaryFile(
                    prefix="startup-factory-discovery-auth-", suffix=".json", delete=False
                )
                handle.close()
                authorization_path = Path(handle.name)
                temporary_authorization = True
            else:
                authorization_dir = managed_path(
                    automation_root, "authorizations", label="authorization snapshots"
                )
                authorization_dir.mkdir(parents=True, exist_ok=True)
                authorization_path = managed_path(
                    authorization_dir, f"{run_key}.json", label="new-run authorization snapshot"
                )
            try:
                items = export_registered_feature(project, env, feature_id, authorization_path)
            except MonitorError:
                print(
                    f"pm-agent: {safe_log_value(feature_id)} not launched: "
                    "the complete authoritative [feature] export could not be verified",
                    file=sys.stderr,
                )
                if not dry_run:
                    try:
                        escalate_routing_failure(
                            feature_id,
                            discovery_items,
                            "the complete authoritative [feature] export could not be verified",
                            root=project,
                            env=env,
                            dry_run=False,
                        )
                    except MonitorError:
                        pass
                continue
            finally:
                if temporary_authorization:
                    authorization_path.unlink(missing_ok=True)
            if not items:
                print(
                    f"pm-agent: {safe_log_value(feature_id)} not launched: "
                    "the complete authoritative [feature] export contains no tasks"
                )
                continue
            items, human_owned = partition_automated_tasks(items, ignored_labels)
            if not items:
                print(
                    f"pm-agent: {safe_log_value(feature_id)} not launched: "
                    "every [task] is labeled for human work"
                )
                continue
            if human_owned:
                print(
                    f"pm-agent: {safe_log_value(feature_id)} excludes "
                    f"{len(human_owned)} human-owned task(s)"
                )
            if not has_launch_eligible_task(items, launch_statuses):
                print(
                    f"pm-agent: {safe_log_value(feature_id)} not launched: "
                    "the authoritative export contains no launch-eligible queued [task]"
                )
                continue
            preset, reason = route(items, config)
            if reason:
                print(f"pm-agent: {safe_log_value(feature_id)} not launched: {safe_log_value(reason)}")
                escalate_routing_failure(
                    feature_id,
                    items,
                    reason,
                    root=project,
                    env=env,
                    dry_run=dry_run,
                )
                continue
            if previous and preset != previous.get("preset"):
                reason = (
                    f"team preset changed from {previous.get('preset') or '<empty>'} "
                    f"to {preset or '<empty>'}; a deployed evidence chain cannot be rerouted in place"
                )
                print(f"pm-agent: {safe_log_value(feature_id)} not reopened: {safe_log_value(reason)}")
                escalate_routing_failure(
                    feature_id,
                    items,
                    reason,
                    root=project,
                    env=env,
                    dry_run=dry_run,
                )
                continue
            workspace_id = (
                str(previous.get("workspaceId") or previous.get("runId") or "")
                if previous
                else run_key
            )
            if not re.fullmatch(r"[0-9a-f]{20}", workspace_id):
                raise MonitorError(
                    f"cannot reopen {safe_log_value(feature_id)} without its stable workspaceId"
                )
            repo = managed_path(
                automation_root, "runs", workspace_id, "repo", label="new run workspace"
            )
            base_ref = (
                str(previous.get("baseRef") or config.get("baseRef") or "main")
                if previous else str(config.get("baseRef") or "main")
            )
            base_commit = (
                str(previous.get("baseCommit") or "")
                if previous else resolve_base_commit(project, base_ref, env)
            )
            if not re.fullmatch(r"[0-9a-f]{40}", base_commit):
                raise MonitorError(
                    f"cannot reopen {safe_log_value(feature_id)} without its immutable baseCommit"
                )
            predecessor_team = str(previous.get("team") or "") if previous else ""
            if previous:
                predecessor_identity = ensure_worktree(
                    project,
                    repo,
                    predecessor_team,
                    base_ref,
                    base_commit,
                    env,
                    start_commit=str(previous.get("startCommit") or base_commit),
                    predecessor_team=str(previous.get("predecessorTeam") or "") or None,
                )
                start_commit = predecessor_identity["head"]
            else:
                start_commit = base_commit
            history = list(previous.get("history") or [])[-99:] if previous else []
            if previous:
                history.append({
                    "generation": int(previous.get("generation") or 1),
                    "runId": previous.get("runId"),
                    "workspaceId": workspace_id,
                    "team": previous.get("team"),
                    "state": previous.get("state"),
                    "deployedAt": previous.get("deployedAt"),
                    **({"outcome": previous["outcome"]} if "outcome" in previous else {}),
                    "headCommit": start_commit,
                    "evidenceWorkspace": str(repo / read_teamwork_root(project) / predecessor_team),
                })
                reopened_status = reopen_feature(
                    project, env, feature_id, dry_run=dry_run
                )
            else:
                reopened_status = None
            features[feature_id] = {
                "runId": run_key,
                "workspaceId": workspace_id,
                "featureId": feature_id,
                "featureTitle": title,
                "generation": generation,
                "history": history,
                "team": team,
                "preset": preset,
                "baseRef": base_ref,
                "baseCommit": base_commit,
                "startCommit": start_commit,
                **({"predecessorTeam": predecessor_team} if predecessor_team else {}),
                "repository": str(repo),
                "escalationTaskId": min(
                    (str(item.get("taskId")) for item in items if item.get("taskId")),
                    default="",
                ),
                "state": "discovered",
                "eligibility": "eligible",
                "eligibilityCheckedAt": iso_now(),
                "discoveredAt": iso_now(),
                **(
                    {
                        "reopenedAt": iso_now(),
                        "reopenedFeatureStatus": reopened_status,
                    }
                    if previous
                    else {}
                ),
            }
            new_feature_ids.add(feature_id)
            if previous:
                print(
                    f"pm-agent: reopened {safe_log_value(feature_id)} as generation {generation} "
                    f"and routed it to {preset} as {team}"
                )
            else:
                print(f"pm-agent: routed {safe_log_value(feature_id)} to {preset} as {team}")
            new_count += 1

        if reconcile_registered:
            candidates = [
                entry
                for entry in features.values()
                if entry.get("state") != "deployed" and entry.get("eligibility") == "eligible"
            ]
        else:
            candidates = [
                features[feature_id]
                for feature_id in new_feature_ids
                if features[feature_id].get("eligibility") == "eligible"
            ]
            skipped = sum(
                1
                for feature_id in registered_at_start
                if feature_id in features
                and features[feature_id].get("state") != "deployed"
                and features[feature_id].get("eligibility") == "eligible"
            )
            if skipped:
                print(f"pm-agent: reconcileRegisteredRuns=false; skipped {skipped} registered run(s)")
        candidates.sort(key=lambda entry: (str(entry.get("discoveredAt") or ""), str(entry.get("featureId"))))
        errors: list[str] = outcome_errors
        dispatch_env = dict(env)
        dispatch_env["STARTUP_FACTORY_IGNORED_TASK_LABELS_JSON"] = json.dumps(
            list(ignored_labels), separators=(",", ":")
        )
        for entry in candidates:
            try:
                reconcile_run(
                    entry,
                    project=project,
                    automation_root=automation_root,
                    lifecycle_root=lifecycle_root,
                    env=dispatch_env,
                    release_command=release_command,
                    deployment_config=deployment_config,
                    release_environment=release_environment,
                    dry_run=dry_run,
                )
            except MonitorError as exc:
                entry["lastError"] = str(exc)
                entry["lastErrorAt"] = iso_now()
                errors.append(f"{safe_log_value(entry.get('featureId'))}: {exc}")
                if not dry_run:
                    failure_kind = (
                        "production release handoff failed"
                        if entry.get("state") == "deployment-blocked"
                        else "deterministic supervisor reconciliation failed"
                    )
                    task_id = str(entry.get("escalationTaskId") or "")
                    if task_id:
                        delivery = "pm-run-failure-" + hashlib.sha256(
                            (str(entry.get("featureId")) + failure_kind).encode()
                        ).hexdigest()[:20]
                        try:
                            post_once(
                                task_id,
                                delivery,
                                failure_escalation_body(failure_kind),
                                root=project,
                                env=env,
                            )
                        except MonitorError as escalation_exc:
                            entry["trackerEscalationError"] = str(escalation_exc)
                # Continue reconciling independent registered [features].
            finally:
                if not dry_run:
                    registry["updatedAt"] = iso_now()
                    atomic_json(registry_path, registry)
        if not candidates:
            print("pm-agent: nothing actionable")
            if not dry_run:
                registry["updatedAt"] = iso_now()
                atomic_json(registry_path, registry)
        if errors:
            raise MonitorError("; ".join(errors))
        return 0
    finally:
        lease.release()


def _health_group_alive(process: subprocess.Popen[bytes], process_group: int) -> bool:
    process.poll()  # Reap the direct child without ever performing a blocking wait.
    try:
        os.killpg(process_group, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # Darwin can transiently report EPERM while a just-signalled session
        # leader is crossing exec/exit. Treat it as conservatively live; the
        # bounded poll will either observe ESRCH or escalate to a real signal,
        # whose permission failure is reported explicitly.
        return True
    except OSError as exc:
        raise MonitorError(f"cannot inspect health collector process group: {exc}") from exc
    return True


def _wait_for_health_group_exit(
    process: subprocess.Popen[bytes], process_group: int, timeout_seconds: float
) -> bool:
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    while True:
        group_alive = _health_group_alive(process, process_group)
        if not group_alive and process.poll() is not None:
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(HEALTH_CHILD_POLL_SECONDS, remaining))


def _signal_health_group(process_group: int, requested_signal: int) -> bool:
    try:
        os.killpg(process_group, requested_signal)
    except ProcessLookupError:
        return False
    except PermissionError as exc:
        raise MonitorError("cannot signal health collector process group") from exc
    except OSError as exc:
        raise MonitorError(f"cannot signal health collector process group: {exc}") from exc
    return True


def _stop_health_child(process: subprocess.Popen[bytes]) -> None:
    process_group = process.pid
    if process_group <= 1 or process_group == os.getpgrp():
        raise MonitorError("refusing unsafe health collector process group")
    _signal_health_group(process_group, signal.SIGTERM)
    if _wait_for_health_group_exit(
        process, process_group, COMMAND_KILL_GRACE_SECONDS
    ):
        return

    _signal_health_group(process_group, signal.SIGKILL)
    if not _wait_for_health_group_exit(
        process, process_group, HEALTH_CHILD_KILL_GRACE_SECONDS
    ):
        raise MonitorError("health collector process group survived SIGKILL")


def run_bounded_health_child(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: int = HEALTH_COMMAND_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[bytes]:
    """Capture collector output incrementally and kill its group at hard bounds."""
    try:
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        raise MonitorError(f"health collector could not start: {exc}") from exc
    assert process.stdout is not None and process.stderr is not None
    selector = selectors.DefaultSelector()
    streams = {
        process.stdout.fileno(): ("stdout", process.stdout, MAX_HEALTH_STDOUT_BYTES),
        process.stderr.fileno(): ("stderr", process.stderr, MAX_HEALTH_STDERR_BYTES),
    }
    output = {"stdout": bytearray(), "stderr": bytearray()}
    for descriptor, (_name, stream, _limit) in streams.items():
        os.set_blocking(descriptor, False)
        selector.register(stream, selectors.EVENT_READ)
    deadline = time.monotonic() + timeout_seconds
    try:
        while streams:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _stop_health_child(process)
                raise MonitorError(
                    f"health collector exceeded the {timeout_seconds}s operation deadline"
                )
            for key, _events in selector.select(min(remaining, 0.1)):
                descriptor = key.fileobj.fileno()
                name, stream, limit = streams[descriptor]
                try:
                    chunk = os.read(descriptor, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(stream)
                    stream.close()
                    streams.pop(descriptor)
                    continue
                output[name].extend(chunk)
                if len(output[name]) > limit:
                    _stop_health_child(process)
                    raise MonitorError(f"health collector {name} exceeded its bounded output limit")
        remaining = max(0.0, deadline - time.monotonic())
        try:
            returncode = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            _stop_health_child(process)
            raise MonitorError(
                f"health collector exceeded the {timeout_seconds}s operation deadline"
            ) from exc
    finally:
        selector.close()
        for _name, stream, _limit in list(streams.values()):
            stream.close()
        if process.poll() is None:
            _stop_health_child(process)
    return subprocess.CompletedProcess(
        argv, returncode, bytes(output["stdout"]), bytes(output["stderr"])
    )


def collect_health_snapshot(
    *,
    primary: Path,
    lifecycle_root: Path,
    teamwork_root: str,
    stuck_minutes: int,
    start_grace_seconds: int,
    repository_id: str,
    interval_seconds: int,
) -> dict:
    helper_candidate = RELEASE_WORKER.with_name("agent-health.py")
    if helper_candidate.is_symlink():
        raise MonitorError("protected external agent-health.py must not be a symlink")
    helper = helper_candidate.resolve()
    capture_protected_file(helper, "agent health collector")
    argv = [
        str(Path(sys.executable).resolve()),
        "-I",
        "-S",
        "-E",
        "-s",
        str(helper),
        "--repo",
        str(primary),
        "--teamwork-root",
        teamwork_root,
        "--lifecycle-root",
        str(lifecycle_root),
        "--stuck-minutes",
        str(stuck_minutes),
        "--start-grace-seconds",
        str(start_grace_seconds),
        "--interval-seconds",
        str(interval_seconds),
        "--json",
    ]
    started_at = utc_now()
    result = run_bounded_health_child(
        argv,
        cwd=primary,
        env=health_child_environment(),
    )
    finished_at = utc_now()
    if result.returncode:
        try:
            detail = result.stderr.decode("utf-8", errors="replace").strip()
        except AttributeError:
            detail = ""
        raise MonitorError(
            f"health collector failed with exit {result.returncode}"
            + (f": {detail}" if detail else "")
        )
    return validate_health_snapshot(
        result.stdout,
        repository_id=repository_id,
        interval_seconds=interval_seconds,
        started_at=started_at,
        finished_at=finished_at,
    )


def collect_and_publish_health(
    config: dict,
    project: Path,
    runtime_context: tuple[Path, Path, str, int, int] | None = None,
) -> bool:
    interval_seconds = healthcheck_interval_seconds(config)
    primary, lifecycle_root, teamwork_root, stuck_minutes, start_grace_seconds = (
        runtime_context or health_runtime_context(project)
    )
    verified_primary, repository_id = canonical_project_context(primary)
    if verified_primary != primary:
        raise MonitorError("health publication target is not the canonical primary worktree")
    with health_publication_lock(primary) as directory:
        snapshot = collect_health_snapshot(
            primary=primary,
            lifecycle_root=lifecycle_root,
            teamwork_root=teamwork_root,
            stuck_minutes=stuck_minutes,
            start_grace_seconds=start_grace_seconds,
            repository_id=repository_id,
            interval_seconds=interval_seconds,
        )
        replaced = _atomic_health_snapshot_at(directory, snapshot)
    cache = primary / ".teamwork/pm-agent/agent-health.json"
    if replaced:
        print(f"pm-agent: published project health snapshot at {cache}")
    else:
        print(f"pm-agent: retained newer or equal project health snapshot at {cache}")
    return replaced


def one_healthcheck() -> int:
    config, _config_path, project, _interpreter = bootstrap_automation()
    healthcheck_interval_seconds(config)
    context = health_runtime_context(project)
    collect_and_publish_health(config, project, context)
    return 0


def watch_supervisor(
    scan: Callable[[], object],
    health: Callable[[], object],
    *,
    scan_interval_seconds: int,
    health_interval_seconds: int,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    maximum_callbacks: int | None = None,
    on_error: Callable[[str, Exception], None] | None = None,
) -> None:
    """Run independent monotonic scan and health deadlines without catch-up bursts."""
    if scan_interval_seconds <= 0 or health_interval_seconds <= 0:
        raise MonitorError("watch intervals must be positive")
    started = monotonic()
    scan_deadline = started
    health_deadline = started
    callbacks = 0
    while maximum_callbacks is None or callbacks < maximum_callbacks:
        observed = monotonic()
        remaining = min(scan_deadline, health_deadline) - observed
        if remaining > 0:
            sleep(remaining)
            observed = monotonic()
        due_health = health_deadline <= observed
        due_scan = scan_deadline <= observed
        for label, callback in (("health", health), ("scan", scan)):
            if maximum_callbacks is not None and callbacks >= maximum_callbacks:
                return
            if (label == "health" and not due_health) or (label == "scan" and not due_scan):
                continue
            try:
                callback()
            except Exception as exc:
                if on_error is not None:
                    on_error(label, exc)
                else:
                    print(f"pm-agent: {label} pass failed: {exc}", file=sys.stderr)
            callbacks += 1
        observed = monotonic()
        if due_health:
            health_deadline += health_interval_seconds
            while health_deadline <= observed:
                health_deadline += health_interval_seconds
        if due_scan:
            scan_deadline += scan_interval_seconds
            while scan_deadline <= observed:
                scan_deadline += scan_interval_seconds


def print_cron() -> int:
    config, config_path, project, interpreter = bootstrap_automation()
    _tracker_adapter, pm_config_path = validate_pm_automation(project)
    lifecycle_root = validate_team_safety(config, project)
    seconds = scan_interval_seconds(config)
    if seconds < 60 or seconds % 60:
        raise MonitorError("--print-cron requires the scan interval to be a whole number of minutes")
    minutes = seconds // 60
    if minutes < 60 and 60 % minutes == 0:
        schedule = "* * * * *" if minutes == 1 else f"*/{minutes} * * * *"
    elif seconds % 3600 == 0:
        hours = seconds // 3600
        if hours == 1:
            schedule = "0 * * * *"
        elif hours < 24 and 24 % hours == 0:
            schedule = f"0 */{hours} * * *"
        elif hours == 24:
            schedule = "0 0 * * *"
        else:
            raise MonitorError(
                "--print-cron cannot represent the scan interval as a stable cron cadence; "
                "use a minute divisor of 60 or a whole-hour divisor of 24"
            )
    else:
        raise MonitorError(
            "--print-cron cannot represent the scan interval as a stable cron cadence; "
            "use a minute divisor of 60 or a whole-hour divisor of 24"
        )
    automation_root = contained(project, str(config.get("workspaceRoot") or ""), "workspaceRoot")
    log = managed_path(automation_root, "cron.log", label="cron log")
    team_config_assignment = ""
    if "STARTUP_FACTORY_TEAM_CONFIG" in os.environ:
        team_config_assignment = f"STARTUP_FACTORY_TEAM_CONFIG={shlex.quote(str(selected_team_config(project, SKILL_DIR)))} "
    command = (
        "umask 077 && "
        f"mkdir -p {shlex.quote(str(log.parent))} && "
        f"cd {shlex.quote(str(project))} && "
        f"STARTUP_FACTORY_PROJECT_ROOT={shlex.quote(str(project))} "
        f"STARTUP_FACTORY_AUTOMATION_CONFIG={shlex.quote(str(config_path))} "
        f"STARTUP_FACTORY_PM_CONFIG={shlex.quote(str(pm_config_path))} "
        f"{team_config_assignment}"
        f"STARTUP_FACTORY_LIFECYCLE_STATE_ROOT={shlex.quote(str(lifecycle_root))} "
        f"PATH={shlex.quote(ACTIVE_TRUSTED_PATH)} "
        f"{shlex.quote(str(interpreter))} -I -S -E -s {shlex.quote(str(Path(__file__).resolve()))} --once "
        f">> {shlex.quote(str(log))} 2>&1"
    )
    print(f"{schedule} {command}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--once", action="store_true")
    mode.add_argument("--watch", action="store_true")
    mode.add_argument("--healthcheck", action="store_true")
    mode.add_argument("--print-cron", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.print_cron:
        if args.dry_run:
            raise MonitorError("--dry-run does not combine with --print-cron")
        return print_cron()
    if args.healthcheck:
        if args.dry_run:
            raise MonitorError("--dry-run does not combine with --healthcheck")
        return one_healthcheck()
    if args.once:
        return one_pass(dry_run=args.dry_run)
    if args.dry_run:
        raise MonitorError("--watch does not combine with --dry-run")
    config, _config_path, _project, _interpreter = bootstrap_automation()
    if type(config.get("enabled")) is not bool:
        raise MonitorError("enabled must be true or false")
    scan_interval = scan_interval_seconds(config)
    health_interval = healthcheck_interval_seconds(config)
    print(
        "pm-agent: watching with independent "
        f"scan={scan_interval}s and health={health_interval}s clocks; "
        "this process is the clock owner"
    )
    watch_supervisor(
        lambda: one_pass(dry_run=False),
        one_healthcheck,
        scan_interval_seconds=scan_interval,
        health_interval_seconds=health_interval,
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except MonitorError as exc:
        print(f"pm-agent: {exc}", file=sys.stderr)
        raise SystemExit(1)
