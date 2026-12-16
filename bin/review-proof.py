#!/usr/bin/env python3
"""Run a trusted regression or preview command in disposable Git snapshots."""

from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from delivery_profile import _git, repository_root  # noqa: E402
from review_evidence import (  # noqa: E402
    COMMIT_RE,
    PROOF_ID,
    EvidenceError,
    proof_digest,
    proof_json,
    proof_lines,
    regression_blob,
    validate_proof,
    verify_proof_commits,
)

MAX_TREE = 128 * 1024 * 1024
MAX_OUTPUT = 2 * 1024 * 1024


def materialize(repo: Path, commit: str, folder: Path) -> None:
    """Write regular blobs directly, avoiding hooks, filters and export attributes."""
    listing = _git(repo, "ls-tree", "-rz", commit, max_output_bytes=4 * 1024 * 1024)
    entries = []
    objects = bytearray()
    for line in listing.rstrip(b"\0").split(b"\0") if listing else ():
        meta, raw_name = line.split(b"\t", 1)
        mode, kind, oid = meta.split()
        name = raw_name.decode("utf-8")
        if (
            mode not in {b"100644", b"100755"}
            or kind != b"blob"
            or "\\" in name
            or any(
                p in {"", ".", "..", ".git", ".env"} for p in name.lower().split("/")
            )
        ):
            raise EvidenceError(
                "unsupported path, symlink, .env or submodule in snapshot"
            )
        objects.extend(oid + b"\n")
        entries.append((folder / name, mode, oid))
    batch = _git(
        repo,
        "cat-file",
        "--batch",
        input_bytes=bytes(objects),
        max_output_bytes=MAX_TREE,
        timeout_seconds=60,
    )
    position = 0
    for target, mode, oid in entries:
        start = batch.index(b"\n", position) + 1
        found, kind, size = batch[position : start - 1].split()
        end = start + int(size)
        if found != oid or kind != b"blob" or batch[end : end + 1] != b"\n":
            raise EvidenceError("inconsistent Git object")
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as output:
            output.write(batch[start:end])
        target.chmod(0o700 if mode == b"100755" else 0o600)
        position = end + 1
    if position != len(batch):
        raise EvidenceError("unexpected Git object data")


def run(
    argv: list[str], cwd: Path, timeout: int, *, preview: bool = False
) -> tuple[dict, bytes]:
    if (
        not isinstance(argv, list)
        or not argv
        or not all(isinstance(arg, str) and arg and "\0" not in arg for arg in argv)
        or not Path(argv[0]).is_absolute()
    ):
        raise EvidenceError("supply a literal argv with an absolute executable")
    with (
        tempfile.TemporaryDirectory(prefix="proof-home-") as home,
        subprocess.Popen(
            argv,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL if preview else subprocess.STDOUT,
            start_new_session=True,
            env={
                "PATH": os.defpath,
                "HOME": home,
                "TMPDIR": home,
                "LC_ALL": "C",
                "REVIEW_PROOF_HEAD": cwd.name,
            },
        ) as process,
    ):
        deadline = time.monotonic() + timeout
        output = bytearray()
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise EvidenceError("check timed out")
                    chunk = os.read(process.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    output.extend(chunk)
                    if len(output) > MAX_OUTPUT:
                        raise EvidenceError("check output exceeded 2 MiB")
            code = process.wait(timeout=max(0, deadline - time.monotonic()))
        finally:
            if process.returncode is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    process.kill()
                    raise EvidenceError("could not confirm check cleanup") from None
    return {
        "argvSha256": proof_digest(proof_json(argv).encode()),
        "exit": code,
        "outputSha256": proof_digest(output),
    }, bytes(output)


def save_private(directory: Path, artifacts: dict[str, bytes], repo: Path) -> None:
    """Create one private evidence directory without replacing previous runs."""
    destination = directory.parent.resolve(strict=True) / directory.name
    if directory.name in {"", ".", ".."} or destination.is_relative_to(repo):
        raise EvidenceError(
            "use a new private evidence directory outside the repository"
        )
    destination.mkdir(mode=0o700)
    fd = os.open(destination, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name, content in artifacts.items():
            handle = os.open(
                name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd
            )
            with os.fdopen(handle, "wb") as stream:
                stream.write(content)
    finally:
        os.close(fd)


def matches_result(output: bytes, source: bytes, marker: str, opposite: str) -> bool:
    """Ignore echoed test source in tracebacks, including pytest's '>' line."""
    want, reject = marker.encode(), opposite.encode()
    quoted = {
        line.strip() for line in io.BytesIO(source) if want in line or reject in line
    }
    found = False
    for line in io.BytesIO(output):
        if want not in line and reject not in line:
            continue
        if line.strip().removeprefix(b">").strip() in quoted:
            continue
        if reject in line:
            return False
        found = True
    return found


def collect(args: argparse.Namespace) -> str:
    if (
        not COMMIT_RE.fullmatch(args.base)
        or not COMMIT_RE.fullmatch(args.head)
        or args.base == args.head
        or not 1 <= args.timeout <= 1800
    ):
        raise EvidenceError(
            "supply distinct full base and head commits and a timeout of 1–1800 seconds"
        )
    argv = args.command[1:] if args.command[:1] == ["--"] else args.command
    if args.test:
        if (
            not argv
            or not any(a.split("::")[0] == args.test for a in argv[1:])
            or not args.failure_text
            or not args.success_text
            or not args.failure_text.strip()
            or not args.success_text.strip()
        ):
            raise EvidenceError(
                "supply the test path in argv and distinct failure and success text"
            )
        if (
            args.failure_text in args.success_text
            or args.success_text in args.failure_text
            or any(c in args.failure_text + args.success_text for c in "\n\r")
        ):
            raise EvidenceError("result markers must be single-line and cannot overlap")
    elif argv or args.failure_text or args.success_text:
        raise EvidenceError("regression options need --test")
    if args.preview_argv is not None or args.preview_check is not None:
        if not PROOF_ID.fullmatch(args.preview_check or "") or not args.preview_argv:
            raise EvidenceError(
                "preview needs --preview-check ID and --preview-argv JSON"
            )
    elif not args.test:
        raise EvidenceError("select at least one check")
    repo = repository_root(args.repo)
    verify_proof_commits(repo, args.base, args.head)
    artifacts = {}
    record = {
        "version": 1,
        "base": args.base,
        "head": args.head,
        "regression": None,
        "preview": None,
    }
    if args.test:
        content = regression_blob(repo, args.head, args.test)
        regression = {"test": args.test}
        for key, commit, expected, marker, opposite in (
            ("before", args.base, 1, args.failure_text, args.success_text),
            ("after", args.head, 0, args.success_text, args.failure_text),
        ):
            with tempfile.TemporaryDirectory(prefix="proof-") as directory:
                cwd = Path(directory) / commit
                cwd.mkdir()
                materialize(repo, commit, cwd)
                test = cwd / args.test
                if key == "before":
                    test.parent.mkdir(parents=True, exist_ok=True)
                    test.write_bytes(content)
                if test.read_bytes() != content:
                    raise EvidenceError("regression test differs from HEAD")
                result, output = run(argv, cwd, args.timeout)
                if result["exit"] != expected or not matches_result(
                    output, content, marker, opposite
                ):
                    raise EvidenceError(
                        f"{key} check needs exit {expected} and only its own result marker"
                    )
                if test.is_symlink() or test.read_bytes() != content:
                    raise EvidenceError("check modified the regression test")
                regression[key] = {**result, "testSha256": proof_digest(content)}
                artifacts[key + ".log"] = output
        record["regression"] = regression
    if args.preview_check:
        with tempfile.TemporaryDirectory(prefix="preview-") as directory:
            cwd = Path(directory) / args.head
            cwd.mkdir()
            materialize(repo, args.head, cwd)
            result, output = run(args.preview_argv, cwd, args.timeout, preview=True)
            if result["exit"] != 0 or not output.strip():
                raise EvidenceError("preview must return success and nonempty evidence")
            record["preview"] = {"check": args.preview_check, **result}
            artifacts[
                "preview.png"
                if output.startswith(b"\x89PNG\r\n\x1a\n")
                else "preview.log"
            ] = output
    lines = proof_lines(record)
    validate_proof({}, lines, repo, args.base, args.head)
    if args.evidence_dir:
        save_private(args.evidence_dir, artifacts, repo)
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--base", required=True, help="exact review base SHA")
    parser.add_argument("--head", required=True, help="exact task head SHA")
    parser.add_argument("--test", help="regression path in the head commit")
    parser.add_argument("--failure-text", help="expected assertion text on the base")
    parser.add_argument("--success-text", help="expected success text on the head")
    parser.add_argument("--preview-check", help="preview check ID")
    parser.add_argument(
        "--preview-argv", type=json.loads, help="trusted JSON argument array"
    )
    parser.add_argument("--timeout", type=int, default=120, help="seconds per check")
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        help="new directory outside the project for private output",
    )
    parser.add_argument(
        "command", nargs=argparse.REMAINDER, help="-- /absolute/executable arguments"
    )
    args = parser.parse_args()
    try:
        print(collect(args))
    except EvidenceError as exc:
        print(f"review-proof: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, subprocess.SubprocessError):
        print(
            "review-proof: check or source unavailable, incomplete or timed out",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
