#!/usr/bin/env python3
"""Prepare blind role exercises or capture decisions from an explicit adapter.

The adapter is trusted executable code. A scratch directory and a minimal
environment reduce accidental context sharing. They provide no OS sandbox.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
from agent_evals import (  # noqa: E402
    EvalError,
    MAX_BYTES,
    encode,
    load_json,
    parse_json,
    prepare,
    validate_candidate,
    validate_decision,
)


def invoke(command: list[str], packet: dict, timeout: int, env: dict) -> dict:
    with (
        tempfile.TemporaryDirectory(prefix="sf-eval-") as work,
        tempfile.TemporaryFile() as prompt,
    ):
        prompt.write(encode(packet) + b"\n")
        prompt.seek(0)
        with subprocess.Popen(
            command,
            cwd=work,
            env={"PATH": os.defpath, "HOME": work, "TMPDIR": work, **env},
            stdin=prompt,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        ) as process:
            limit = time.monotonic() + timeout
            output = bytearray()
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    while True:
                        remaining = limit - time.monotonic()
                        if remaining <= 0 or not selector.select(remaining):
                            raise EvalError("adapter timed out")
                        chunk = os.read(process.stdout.fileno(), 16384)
                        if not chunk:
                            break
                        output.extend(chunk)
                        if len(output) > 65536:
                            raise EvalError("adapter output too large")
                if process.wait(timeout=max(0, limit - time.monotonic())) != 0:
                    raise EvalError("adapter failed")
            except subprocess.TimeoutExpired as exc:
                raise EvalError("adapter timed out") from exc
            finally:
                if process.returncode is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    except PermissionError:
                        process.kill()
                        raise EvalError(
                            "could not confirm adapter group cleanup"
                        ) from None

    try:
        decision = validate_decision(parse_json(bytes(output)))
    except EvalError as exc:
        raise EvalError("invalid adapter response") from exc
    if decision["id"] != packet["id"]:
        raise EvalError("adapter returned the wrong case id")
    vocabulary = packet["vocabulary"]
    if (
        decision["decision"] not in vocabulary["decisions"]
        or set(decision["actions"]).difference(vocabulary["actions"])
        or set(decision["evidence"]).difference(vocabulary["evidence"])
    ):
        raise EvalError("adapter returned unknown vocabulary labels")
    return decision


def save_key(destination: Path, prepared: dict) -> None:
    """Keep descriptive case IDs separate from the candidate's blind inputs."""
    if "caseIds" not in prepared:
        raise EvalError("--key-out requires a version 2 suite")
    key = {
        k: prepared[k]
        for k in ("schemaVersion", "caseIds", "suiteSha256", "packetsSha256")
    }
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent) as temp:
            temp.write(encode(key) + b"\n")
            temp.flush()
            os.fsync(temp.fileno())
            os.link(temp.name, destination)
    except OSError:
        raise EvalError(
            "--key-out needs a new file in a writable private directory"
        ) from None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", type=Path, default=ROOT / "evals/agents.json")
    parser.add_argument(
        "--vocabulary", type=Path, default=ROOT / "evals/vocabulary.json"
    )
    parser.add_argument("--candidate", help="model, prompt revision and trial name")
    parser.add_argument(
        "--emit-packets",
        action="store_true",
        help="print blind inputs without running code",
    )
    parser.add_argument(
        "--key-out",
        type=Path,
        help="save the operator's version 2 case ID mapping separately with --emit-packets",
    )
    parser.add_argument(
        "--timeout", type=int, default=90, help="seconds per case (1-600)"
    )
    parser.add_argument(
        "--pass-env",
        action="append",
        default=[],
        metavar="NAME",
        help="explicitly forward a variable to the trusted adapter",
    )
    parser.add_argument(
        "adapter", nargs=argparse.REMAINDER, help="-- /absolute/adapter [args...]"
    )
    args = parser.parse_args()
    command = args.adapter[1:] if args.adapter[:1] == ["--"] else args.adapter
    if not 1 <= args.timeout <= 600:
        parser.error("--timeout must be between 1 and 600")
    if args.emit_packets:
        if command or args.candidate is not None or args.pass_env:
            parser.error("--emit-packets cannot run an adapter")
    elif args.key_out is not None:
        parser.error("--key-out requires --emit-packets")
    elif not command or not Path(command[0]).is_absolute() or args.candidate is None:
        parser.error(
            "provide --candidate NAME -- /absolute/adapter [args...] or --emit-packets"
        )
    try:
        prepared = prepare(load_json(args.suite), load_json(args.vocabulary))
        if args.emit_packets:
            if args.key_out is not None:
                save_key(args.key_out, prepared)
            prepared.pop("caseIds", None)
            sys.stdout.buffer.write(encode(prepared) + b"\n")
            return 0
        validate_candidate(args.candidate)
        if any(
            not name.isidentifier()
            or name not in os.environ
            or name in {"HOME", "PATH", "TMPDIR"}
            for name in args.pass_env
        ):
            raise EvalError("invalid or unset --pass-env name")
        env = {name: os.environ[name] for name in args.pass_env}
        results = []
        for index, packet in enumerate(prepared["packets"]):
            try:
                decision = invoke(command, packet, args.timeout, env)
                if "caseIds" in prepared:
                    decision["id"] = prepared["caseIds"][index]
                results.append(decision)
            except OSError as exc:
                raise EvalError(f"{packet['id']}: adapter unavailable") from exc
            except EvalError as exc:
                # Model output and process diagnostics can contain private text.
                raise EvalError(f"{packet['id']}: {exc}") from exc
        run = encode(
            {
                "schemaVersion": prepared["schemaVersion"],
                "suiteSha256": prepared["suiteSha256"],
                "packetsSha256": prepared["packetsSha256"],
                "candidate": args.candidate,
                "decisions": results,
            }
        )
        if len(run) + 1 > MAX_BYTES:
            raise EvalError("run exceeds 1 MiB")
        sys.stdout.buffer.write(run + b"\n")
        return 0
    except EvalError as exc:
        print(f"run-agent-evals: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
