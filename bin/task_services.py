#!/usr/bin/env python3
"""Use a job-local service relay without receiving any service credentials."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import socket
import struct
import sys
import time
from uuid import UUID, uuid4

OPERATIONS = ("context.read", "evidence.read", "message.send", "evidence.send")
MAX_BODY = 8192
MAX_FRAME = 65536


def valid_id(value: str) -> bool:
    if not isinstance(value, str):
        return False
    parsed = UUID(value)
    return parsed.version == 4 and str(parsed) == value


def request(operation: str, name: str, request_id: str, body: str | None) -> dict:
    task = os.environ.get("STARTUP_FACTORY_TASK_ID", "")
    role = os.environ.get("STARTUP_FACTORY_ROLE", "")
    attempt = os.environ.get("STARTUP_FACTORY_ATTEMPT", "")
    if (
        os.environ.get("STARTUP_FACTORY_EXECUTION_KIND") != "task"
        or not 1 <= len(task) <= 1024
        or task == "-"
        or not task.isprintable()
        or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,79}", role)
        or not re.fullmatch(r"[1-9][0-9]{0,9}", attempt)
        or int(attempt) >= 2**31
        or not valid_id(request_id)
        or operation not in OPERATIONS
        or not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", name)
    ):
        raise ValueError("invalid scope")
    message = {
        "schemaVersion": 1,
        "id": request_id,
        "operation": "task." + operation,
        "taskId": task,
        "role": role,
        "attempt": int(attempt),
        "name": name,
    }
    if operation.endswith(".send"):
        if (
            not body
            or not body.strip()
            or "\0" in body
            or len(body.encode()) > MAX_BODY
        ):
            raise ValueError("invalid body")
        message["body"] = body
    elif body is not None:
        raise ValueError("unexpected body")
    return message


def _unique(items: list) -> dict:
    value = dict(items)
    if len(value) != len(items):
        raise ValueError("duplicate key")
    return value


def exchange(path: Path, message: dict) -> dict:
    """One bounded, length-prefixed UTF-8 request and one correlated reply."""
    raw = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode()
    if not path.is_absolute() or len(raw) > MAX_FRAME:
        raise ValueError("invalid relay request")
    end = time.monotonic() + 15
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(3)
        stream.connect(str(path))
        stream.sendall(struct.pack("!I", len(raw)) + raw)
        stream.shutdown(socket.SHUT_WR)

        def read(size: int, *, eof: bool = False) -> bytes:
            data = bytearray()
            while len(data) < size:
                stream.settimeout(max(0, end - time.monotonic()))
                chunk, _, flags, _ = stream.recvmsg(size - len(data), 0)
                if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or bool(chunk) == eof:
                    raise ValueError("invalid frame")
                if eof:
                    break
                data.extend(chunk)
            return bytes(data)

        size = struct.unpack("!I", read(4))[0]
        if not 0 < size <= MAX_FRAME:
            raise ValueError("invalid frame size")
        reply = json.loads(read(size).decode(), object_pairs_hook=_unique)
        read(1, eof=True)
    reading = message["operation"].endswith(".read")
    expected = {"schemaVersion", "id", "operation", "messageId"}
    if reading:
        expected.add("body")
    if (
        not isinstance(reply, dict)
        or set(reply) != expected
        or type(reply["schemaVersion"]) is not int
        or any(
            reply[key] != message[key] for key in ("schemaVersion", "id", "operation")
        )
        or not valid_id(reply["messageId"])
        or (
            reading
            and (
                not isinstance(reply["body"], str)
                or not reply["body"].strip()
                or "\0" in reply["body"]
                or len(reply["body"].encode()) > MAX_BODY
            )
        )
    ):
        raise ValueError("invalid service response")
    return reply


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=OPERATIONS)
    parser.add_argument("name", help="enrolled context, evidence or recipient name")
    parser.add_argument("--request-id", help="UUIDv4, reuse for identical retries")
    parser.add_argument(
        "--socket", type=Path, default=Path("/run/startup-factory/services.sock")
    )
    args = parser.parse_args()
    try:
        body = None
        if args.operation.endswith(".send"):
            body = sys.stdin.buffer.read(MAX_BODY + 1).decode()
        msg = request(
            args.operation,
            args.name,
            args.request_id if args.request_id is not None else str(uuid4()),
            body,
        )
        print(json.dumps(exchange(args.socket, msg), separators=(",", ":")))
    except (OSError, ValueError, RecursionError):
        print("task-services: denied or delivery unconfirmed", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
