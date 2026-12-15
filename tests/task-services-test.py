#!/usr/bin/env python3
"""Exercise the installed guest interface through a disposable Unix relay."""

import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
from threading import Thread
import unittest
from uuid import uuid4

PROGRAM = Path(__file__).resolve().parents[1] / "bin/task_services.py"
SCOPE = {
    "STARTUP_FACTORY_EXECUTION_KIND": "task",
    "STARTUP_FACTORY_TASK_ID": "TRIAL-1",
    "STARTUP_FACTORY_ATTEMPT": "3",
    "STARTUP_FACTORY_ROLE": "backend",
}


class TaskServices(unittest.TestCase):
    def invoke(self, *args, body=b"", scope=SCOPE):
        return subprocess.run(
            [sys.executable, "-IB", PROGRAM, *args],
            capture_output=True,
            input=body,
            timeout=6,
            env={**scope, "PATH": os.defpath, "EXAMPLE_SERVICE_TOKEN": "private-value"},
        )

    def exchange(self, *args, response, body=b"", trailing=b""):
        seen = []
        with (
            tempfile.TemporaryDirectory(dir="/tmp") as work,
            socket.socket(socket.AF_UNIX) as listener,
        ):
            path = str(Path(work) / "job.sock")
            listener.bind(path)
            listener.listen(1)
            listener.settimeout(4)

            def relay():
                with listener.accept()[0] as stream:
                    stream.settimeout(3)
                    with stream.makefile("rb") as source:
                        size = struct.unpack("!I", source.read(4))[0]
                        raw = source.read()
                        seen.append((size, raw))
                        data = response(json.loads(raw))
                        stream.sendall(struct.pack("!I", len(data)) + data + trailing)

            thread = Thread(target=relay)
            thread.start()
            result = self.invoke("--socket", path, *args, body=body)
            thread.join(5)
        self.assertEqual(len(seen), 1)
        size, raw = seen[0]
        self.assertEqual(size, len(raw))
        self.assertNotIn(b"private-value", raw)
        return json.loads(raw), result

    @staticmethod
    def reply(message, **overrides):
        fields = {k: message[k] for k in ("schemaVersion", "operation", "id")}
        return json.dumps({**fields, "messageId": str(uuid4()), **overrides}).encode()

    def test_scoped_delivery_and_replay_key(self):
        for operation in ("message.send", "evidence.send"):
            identifier = str(uuid4())
            message, result = self.exchange(
                operation,
                "reviewer",
                "--request-id",
                identifier,
                response=self.reply,
                body=b"synthetic note",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                message,
                {
                    "schemaVersion": 1,
                    "id": identifier,
                    "operation": "task." + operation,
                    "taskId": "TRIAL-1",
                    "attempt": 3,
                    "role": "backend",
                    "name": "reviewer",
                    "body": "synthetic note",
                },
            )
            self.assertEqual(json.loads(result.stdout)["id"], identifier)
            self.assertNotIn(b"synthetic", result.stdout)

    def test_confined_read(self):
        for operation in ("context.read", "evidence.read"):
            message, result = self.exchange(
                operation, "case", response=lambda msg: self.reply(msg, body="Résumé")
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["body"], "Résumé")
            self.assertNotIn("body", message)

    def test_no_scope_guessing_or_oversized_sends(self):
        for args, scope, body in (
            (["context.read", "case"], {}, b""),
            (
                ["context.read", "case"],
                {**SCOPE, "STARTUP_FACTORY_EXECUTION_KIND": "gate"},
                b"",
            ),
            (["context.read", "case"], {**SCOPE, "STARTUP_FACTORY_ATTEMPT": "0"}, b""),
            (["message.send", "reviewer"], SCOPE, b"A" * 8193),
            (["message.send", "reviewer"], SCOPE, b""),
            (["message.send", "https://example.invalid"], SCOPE, b"private"),
            (["evidence.send", "qa", "--request-id", "invalid"], SCOPE, b"private"),
        ):
            result = self.invoke(*args, scope=scope, body=body)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(result.stdout)
            self.assertNotIn(b"private", result.stderr)

    def test_rejects_malformed_or_mismatched_response_without_echo(self):
        for changes in (
            {"id": str(uuid4())},
            {"messageId": "x"},
            {"schemaVersion": True},
            {"operation": "task.evidence.read"},
            {"secret": "private"},
            {"body": 1},
        ):
            _, result = self.exchange(
                "context.read",
                "case",
                response=lambda msg: self.reply(msg, **{"body": "private", **changes}),
            )
            self.assertEqual(result.returncode, 2)
            self.assertFalse(result.stdout)
            self.assertNotIn(b"private", result.stderr)
        _, result = self.exchange(
            "context.read",
            "case",
            response=lambda msg: self.reply(msg, body="private"),
            trailing=b"!",
        )
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)


if __name__ == "__main__":
    unittest.main()
