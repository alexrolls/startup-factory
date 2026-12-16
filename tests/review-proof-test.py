#!/usr/bin/env python3
"""Exercise the collector and the same bind command used by the publication broker."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

BIN = Path(__file__).resolve().parents[1] / "bin"
sys.path.insert(0, str(BIN))
from review_evidence import proof_lines  # noqa: E402


class ReviewProofTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.repo = self.root / "project"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "user.name", "Test")
        (self.repo / "notify.py").write_text("messages = 2\n")
        self.base = self.commit()
        (self.repo / "notify.py").write_text("messages = 1\n")
        (self.repo / "test_notify.py").write_text(
            "import os, notify\n"
            "assert 'PROOF_PRIVATE' not in os.environ\n"
            "assert not os.path.exists('untracked')\n"
            "print('private trace')\n"
            "assert notify.messages == 1, 'delivered twice'\n"
            "print('one message')\n"
        )
        self.head = self.commit()
        (self.repo / "notify.py").write_text("raise Exception('dirty worktree')\n")
        (self.repo / "untracked").touch()
        self.test_args = [
            "--test",
            "test_notify.py",
            "--failure-text",
            "delivered twice",
            "--success-text",
            "one message",
            "--",
            sys.executable,
            "-B",
            "test_notify.py",
        ]
        self.preview = [
            "--preview-check",
            "inbox",
            "--preview-argv",
            json.dumps(
                [
                    sys.executable,
                    "-c",
                    "import os; print(os.environ['REVIEW_PROOF_HEAD'])",
                ]
            ),
        ]

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, text=True).strip()

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "test snapshot")
        return self.git("rev-parse", "HEAD")

    def invoke(self, name, *args):
        result = subprocess.run(
            [sys.executable, "-B", BIN / name, *args],
            cwd=self.repo,
            env={**os.environ, "PROOF_PRIVATE": "private-value"},
            capture_output=True,
            text=True,
            timeout=30,
        )
        for forbidden in ("private trace", "private-value", "Traceback"):
            self.assertNotIn(forbidden, result.stderr + result.stdout)
        return result

    def collect(self, *args):
        return self.invoke(
            "review-proof.py", "--base", self.base, "--head", self.head, *args
        )

    def bind(self, proof, description="work-kind: defect", *, delivery=None):
        request = self.root / "body"
        output = self.root / "bound"
        snapshot = self.root / "snapshot"
        output.unlink(missing_ok=True)
        request.write_text(
            "[review-request]\nFiles: notify.py, test_notify.py\n"
            + proof
            + "\n- backend\n"
        )
        snapshot.write_text(
            json.dumps({"tasks": [{"taskId": "fix", "description": description}]})
        )
        result = self.invoke(
            "review_evidence.py",
            "bind-request",
            request,
            self.base,
            self.head,
            "sha256:" + "a" * 64,
            output,
            "--repo",
            self.repo,
            "--snapshot",
            snapshot,
            "--task",
            "fix",
            *(["--delivery", delivery] if delivery is not None else []),
        )
        self.diagnostic = result.stderr
        if result.returncode:
            self.assertFalse(output.exists())
            self.assertIn("proof", result.stderr)
        else:
            self.assertIn(proof, output.read_text())
        return result.returncode

    def test_host_proof_waits_for_exact_delivery_and_commit(self):
        source = "Review-Proof-Source: host"
        delivery = "delivery-" + "7" * 32
        root = self.root / "lifecycle"
        root.mkdir(mode=0o700)
        proofs = root / "review-proofs"
        slot = proofs / (delivery + ".md")
        proof = self.collect(*self.test_args).stdout
        with patch.dict(
            os.environ, {"STARTUP_FACTORY_LIFECYCLE_STATE_ROOT": str(root)}
        ):
            self.assertEqual(self.bind(source, delivery=delivery), 75)
            self.assertIn(
                f"delivery={delivery} base={self.base} head={self.head}",
                self.diagnostic,
            )
            proofs.mkdir(mode=0o700)
            self.assertEqual(self.bind(source, delivery=delivery), 75)
            for invalid in ("../escape", "", "delivery-" + "a" * 33):
                self.assertEqual(self.bind(source, delivery=invalid), 1)
            self.assertEqual(self.bind(source), 1)
            for malformed in (
                source + "\n" + source,
                source + "\n" + proof,
                source.upper(),
                source + " ",
                "Review-Proof-Source: other",
            ):
                self.assertEqual(self.bind(malformed, delivery=delivery), 1)
            slot.write_text(proof)
            slot.chmod(0o600)
            self.assertEqual(self.bind(source, delivery="delivery-" + "6" * 32), 75)
            self.assertEqual(self.bind(source, delivery=delivery), 0)
            bound = (self.root / "bound").read_text()
            self.assertIn(source + "\n" + proof, bound)
            self.assertIn("Review-Package-SHA256: sha256:", bound)
            self.assertNotIn(proof, (self.root / "body").read_text())
            for malformed in (
                "",
                proof + "another line\n",
                proof + "\n",
                proof.replace(self.head, self.base),
                proof.replace("failed", "passed"),
                "x" * 8193,
            ):
                slot.write_text(malformed)
                self.assertEqual(self.bind(source, delivery=delivery), 1)

    def test_host_proof_refuses_unsafe_storage(self):
        source = "Review-Proof-Source: host"
        delivery = "delivery-" + "a" * 32
        root = self.root / "lifecycle"
        root.mkdir(mode=0o700)
        proofs = root / "review-proofs"
        proofs.mkdir(mode=0o700)
        slot = proofs / (delivery + ".md")
        raw = self.root / "raw"
        raw.write_text(self.collect(*self.test_args).stdout)
        raw.chmod(0o400)
        with patch.dict(
            os.environ, {"STARTUP_FACTORY_LIFECYCLE_STATE_ROOT": str(root)}
        ):
            slot.symlink_to(raw)
            self.assertEqual(self.bind(source, delivery=delivery), 1)
            slot.unlink()
            os.link(raw, slot)
            self.assertEqual(self.bind(source, delivery=delivery), 1)
            raw.unlink()
            self.assertEqual(self.bind(source, delivery=delivery), 0)
            slot.chmod(0o644)
            self.assertEqual(self.bind(source, delivery=delivery), 1)
            slot.chmod(0o400)
            proofs.chmod(0o755)
            self.assertEqual(self.bind(source, delivery=delivery), 1)
            proofs.chmod(0o700)
            proofs.rename(root / "relocated")
            proofs.symlink_to(root / "relocated")
            self.assertEqual(self.bind(source, delivery=delivery), 1)

    def test_exact_failure_success_and_preview(self):
        captured = self.collect(*self.preview, *self.test_args)
        self.assertEqual(captured.returncode, 0, captured.stderr)
        self.assertIn(
            "failed at base and passed at head, preview inbox passed", captured.stdout
        )
        self.assertEqual(
            self.bind(captured.stdout, "work-kind: defect\npreview-check: inbox"), 0
        )
        self.assertNotEqual(self.bind(captured.stdout, "preview-check: other"), 0)
        self.assertNotEqual(self.bind(captured.stdout.replace("failed", "passed")), 0)
        self.assertNotEqual(self.bind(captured.stdout * 2), 0)
        raw = captured.stdout.split("Review-Proof: ")[1]
        for field, update in (
            (["base"], self.head),
            (["head"], self.base),
            (["regression", "before", "exit"], 0),
            (["regression", "after", "exit"], 1),
            (["regression", "before", "argvSha256"], "sha256:" + "1" * 64),
            (["regression", "after", "testSha256"], "sha256:" + "1" * 64),
            (["regression", "test"], "../notify.py"),
            (["preview", "exit"], False),
            (["preview", "outputSha256"], "no"),
            (["preview", "outputSha256"], "sha256:" + hashlib.sha256(b"").hexdigest()),
            (
                ["regression", "after", "outputSha256"],
                json.loads(raw)["regression"]["before"]["outputSha256"],
            ),
        ):
            with self.subTest(field=field):
                record = json.loads(raw)
                target = record
                for part in field[:-1]:
                    target = target[part]
                target[field[-1]] = update
                self.assertNotEqual(self.bind(proof_lines(record)), 0)
        self.assertIn("dirty worktree", (self.repo / "notify.py").read_text())

    def test_missing_case_metadata_and_optional_preview(self):
        self.assertEqual(self.bind("", "work-kind: change"), 0)
        for description in (
            "work-kind: defect",
            "title\r\u00a0work-kind:\u00a0defect",
            "preview-check: inbox",
            "work-kind: change\nwork-kind: defect",
        ):
            self.assertNotEqual(self.bind("", description), 0)
        preview = self.collect(*self.preview)
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertEqual(self.bind(preview.stdout, "preview-check: inbox"), 0)
        self.assertNotEqual(self.bind(preview.stdout), 0)
        case = self.collect(*self.test_args)
        self.assertEqual(case.returncode, 0, case.stderr)
        self.assertEqual(self.bind(case.stdout), 0)
        self.assertNotEqual(self.bind(case.stdout, "preview-check: inbox"), 0)

    def test_artifacts_match_receipts_and_never_overwrite(self):
        destination = self.root / "private"
        args = ["--evidence-dir", destination, *self.preview, *self.test_args]
        result = self.collect(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(result.stdout.split("Review-Proof: ")[1])
        self.assertEqual(destination.stat().st_mode & 0o777, 0o700)
        for name, report in (
            ("before.log", receipt["regression"]["before"]),
            ("after.log", receipt["regression"]["after"]),
            ("preview.log", receipt["preview"]),
        ):
            path = destination / name
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(
                report["outputSha256"],
                "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
            )
        self.assertEqual((destination / "preview.log").read_text().strip(), self.head)
        self.assertNotEqual(self.collect(*args).returncode, 0)
        self.assertNotEqual(
            self.collect(
                "--evidence-dir", self.repo / "private", *self.preview
            ).returncode,
            0,
        )
        self.assertFalse((self.repo / "private").exists())

    def test_reject_false_signals_and_failed_preview(self):
        for command in (
            [*self.test_args[:-1], "notify.py"],
            [
                *self.test_args[:7],
                sys.executable,
                "-c",
                "print('one message')",
                "test_notify.py",
            ],
            [
                *self.test_args[:7],
                sys.executable,
                "-c",
                "raise Exception('broken setup')",
                "test_notify.py",
            ],
            [
                *self.test_args[:7],
                sys.executable,
                "-c",
                "print('delivered twice'); exit(1)",
                "test_notify.py",
            ],
            [*self.test_args[:5], "wrong successful text", *self.test_args[6:]],
            [*self.preview[:-1], '["/usr/bin/false"]'],
            [*self.preview[:-1], '["/usr/bin/true"]'],
            [*self.preview[:-1], '["relative/path"]'],
            [
                "--timeout",
                "1",
                *self.preview[:-1],
                json.dumps([sys.executable, "-c", "import time; time.sleep(20)"]),
            ],
        ):
            with self.subTest(command=command):
                result = self.collect(*command)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)

    def test_reject_contradictory_regression_logs(self):
        # A wrapper can echo both configured markers and still exit 1 then 0.
        for ambiguous in (1, 2):
            command = (
                "import notify; "
                "print('delivered twice' if notify.messages == 2 else 'one message'); "
                f"print('delivered twice / one message' if notify.messages == {ambiguous} else ''); "
                "raise SystemExit(int(notify.messages != 1))"
            )
            result = self.collect(
                *self.test_args[:7], sys.executable, "-c", command, "test_notify.py"
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)

    def test_traceback_quoting_the_test_is_not_a_failure_marker(self):
        (self.repo / "notify.py").write_text("messages = 1\n")
        test = self.repo / "test_notify.py"
        line = "assert notify.deliver_once() == 1, 'delivered twice'"
        test.write_text(f"import notify\ndef test_notify():\n    {line}\n")
        self.head = self.commit()
        command = (
            "import notify; "
            f"print({('>       ' + line + chr(10) + 'E       AttributeError: deliver_once')!r} "
            "if notify.messages == 2 else 'one message'); "
            "raise SystemExit(int(notify.messages != 1))"
        )
        result = self.collect(
            *self.test_args[:7],
            sys.executable,
            "-c",
            command,
            "test_notify.py::test_notify",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(result.stdout)

    def test_markers_cannot_contain_one_another(self):
        result = self.collect(*self.test_args[:5], "twice", *self.test_args[6:])
        self.assertIn("overlap", result.stderr)
        self.assertFalse(result.stdout)

    def test_require_actual_commit_ids_even_for_preview(self):
        proof = self.collect(*self.preview)
        original_record = json.loads(proof.stdout.split("Review-Proof: ")[1])
        for attr in ("base", "head"):
            original = getattr(self, attr)
            self.git("tag", "-a", attr, "-m", "annotated snapshot", original)
            setattr(self, attr, self.git("rev-parse", "refs/tags/" + attr))
            result = self.collect(*self.preview)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)
            changed = {**original_record, attr: getattr(self, attr)}
            self.assertNotEqual(
                self.bind(proof_lines(changed), "preview-check: inbox"), 0
            )
            setattr(self, attr, original)
        self.base, self.head = self.head, self.base
        reversed_pair = dict(original_record, head=self.head, base=self.base)
        self.assertNotEqual(
            self.bind(proof_lines(reversed_pair), "preview-check: inbox"), 0
        )

    def test_symlink_in_snapshot_cannot_redirect_overlay(self):
        (self.repo / "link").symlink_to(self.root)
        self.head = self.commit()
        result = self.collect(*self.test_args)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symlink", result.stderr)
        self.assertFalse(result.stdout)


if __name__ == "__main__":
    unittest.main()
