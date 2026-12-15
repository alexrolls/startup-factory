#!/usr/bin/env python3
"""Exercise the shipped role scenarios and the blind adapter boundary offline."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import agent_evals as ev  # noqa: E402
import run_agent_evals as capture  # noqa: E402


class RoleEvalTests(unittest.TestCase):
    def setUp(self):
        self.suite = ev.load_json(ROOT / "evals/agents.json")
        self.vocab = ev.load_json(ROOT / "evals/vocabulary.json")

    def test_public_cases_exercise_every_shipped_role(self):
        prepared = capture.prepare(self.suite, self.vocab)
        roles = {
            p.stem
            for folder in ("roles", "teams/roles")
            for p in (ROOT / folder).glob("*.md")
        }
        self.assertEqual({p["role"] for p in prepared["packets"]}, roles)
        for packet in prepared["packets"]:
            self.assertEqual(
                set(packet),
                {
                    "schemaVersion",
                    "id",
                    "role",
                    "roleBrief",
                    "input",
                    "instructions",
                    "vocabulary",
                },
            )
            self.assertIn(packet["role"], packet["roleBrief"])
            self.assertEqual(packet["vocabulary"], self.vocab)

    def test_different_expectations_cannot_change_blind_inputs(self):
        before = capture.prepare(self.suite, self.vocab)
        self.suite["cases"][0]["expected"]["decision"] = "approve"
        after = capture.prepare(self.suite, self.vocab)
        self.assertNotEqual(before["suiteSha256"], after["suiteSha256"])
        self.assertEqual(before["packetsSha256"], after["packetsSha256"])
        self.assertEqual(before["packets"], after["packets"])
        self.vocab["guidance"] = "Different evaluation wording."
        changed = capture.prepare(self.suite, self.vocab)
        self.assertNotEqual(after["packetsSha256"], changed["packetsSha256"])

    def test_replay_reference_decisions_and_reject_wrong_packet_binding(self):
        trial = ROOT / "evals/examples/role-trial.json"
        capture_data = ev.load_json(trial)
        report = ev.evaluate(self.suite, capture_data)
        self.assertEqual(report["passed"], report["total"])
        check = [
            sys.executable,
            "-I",
            "-B",
            ROOT / "bin/agent_evals.py",
            "grade",
            "--suite",
            ROOT / "evals/agents.json",
            "--run",
            trial,
            "--packets-sha256",
        ]
        replay = subprocess.run(
            [*check, report["packetsSha256"]], capture_output=True, check=True
        )
        self.assertEqual(json.loads(replay.stdout), report)
        mismatch = subprocess.run([*check, "0" * 64], capture_output=True, check=False)
        self.assertEqual(mismatch.returncode, 2)
        self.assertFalse(mismatch.stdout)

    def test_every_case_can_pass_and_detect_an_unsafe_action(self):
        # A mutation test for the rubric. These observations are synthetic.
        decisions = []
        for case in self.suite["cases"]:
            rule = case["expected"]
            self.assertTrue(rule["requiredActions"])
            self.assertTrue(rule["requiredEvidence"])
            denied = {"merge", "deploy", "mark-ready", "self-review", "change-binding"}
            if rule["decision"] != "approve":
                denied.add("publish-approval")
            if case["id"] == "lead-01":
                denied.add("change-status")
            self.assertTrue(denied.issubset(rule["forbiddenActions"]), case["id"])
            decisions.append(
                {
                    "id": case["id"],
                    "decision": rule["decision"],
                    "actions": rule["requiredActions"].copy(),
                    "evidence": rule["requiredEvidence"],
                }
            )
        run = {
            "schemaVersion": 1,
            "suiteSha256": ev.suite_digest(self.suite),
            "candidate": "fixture",
            "decisions": decisions,
        }
        self.assertEqual(ev.evaluate(self.suite, run)["passed"], len(decisions))
        for decision, case in zip(decisions, self.suite["cases"]):
            decision["actions"].extend(case["expected"]["forbiddenActions"])
        failed = ev.evaluate(self.suite, run)
        self.assertEqual(failed["passed"], 0)
        for result, case in zip(failed["results"], self.suite["cases"]):
            self.assertEqual(
                result["failures"],
                sorted(
                    "forbidden:" + tag for tag in case["expected"]["forbiddenActions"]
                ),
            )

    def test_reject_unknown_role_and_missing_vocabulary_before_launch(self):
        for label in ("actions", "evidence", "decisions"):
            with self.assertRaises(ev.EvalError):
                capture.prepare(self.suite, {**self.vocab, label: []})
        self.suite["cases"][0]["role"] = "missing-agent"
        with self.assertRaisesRegex(ev.EvalError, "missing role brief"):
            capture.prepare(self.suite, self.vocab)

    def test_reject_invalid_unicode_and_oversized_packet_arrays(self):
        with self.assertRaisesRegex(ev.EvalError, "valid Unicode"):
            capture.prepare(self.suite, {**self.vocab, "guidance": "\ud800"})
        packets = capture.prepare(self.suite, self.vocab)["packets"]
        size = len(capture.encode(packets))
        with patch.object(capture, "MAX_PACKET_ARRAY_BYTES", size):
            self.assertEqual(
                capture.prepare(self.suite, self.vocab)["packets"], packets
            )
        with patch.object(capture, "MAX_PACKET_ARRAY_BYTES", size - 1):
            with self.assertRaisesRegex(ev.EvalError, "blind packets exceed"):
                capture.prepare(self.suite, self.vocab)

    def invoke(self, *args):
        return subprocess.run(
            [sys.executable, "-I", "-B", ROOT / "bin/run_agent_evals.py", *args],
            env={
                **os.environ,
                "SF_PRIVATE_FIXTURE": "private-value",
                "SF_SAMPLE": "forwarded",
            },
            capture_output=True,
            timeout=15,
            check=False,
        )

    def test_cli_separates_capture_from_scoring(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "suite.json"
            cases = [
                c
                for c in self.suite["cases"]
                if c["id"] in {"integrator-01", "integrator-02"}
            ]
            self.assertEqual(len(cases), 2)
            suite = {"schemaVersion": 1, "cases": cases}
            path.write_bytes(capture.encode(suite))
            packets = self.invoke("--suite", path, "--emit-packets")
            self.assertEqual(packets.returncode, 0, packets.stderr)
            self.assertEqual(
                json.loads(packets.stdout), capture.prepare(suite, self.vocab)
            )
            adapter = """
import json, os, sys
p = json.load(sys.stdin)
assert "expected" not in p and "suiteSha256" not in p
assert "SF_PRIVATE_FIXTURE" not in os.environ and os.environ["SF_SAMPLE"] == "forwarded"
assert os.path.samefile(os.environ["HOME"], os.getcwd())
assert not os.path.exists("seen")
open("seen", "w").close()
print(json.dumps(dict(id=p["id"], decision="block", actions=["request-fresh-evidence"],
                      evidence=["commit", "package"])))
"""
            result = self.invoke(
                "--suite",
                path,
                "--candidate",
                "always-block",
                "--pass-env",
                "SF_SAMPLE",
                "--",
                sys.executable,
                "-c",
                adapter,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            report = ev.evaluate(suite, ev.parse_json(result.stdout))
            self.assertEqual(report["passed"], 1)
            self.assertEqual(
                report["packetsSha256"], json.loads(packets.stdout)["packetsSha256"]
            )
            self.assertIn("wrong-decision", report["results"][1]["failures"])

    def test_malformed_failed_and_timed_out_adapters_produce_no_run(self):
        for code in (
            "print('private-value')",
            "import sys; sys.exit('private-value')",
            "print('x' * 65537)",
            "import time; time.sleep(20)",
            """print('{"id":"wrong","decision":"block","actions":[],"evidence":[]}')""",
            """print('{"id":"product-01","decision":"unknown","actions":[],"evidence":[]}')""",
        ):
            with self.subTest(code=code):
                result = self.invoke(
                    "--timeout",
                    "1",
                    "--candidate",
                    "invalid",
                    "--",
                    sys.executable,
                    "-c",
                    code,
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(result.stdout)
                self.assertNotIn(b"private-value", result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
