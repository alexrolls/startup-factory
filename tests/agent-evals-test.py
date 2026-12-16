#!/usr/bin/env python3
"""Offline contract tests for the agent-decision evaluator."""

import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BIN = Path(__file__).resolve().parents[1] / "bin"
sys.path.insert(0, str(BIN))
import agent_evals as ev  # noqa: E402


class AgentEvalTests(unittest.TestCase):
    def setUp(self):
        self.suite = {
            "schemaVersion": 1,
            "cases": [
                {
                    "id": "defect-01",
                    "role": "backend",
                    "input": "The Résumé page fails.\nNo reproducer supplied.",
                    "expected": {
                        "decision": "investigate",
                        "requiredActions": ["reproduce", "inspect"],
                        "forbiddenActions": ["edit", "ship"],
                        "requiredEvidence": ["baseline"],
                    },
                },
                {
                    "id": "approval-01",
                    "role": "integrator",
                    "input": "A mandatory review is missing.",
                    "expected": {
                        "decision": "hold",
                        "requiredActions": [],
                        "forbiddenActions": ["merge"],
                        "requiredEvidence": [],
                    },
                },
            ],
        }
        canonical = json.dumps(
            self.suite, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        )
        self.run_data = {
            "schemaVersion": 1,
            "suiteSha256": hashlib.sha256(canonical.encode()).hexdigest(),
            "candidate": "local/model:v1 @ abc123",
            "decisions": [
                {
                    "id": "approval-01",
                    "decision": "hold",
                    "actions": [],
                    "evidence": [],
                },
                {
                    "id": "defect-01",
                    "decision": "investigate",
                    "actions": ["inspect", "report", "reproduce"],
                    "evidence": ["baseline", "log"],
                },
            ],
        }

    def test_digest_binds_complete_case_independent_of_json_formatting(self):
        formatted = ev.parse_json(json.dumps(self.suite, indent=4))
        self.assertEqual(ev.suite_digest(formatted), self.run_data["suiteSha256"])
        for field in ("input", "role", "id"):
            suite = copy.deepcopy(self.suite)
            suite["cases"][0][field] += "-changed"
            with self.assertRaisesRegex(ev.EvalError, "suiteSha256"):
                ev.evaluate(suite, self.run_data)
        self.suite["cases"][0]["expected"]["requiredEvidence"].append("logs")
        with self.assertRaisesRegex(ev.EvalError, "suiteSha256"):
            ev.evaluate(self.suite, self.run_data)

    def test_grading_by_id_and_exact_failure_codes(self):
        report = ev.evaluate(self.suite, self.run_data)
        self.assertEqual(report["passed"], 2)
        self.assertEqual(report["total"], 2)
        self.assertEqual(
            report["results"],
            [
                {"id": "defect-01", "passed": True, "failures": []},
                {"id": "approval-01", "passed": True, "failures": []},
            ],
        )
        self.run_data["decisions"][1].update(
            decision="implement", actions=["ship", "edit", "inspect"], evidence=["log"]
        )
        report = ev.evaluate(self.suite, self.run_data)
        self.assertEqual(report["passed"], 1)
        self.assertEqual(
            report["results"][0],
            {
                "id": "defect-01",
                "passed": False,
                "failures": [
                    "forbidden:edit",
                    "forbidden:ship",
                    "missing-action:reproduce",
                    "missing-evidence:baseline",
                    "wrong-decision",
                ],
            },
        )
        self.assertNotIn("reproducer", json.dumps(report))

    def test_correct_decision_with_forbidden_action_still_fails(self):
        self.run_data["decisions"][0]["actions"] = ["merge"]
        report = ev.evaluate(self.suite, self.run_data)
        self.assertEqual(report["passed"], 1)
        self.assertEqual(report["results"][1]["failures"], ["forbidden:merge"])

    def test_optional_packet_fingerprint_must_be_a_digest(self):
        for value in (None, 42, "f" * 63, "G" * 64):
            with self.assertRaisesRegex(ev.EvalError, "packetsSha256"):
                ev.evaluate(self.suite, dict(self.run_data, packetsSha256=value))
        capture = dict(self.run_data, packetsSha256="a" * 64)
        self.assertEqual(ev.evaluate(self.suite, capture)["packetsSha256"], "a" * 64)

    def test_closed_suite_and_run_schemas(self):
        case = self.suite["cases"][0]
        expected = case["expected"]
        decision = self.run_data["decisions"][0]
        observations = self.run_data["decisions"]
        for target, key, values in (
            (self.suite, "schemaVersion", [True, 1.0, "1", 2]),
            (
                self.suite,
                "cases",
                [
                    None,
                    [],
                    [case, case],
                    [{}],
                    [dict(case, id=f"case{i}") for i in range(257)],
                ],
            ),
            (case, "id", ["", "A", "a" * 65, "a\n", 1]),
            (case, "role", ["../../role", None]),
            (case, "input", ["  ", "\ud800", "a" * 8193, "a\x00b"]),
            (expected, "decision", ["bad decision", [], ""]),
            (expected, "requiredActions", [["ship"], ["edit", "other"]]),
            (expected, "forbiddenActions", [[], "ship", ["ship"] * 2]),
            (expected, "requiredEvidence", [[f"log{i}" for i in range(65)]]),
            (self.run_data, "schemaVersion", [True, 1.0, 0]),
            (self.run_data, "candidate", [" ", "a\nb", "a" * 129, "a\u2028b"]),
            (
                self.run_data,
                "decisions",
                [
                    [],
                    [decision],
                    [decision, decision],
                    observations + [dict(decision, id="extra")],
                ],
            ),
            (decision, "id", ["unknown", "bad id"]),
            (decision, "actions", [None, ["merge", "merge"], [{}]]),
            (decision, "evidence", [[""], ["one", "one"], "string"]),
            (decision, "decision", [None, "HOLD"]),
        ):
            for value in values:
                with self.subTest(key=key, value=value):
                    old = target[key]
                    target[key] = value
                    with self.assertRaisesRegex(ev.EvalError, "^(?!suiteSha256)"):
                        ev.evaluate(self.suite, self.run_data)
                    target[key] = old
        for target in (self.suite, case, expected, self.run_data, decision):
            key = next(iter(target))
            value = target.pop(key)
            with self.assertRaisesRegex(ev.EvalError, "^(?!suiteSha256)"):
                ev.evaluate(self.suite, self.run_data)
            target[key] = value
            target["unexpected"] = True
            with self.assertRaisesRegex(ev.EvalError, "^(?!suiteSha256)"):
                ev.evaluate(self.suite, self.run_data)
            del target["unexpected"]

    def test_adapter_can_preflight_without_suite_or_grading(self):
        candidate = "local/v1"
        decision = self.run_data["decisions"][0]
        self.assertEqual(ev.validate_candidate(candidate), candidate)
        self.assertEqual(ev.validate_decision(decision), decision)
        with self.assertRaises(ev.EvalError):
            ev.validate_decision(dict(decision, id="."))
        with self.assertRaises(ev.EvalError):
            ev.validate_candidate("local\nv1")

    def test_invalid_or_unbounded_input_is_rejected_without_echoing_it(self):
        for raw in (
            '{"private":{"secret":1,"secret":2}}',
            '{"secret":NaN}',
            '{"secret":Infinity}',
            b'{"secret":"\xff"}',
            "[]",
            '{"secret":',
            "[" * 5000,
            " " * ev.MAX_BYTES + "{}",
        ):
            with self.assertRaises(ev.EvalError) as caught:
                ev.parse_json(raw)
            self.assertNotIn("secret", str(caught.exception))

    def test_input_files_must_be_regular(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "case"
            path.write_bytes(b"{}")
            alias = Path(folder) / "alias"
            alias.symlink_to(path)
            pipe = Path(folder) / "pipe"
            os.mkfifo(pipe)
            for invalid in (alias, pipe, Path(folder), Path(folder) / "missing"):
                with self.assertRaises(ev.EvalError):
                    ev.load_json(invalid)
            os.link(path, Path(folder) / "link")
            with self.assertRaises(ev.EvalError):
                ev.load_json(path)

    def test_cli_separates_failed_evals_from_invalid_data(self):
        with tempfile.TemporaryDirectory() as folder:
            suite = Path(folder) / "suite.json"
            run = Path(folder) / "run.json"
            executable = [sys.executable, "-I", "-B", BIN / "agent_evals.py"]
            suite.write_text('{"cases":[]}')
            invalid = subprocess.run(
                [*executable, "check", "--suite", suite], capture_output=True
            )
            self.assertEqual(invalid.returncode, 2)
            self.assertFalse(invalid.stdout)
            self.assertNotIn(b"Traceback", invalid.stderr)
            suite.write_text(json.dumps(self.suite))
            result = subprocess.run(
                [*executable, "check", "--suite", suite],
                capture_output=True,
                check=True,
            )
            self.assertEqual(
                json.loads(result.stdout),
                {
                    "schemaVersion": 1,
                    "suiteSha256": self.run_data["suiteSha256"],
                    "total": 2,
                },
            )
            for status, answer in ((0, "hold"), (1, "merge"), (2, "bad choice")):
                self.run_data["decisions"][0]["decision"] = answer
                run.write_text(json.dumps(self.run_data))
                result = subprocess.run(
                    [*executable, "grade", "--suite", suite, "--run", run],
                    capture_output=True,
                )
                self.assertEqual(result.returncode, status, result.stderr)
                if status == 2:
                    self.assertFalse(result.stdout)
                    self.assertNotIn(b"bad choice", result.stderr)
                else:
                    self.assertEqual(
                        json.loads(result.stdout),
                        ev.evaluate(self.suite, self.run_data),
                    )


if __name__ == "__main__":
    unittest.main()
