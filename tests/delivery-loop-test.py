#!/usr/bin/env python3
"""Exercise intake and scheduled checks against real local tracker exports."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "bin"
sys.path.insert(0, str(BIN))


def load(name):
    spec = importlib.util.spec_from_file_location(name, BIN / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pm = load("pm-agent")
runtime = load("runtime-state")


def task(name, description, status="Planned"):
    return {
        "taskId": name,
        "title": name,
        "description": description,
        "labels": [],
        "status": status,
        "blockedBy": [],
        "comments": [
            {"body": f"[{tag}]"}
            for tag in ("design-note", "design-approved", "sceptical-design-approved")
        ],
    }


class Triage(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.path = self.root / "tasks.json"

    def run_plan(self, tasks, *args):
        self.path.write_text(json.dumps({"featureId": "f", "tasks": tasks}))
        return subprocess.run(
            [
                sys.executable,
                BIN / "dispatch-plan.py",
                "--skill",
                ROOT,
                "--workdir",
                self.root,
                "--team",
                "team",
                "--feature",
                "f",
                "--stuck-minutes",
                "15",
                "--execution",
                "sequential",
                *args,
            ],
            text=True,
            capture_output=True,
            check=True,
        )

    def test_decisions_and_real_dispatch(self):
        inputs = [
            task("A", "triage-key: billing"),
            task("B", "triage-key: billing"),
            task("C", "triage-fixed-in: " + "a" * 40 + "\ntriage-reproduction: passes"),
            task("D", "work-kind: defect"),
            task("E", "triage-reproduction: failed"),
            task("F", "triage-question: Private text"),
        ]
        self.assertFalse(pm.has_launch_eligible_task(inputs[2:], {"Planned"}))
        self.assertTrue(pm.has_launch_eligible_task(inputs, {"Planned"}))
        result = self.run_plan(inputs[::-1])
        self.assertIn("claim-task\tbackend\tA\t1", result.stdout)
        self.assertFalse(self.run_plan(inputs, "--task", "B").stdout)
        raw = subprocess.check_output([sys.executable, BIN / "triage.py", self.path])
        data = json.loads(raw)["tasks"]
        self.assertEqual(
            [x["decision"] for x in data.values()],
            [
                "ready",
                "duplicate",
                "already-fixed",
                "needs-clarification",
                "unreproducible",
                "needs-clarification",
            ],
        )
        self.assertNotIn(b"Private text", raw)

    def test_nullable_and_non_lf_tracker_descriptions(self):
        items = [task("old", None), task("defect", "details\rwork-kind: defect")]
        self.assertIn("claim-task\tbackend\told", self.run_plan(items).stdout)
        raw = subprocess.check_output([sys.executable, BIN / "triage.py", self.path])
        data = json.loads(raw)["tasks"]
        self.assertEqual(data["old"]["decision"], "ready")
        self.assertEqual(data["defect"]["decision"], "needs-clarification")

    def test_authoritative_claim_and_restart(self):
        item = task("A", "triage-question: Missing scope", "Active")
        item["assignee"] = "backend"
        self.assertFalse(self.run_plan([item]).stdout)
        args = SimpleNamespace(
            tasks=self.path,
            task="A",
            workspace=self.root,
            team=self.root.name,
            repo=self.root,
        )
        with self.assertRaisesRegex(SystemExit, "triage deferred"):
            runtime.cmd_claim_preflight(args)
        with self.assertRaisesRegex(SystemExit, "triage deferred"):
            runtime._cmd_packet_locked(args, {})
        item["description"] = "work-kind: defect\ntriage-reproduction: reproduced"
        self.assertIn("launch-task", self.run_plan([item]).stdout)

    def test_ambiguous_intake_and_dependencies(self):
        for text in (
            "triage-question:",
            "triage-fixed-in: abc",
            "triage: ready",
            "triage-reproduction: failed\nTRIAGE-REPRODUCTION: reproduced",
            "triage-duplicate-of: B",
            "triage-duplicate-of: A",
        ):
            item = task("A", text)
            item["comments"] = [{"body": "[design-note]"}]
            other = task("B", "")
            other["blockedBy"] = ["A"]
            self.assertFalse(self.run_plan([item, other]).stdout)
        self.assertIn("claim-task", self.run_plan([task("B", "")]).stdout)


class Outcomes(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(dir=Path.home().resolve())
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.repo = self.root / "project"
        subprocess.run(["git", "init", "-q", self.repo], check=True)
        self.feature = self.repo / ".workspace/task-manager/case/feature.md"
        self.feature.parent.mkdir(parents=True)
        self.original = (
            "# Billing [Resolved]\n\n## 1 Fix retries [Ready to deploy]\n\nDone.\n"
        )
        self.feature.write_text(self.original)
        self.observation = self.root / "reading.json"
        self.goal = dict(
            taskId=str(self.feature) + "#1",
            metric="retry_rate",
            baseline=10,
            target=2,
            windowSeconds=60,
            observationFile=str(self.observation),
        )
        self.config = json.loads((ROOT / "config/automation.config.json").read_text())
        self.config.update(enabled=True, outcomes={str(self.feature): self.goal})
        self.entry = dict(
            featureId=str(self.feature),
            runId="a" * 20,
            repository=str(self.repo),
            team="billing",
            state="deployed",
            preset="full-stack",
            baseCommit="b" * 40,
        )
        self.lifecycle = self.root / "protected"
        self.lifecycle.mkdir(mode=0o700)
        self.identity = pm.release_job_identity(self.entry, self.repo, 1, ["release"])
        self.job = pm.release_job_directory(self.lifecycle, self.identity)
        self.job.mkdir(mode=0o700)
        self.start = datetime(2026, 8, 1, tzinfo=timezone.utc)
        self.now = self.start + timedelta(seconds=90)
        result = dict(
            schemaVersion=1,
            identity=self.identity,
            state="completed",
            exitCode=0,
            completedAt=self.start.isoformat(),
        )
        pm.atomic_private_json(self.job / "result.json", result)
        self.entry["lastReleaseJob"] = result
        self.registry = self.repo / self.config["workspaceRoot"] / "state.json"
        self.registry.parent.mkdir(parents=True)
        self.registry.write_text(
            json.dumps(dict(schemaVersion=1, features={str(self.feature): self.entry}))
        )
        self.env = dict(
            PATH=os.environ["PATH"],
            TRACKER_ADAPTER="Markdown",
            TRACKER_PROJECT_ROOT=str(self.repo),
        )

    def observe(self, value, **changes):
        record = dict(
            featureId=str(self.feature),
            jobId=self.identity["jobId"],
            metric="retry_rate",
            actual=value,
            windowSeconds=60,
            observedAt=self.now.isoformat(),
            window=1,
        )
        record.update(changes)
        pm.atomic_private_json(self.observation, record)

    def check(self, dry_run=False):
        with patch.object(pm, "utc_now", return_value=self.now):
            pm.check_outcome(
                self.entry,
                self.goal,
                self.repo,
                self.lifecycle,
                self.env,
                self.config,
                ("human-work",),
                dry_run=dry_run,
            )

    def test_real_supervisor_pass_and_replay_after_interruption(self):
        self.observe(12)
        with (
            patch.object(
                pm,
                "bootstrap_automation",
                return_value=(
                    self.config,
                    ROOT / "config/automation.config.json",
                    self.repo,
                    Path(sys.executable),
                ),
            ),
            patch.object(
                pm,
                "validate_pm_automation",
                return_value=("Markdown", ROOT / "config/project-management.config.md"),
            ),
            patch.object(pm, "validate_team_safety", return_value=self.lifecycle),
            patch.object(pm, "validate_release_handoff", return_value=([], None, {})),
            patch.object(pm, "ACTIVE_TRUSTED_PATH", os.environ["PATH"]),
            patch.object(pm, "utc_now", return_value=self.now),
        ):
            self.assertEqual(pm.one_pass(dry_run=False), 0)
        receipt = self.job / "outcome.json"
        self.assertEqual(json.loads(receipt.read_text())["decision"], "regressed")
        receipt.unlink()
        self.check()
        self.check()
        content = self.feature.read_text()
        self.assertIn("# Billing [Planned]", content)
        self.assertIn("## 1 Fix retries [Ready to deploy]", content)
        self.assertEqual(content.count("[outcome-regression]"), 1)
        self.assertEqual(content.count("## 2 Investigate"), 1)
        self.assertIn("work-kind: research", content)
        subprocess.run(
            [BIN / "tracker-ops.sh", "claim", str(self.feature) + "#2", "backend"],
            cwd=self.repo,
            env=self.env,
            check=True,
            capture_output=True,
        )
        self.assertIn("**Assignee:** backend", self.feature.read_text())

    def test_resume_interrupted_followup_in_next_window(self):
        self.observe(11)
        run = pm.run

        def interrupt(args, **kwargs):
            if "outcome-followup" in args:
                raise pm.MonitorError("interrupted followup")
            return run(args, **kwargs)

        with patch.object(pm, "run", side_effect=interrupt):
            with self.assertRaisesRegex(pm.MonitorError, "interrupted followup"):
                self.check()
        self.now += timedelta(seconds=60)
        self.observe(1, window=2)
        self.check()
        self.check()
        self.assertEqual(self.entry["outcome"]["window"], 1)
        self.assertEqual(self.entry["outcome"]["actual"], 11)
        self.assertEqual(self.entry["outcome"]["decision"], "regressed")
        self.assertEqual(self.feature.read_text().count("## 2 Investigate"), 1)
        self.assertEqual(self.feature.read_text().count("[outcome-regression]"), 1)
        self.assertFalse((self.job / "outcome-pending.json").exists())

    def test_no_action_before_due_missing_stale_or_dry(self):
        self.check()
        self.observe(11)
        self.check(dry_run=True)
        self.now = self.start + timedelta(seconds=55)
        self.check()
        self.now = self.start + timedelta(seconds=130)
        self.check()
        self.assertEqual(self.original, self.feature.read_text())
        self.assertFalse((self.job / "outcome.json").exists())

    def test_achieved_then_missed_then_regressed(self):
        self.goal.update(baseline=2, target=10)
        for window, actual, decision in (
            (1, 11, "achieved"),
            (2, 4, "missed"),
            (3, 2, "regressed"),
        ):
            self.now = self.start + timedelta(seconds=window * 60 + 10)
            self.observe(actual, window=window)
            self.check()
            self.assertEqual(self.entry["outcome"]["decision"], decision)
            self.assertEqual(self.feature.read_text() == self.original, window < 3)

    def test_hold_scope_and_tampering(self):
        for changes in (
            {"jobId": "other"},
            {"window": 2},
            {"windowSeconds": 90},
            {"actual": True},
            {"featureId": "other"},
            {"metric": "wrong"},
        ):
            self.observe(13, **changes)
            with self.assertRaises(pm.MonitorError):
                self.check()
        self.observe(12)
        for replacement in ("[Blocked]", "[Ready to deploy]\n**Labels:** human-work"):
            initial = self.original.replace("[Ready to deploy]", replacement)
            self.feature.write_text(initial)
            with self.assertRaises(pm.MonitorError):
                self.check()
            self.assertEqual(initial, self.feature.read_text())
        self.feature.write_text(self.original)
        self.observation.chmod(0o644)
        with self.assertRaises(pm.MonitorError):
            self.check()
        self.observe(12)
        pm.atomic_private_json(
            self.job / "cancel.json",
            dict(
                schemaVersion=1,
                identity=self.identity,
                requestedAt=self.now.isoformat(),
                reason="run-paused",
            ),
        )
        with self.assertRaises(pm.MonitorError):
            self.check()
        self.assertEqual(self.feature.read_text(), self.original)


if __name__ == "__main__":
    unittest.main()
