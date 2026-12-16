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

    def run_plan(self, tasks, *args, execution="sequential", skill=ROOT):
        self.path.write_text(json.dumps({"featureId": "f", "tasks": tasks}))
        return subprocess.run(
            [
                sys.executable,
                BIN / "dispatch-plan.py",
                "--skill",
                skill,
                "--workdir",
                self.root,
                "--team",
                "team",
                "--feature",
                "f",
                "--stuck-minutes",
                "15",
                "--execution",
                execution,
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

    def test_invalid_metadata_does_not_claim_or_shadow_valid_work(self):
        broken = [
            task("A", "work-kind: wrong"),
            task("B", "work-kind:"),
            task(
                "C",
                "work-kind: defect\rWORK-KIND: change\rtriage-reproduction: reproduced",
            ),
            task("D", "review-gates: qa, qa"),
            task("E", "model-profile: unknown"),
        ]
        for item in broken:
            item["description"] += "\ntriage-key: retries"
        ready = task("F", "work-kind: change\ntriage-key: retries")
        self.assertIn(
            "claim-task\tbackend\tF\t1", self.run_plan(broken + [ready]).stdout
        )
        self.assertFalse(pm.has_launch_eligible_task(broken, {"Planned"}))
        raw = subprocess.check_output([sys.executable, BIN / "triage.py", self.path])
        report = json.loads(raw)["tasks"]
        for item in broken:
            self.assertEqual(report[item["taskId"]]["decision"], "needs-clarification")
        self.assertEqual(report["F"]["decision"], "ready")

    def test_invalid_active_metadata_preserves_concurrency_and_holds(self):
        active = task("A", "work-kind: wrong", "Active")
        active["assignee"] = "backend"
        ready = task("B", "parallel-safe: true\nfiles: docs/guide.md")
        for status in ("Active", "Review"):
            active["status"] = status
            for mode in ("sequential", "parallel"):
                with self.subTest(status=status, mode=mode):
                    result = self.run_plan(
                        [active, ready, task("C", "", "Blocked")], execution=mode
                    )
                    self.assertIn("blocked-hold\tC", result.stdout)
                    self.assertNotIn("launch-task", result.stdout)
                    self.assertNotIn("claim-task", result.stdout)
        self.assertIn(
            "claim-task\tbackend\tB",
            self.run_plan([ready], execution="parallel").stdout,
        )

    def test_inflight_reports_survive_lower_ids_and_reported_fixes(self):
        key = "triage-key: retries"
        active = task("#9", key, "Active")
        active["assignee"] = "backend"
        queued = task("#10", key)
        review = task("#8", key, "Review")
        fixed = task(
            "#1", key + "\ntriage-reproduction: passes\ntriage-fixed-in: " + "a" * 40
        )
        for items in (
            [queued, active],
            [review, queued],
            [fixed, active, review, queued],
        ):
            with self.subTest(items=items):
                result = self.run_plan(items)
                self.assertNotIn("claim-task", result.stdout)
                if active in items:
                    self.assertIn("launch-task\tbackend\t#9", result.stdout)
                self.assertFalse(pm.has_launch_eligible_task(items, {"Planned"}))
                data = json.loads(
                    subprocess.check_output(
                        [sys.executable, BIN / "triage.py", self.path]
                    )
                )["tasks"]
                self.assertEqual(data["#10"]["decision"], "duplicate")
                self.assertIn(data["#10"]["duplicateOf"], {"#8", "#9"})
                for item in (active, review):
                    if item in items:
                        self.assertEqual(data[item["taskId"]]["decision"], "ready")
                        runtime.require_triaged_task({"tasks": items}, item["taskId"])
        active["description"] += "\ntriage-question: Awaiting confirmation"
        with self.assertRaisesRegex(SystemExit, "needs-clarification"):
            runtime.require_triaged_task({"tasks": [active, queued]}, "#9")

    def test_historical_match_requires_clarification_on_a_custom_board(self):
        board = json.loads((ROOT / "config/statuses.config.json").read_text())
        names = {
            "queued": "Next",
            "working": "Started",
            "review": "Checking",
            "integrated": "Done",
        }
        for status in board["tasks"]["statuses"]:
            status["name"] = names.get(status["kind"], status["name"])
        config = self.root / "config/statuses.config.json"
        config.parent.mkdir()
        config.write_text(json.dumps(board))
        key = "triage-key: retries"
        queued = task("#2", key, "Next")
        other = task("#1", key, "Done")
        with (
            patch.object(pm, "SKILL_DIR", self.root),
            patch.object(runtime, "SKILL_DIR", self.root),
        ):
            for status in ("Done", "Started", "Checking"):
                with self.subTest(status=status):
                    other["status"] = status
                    other["taskId"] = "#1" if status == "Done" else "#9"
                    items = [queued, other]
                    self.assertNotIn(
                        "claim-task", self.run_plan(items, skill=self.root).stdout
                    )
                    self.assertFalse(pm.has_launch_eligible_task(items, {"Next"}))
                    command = [
                        sys.executable,
                        BIN / "triage.py",
                        self.path,
                        "--status-config",
                        config,
                    ]
                    data = json.loads(subprocess.check_output(command))["tasks"]
                    expected = (
                        "needs-clarification" if status == "Done" else "duplicate"
                    )
                    self.assertEqual(data["#2"]["decision"], expected)
                    if status == "Done":
                        self.assertEqual(data["#2"]["relatedTaskId"], "#1")
                    with self.assertRaisesRegex(SystemExit, expected):
                        runtime.require_triaged_task({"tasks": items}, "#2")
        # A terminal sibling remains historical even if its ID sorts last.
        original = [task("#2", key), task("#9", key, "Ready to deploy")]
        self.assertNotIn("claim-task", self.run_plan(original).stdout)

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

    def supervisor_pass(self):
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
            return pm.one_pass(dry_run=False)

    def test_real_supervisor_pass_and_replay_after_interruption(self):
        self.observe(12)
        self.assertEqual(self.supervisor_pass(), 0)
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

    def test_prose_and_unrelated_comments_cannot_acknowledge_a_handoff(self):
        delivery = "outcome-" + self.identity["jobId"]
        self.feature.write_text(
            self.original
            + f"\ndelivery-id: {delivery}\noutcome-investigation: {delivery}\n"
            + f"\n> [note] A reference\n> delivery-id: {delivery}\n"
            + f"\n## 2 Unrelated [Ready to deploy]\n\nExample outcome-investigation: {delivery}\n"
        )
        self.observe(12)
        self.check()
        (self.job / "outcome.json").unlink()
        self.check()
        content = self.feature.read_text()
        self.assertEqual(content.count("[outcome-regression]"), 1)
        self.assertEqual(
            content.count("## 3 Investigate recurring outcome from [task] 1 [Planned]"),
            1,
        )
        self.assertEqual(content.count("work-kind: research"), 1)

    def test_interrupted_handoff_does_not_duplicate_an_edited_investigation(self):
        self.observe(12)
        write = pm.atomic_private_json

        def interrupt(path, value):
            if path.name == "outcome.json":
                raise pm.MonitorError("interrupted receipt")
            return write(path, value)

        with patch.object(pm, "atomic_private_json", side_effect=interrupt):
            with self.assertRaisesRegex(pm.MonitorError, "interrupted receipt"):
                self.check()
        created = self.feature.read_text()
        for edit in (
            created.replace("Investigate recurring", "Investigate historical"),
            created.replace("work-kind: research", "work-kind: operations"),
            created.replace(
                "work-kind: research", "work-kind: research\nwork-kind: change"
            ),
            created.replace("1 [Planned]", "1 [Blocked]"),
            created.replace(
                "work-kind: research", "**Labels:** human-work\nwork-kind: research"
            ),
        ):
            with self.subTest(edit=edit):
                self.feature.write_text(edit)
                with self.assertRaises(pm.MonitorError):
                    self.check()
                self.assertEqual(self.feature.read_text(), edit)
                self.assertTrue((self.job / "outcome-pending.json").is_file())
                self.assertFalse((self.job / "outcome.json").exists())
        self.feature.write_text(created)
        self.check()
        self.assertEqual(self.feature.read_text(), created)
        self.assertFalse((self.job / "outcome-pending.json").exists())

    def test_new_hold_is_checked_before_each_outcome_write(self):
        self.observe(12)
        run = pm.run
        for step in ("comment-once", "feature-reopen", "outcome-followup"):
            self.feature.write_text(self.original)
            held = []

            def hold_at_write(args, **kwargs):
                if step in args:
                    held.append(
                        self.feature.read_text().replace(
                            "[Ready to deploy]", "[Blocked]"
                        )
                    )
                    self.feature.write_text(held[0])
                return run(args, **kwargs)

            with (
                self.subTest(step=step),
                patch.object(pm, "run", side_effect=hold_at_write),
            ):
                with self.assertRaises(pm.MonitorError):
                    self.check()
                self.assertEqual(self.feature.read_text(), held[0])
                self.assertTrue((self.job / "outcome-pending.json").is_file())
                self.assertFalse((self.job / "outcome.json").exists())

    def test_revocation_between_outcome_writes_stops_the_handoff(self):
        self.observe(12)
        run = pm.run
        cancel = self.job / "cancel.json"
        for step in ("comment-once", "feature-reopen", "outcome-followup"):
            cancel.unlink(missing_ok=True)
            interrupted = []

            def revoke_after_write(args, **kwargs):
                result = run(args, **kwargs)
                if step in args:
                    interrupted.append(self.feature.read_text())
                    pm.request_release_job_cancel(self.job, self.identity, "run-paused")
                return result

            with (
                self.subTest(step=step),
                patch.object(pm, "run", side_effect=revoke_after_write),
            ):
                with self.assertRaisesRegex(
                    pm.MonitorError, "release authority changed"
                ):
                    self.check()
                self.assertEqual(self.feature.read_text(), interrupted[0])
                self.assertTrue((self.job / "outcome-pending.json").is_file())
                self.assertFalse((self.job / "outcome.json").exists())

    def test_inconsistent_receipt_is_not_treated_as_a_final_decision(self):
        self.observe(1)
        self.check()
        receipt = self.job / "outcome.json"
        original = json.loads(receipt.read_text())
        for changes in (
            {"decision": []},
            {"window": 0},
            {"actual": True},
            {"decision": "regressed"},
            {"window_end": "wrong"},
        ):
            with self.subTest(changes=changes):
                pm.atomic_private_json(receipt, {**original, **changes})
                with self.assertRaisesRegex(pm.MonitorError, "outcome receipt"):
                    self.check()
        self.assertEqual(self.feature.read_text(), self.original)

    def test_pending_recurrence_cannot_replace_a_recorded_window(self):
        self.observe(1)
        self.check()
        receipt = self.job / "outcome.json"
        previous = json.loads(receipt.read_text())
        self.observe(12)
        pm.atomic_private_json(
            self.job / "outcome-pending.json",
            dict(
                contract=previous["contract"],
                observation=json.loads(self.observation.read_text()),
            ),
        )
        self.now += timedelta(seconds=60)
        with self.assertRaisesRegex(pm.MonitorError, "pending outcome"):
            self.check()
        self.assertEqual(json.loads(receipt.read_text()), previous)
        self.assertEqual(self.feature.read_text(), self.original)

    def test_malformed_receipt_does_not_stop_a_second_deployed_feature(self):
        self.observe(1)
        self.check()
        pm.atomic_private_json(
            self.job / "outcome.json", {**self.entry["outcome"], "decision": []}
        )
        second = dict(self.entry, featureId="other", runId="c" * 20)
        second.pop("outcome")
        identity = pm.release_job_identity(second, self.repo, 1, ["release"])
        job = pm.release_job_directory(self.lifecycle, identity)
        job.mkdir(mode=0o700)
        second["lastReleaseJob"] = dict(self.entry["lastReleaseJob"], identity=identity)
        pm.atomic_private_json(job / "result.json", second["lastReleaseJob"])
        registry = json.loads(self.registry.read_text())
        registry["features"]["other"] = second
        self.registry.write_text(json.dumps(registry))
        self.config["outcomes"]["other"] = dict(self.goal, taskId="other-1")
        self.observe(1, featureId="other", jobId=identity["jobId"])
        with self.assertRaisesRegex(pm.MonitorError, "outcome receipt"):
            self.supervisor_pass()
        self.assertEqual(
            json.loads((job / "outcome.json").read_text())["decision"], "achieved"
        )

    def test_malformed_release_authority_is_a_monitor_error(self):
        self.observe(12)
        result = self.entry["lastReleaseJob"]
        (self.job / "result.json").write_text(json.dumps(dict(result, state=[])))
        with self.assertRaises(pm.MonitorError):
            self.check()
        (self.job / "result.json").write_text(json.dumps(result))
        pm.atomic_private_json(
            self.job / "cancel.json",
            dict(
                schemaVersion=1,
                identity=self.identity,
                requestedAt=self.now.isoformat(),
                reason={},
            ),
        )
        with self.assertRaises(pm.MonitorError):
            self.check()
        self.assertFalse((self.job / "outcome.json").exists())
        self.assertEqual(self.feature.read_text(), self.original)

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

    def test_explicit_catch_up_processes_one_missed_window_once(self):
        self.goal.update(allowPreviousWindow=True)
        self.observe(11)
        self.now = self.start + timedelta(seconds=130)
        self.check(dry_run=True)
        self.assertFalse((self.job / "outcome.json").exists())
        self.check()
        self.check()
        self.assertEqual(self.entry["outcome"]["window"], 1)
        self.assertEqual(self.entry["outcome"]["decision"], "regressed")
        self.assertEqual(self.feature.read_text().count("## 2 Investigate"), 1)
        self.assertEqual(self.feature.read_text().count("[outcome-regression]"), 1)

    def test_catch_up_cannot_replay_or_accept_arbitrarily_old_measurements(self):
        self.observe(11)
        self.goal.update(allowPreviousWindow="yes")
        with self.assertRaises(pm.MonitorError):
            self.check()
        self.goal.update(allowPreviousWindow=True)
        self.now = self.start + timedelta(seconds=190)
        self.check()
        self.assertFalse((self.job / "outcome.json").exists())
        self.observe(1, window=3)
        self.check()
        self.now += timedelta(seconds=60)
        self.observe(11, window=3, observedAt=(self.now - timedelta(seconds=60)).isoformat())
        self.check()
        self.assertEqual(self.entry["outcome"]["decision"], "achieved")
        self.assertEqual(self.original, self.feature.read_text())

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
