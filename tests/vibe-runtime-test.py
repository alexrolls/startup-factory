#!/usr/bin/env python3
"""Offline Vibe fixtures exercise the production launcher and doctor boundary."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "bin/launch-team.sh").read_text(encoding="utf-8")


def function(name: str) -> str:
    return name + "() {" + SOURCE.split("\n" + name + "() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"


class VibeRuntimeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="sf-vibe-runtime-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        self.agent = self.base / "dedicated home"
        self.operator = self.base / "operator home"
        self.agent.mkdir(mode=0o700)
        self.operator.mkdir(mode=0o700)
        self.prompt = self.base / "prompt files" / "doctor prompt.md"
        self.prompt.parent.mkdir()
        self.token = "STARTUP_FACTORY_DOCTOR_OK_fixture_7b0"
        self.prompt.write_text("Reply with exactly this token and nothing else:\n" + self.token + "\n")
        self.vibe = self.base / "Vibe CLI files" / "vibe"
        self.vibe.parent.mkdir()
        self.vibe.write_text("#!" + sys.executable + "\n" + '''import json, os, pathlib, sys, time
args = sys.argv[1:]
assert len(args) == 7, args
assert args[0] == "--model" and args[2] == "--prompt-file", args
assert args[4:] == ["--output", "text", "--auto-approve"], args
model, prompt = args[1], pathlib.Path(args[3])
home = pathlib.Path(os.environ["HOME"])
assert os.environ.get("VIBE_TEST_DISABLE_KEYRING") == "1", "Vibe must not access the account keyring"
trace = {"model": model, "prompt": str(prompt), "environment": dict(os.environ)}
with (home / "trace.jsonl").open("a") as output:
    output.write(json.dumps(trace) + "\\n")
if model == "sf-missing-key":
    print("Error: MISTRAL_API_KEY is not set. Configure an API key.", file=sys.stderr)
    raise SystemExit(4)
if model == "sf-timeout":
    time.sleep(20)
if model == "sf-unknown-alias":
    print("Unknown model alias: sf-unknown-alias", file=sys.stderr)
    raise SystemExit(2)
if model == "sf-server-down":
    print("Model endpoint connection refused", file=sys.stderr)
    raise SystemExit(3)
token = prompt.read_text().splitlines()[-1]
if model == "sf-verbose":
    print("Extra commentary")
print(token)
if model.startswith("sf-exit-"):
    raise SystemExit(int(model.rsplit("-", 1)[1]))
''')
        self.vibe.chmod(0o700)
        names = (
            "tracker_credential_name", "privileged_agent_env_name", "validate_agent_env_allowlist",
            "prepare_agent_env", "prepare_execution", "run_doctor_execution", "classify_command_runtime",
            "role_cmd_key", "role_command_template", "task_command_template",
        )
        self.definitions = "".join(function(name) for name in names) + f'''
python3() {{ {shlex.quote(sys.executable)} "$@"; }}
die() {{ printf '%s\\n' "$*" >&2; exit 1; }}
SKILL_DIR={shlex.quote(str(ROOT))}
REPO_ROOT={shlex.quote(str(self.base))}
AGENT_SANDBOX_HOME_PATH={shlex.quote(str(self.agent))}
PUBLICATION_AUTHORITY_ENABLED=false
'''

    def template(self, alias: str) -> str:
        return shlex.quote(str(self.vibe)) + " --model " + alias + " --prompt-file '{prompt_file}' --output text --auto-approve"

    def shell(self, body: str, **config: str) -> subprocess.CompletedProcess[str]:
        values = {"AGENT_ENV_ALLOWLIST": "PATH LANG", "TRACKER_WRITERS": "broker", **config}
        cases = "\n".join(shlex.quote(key) + ") printf '%s' " + shlex.quote(value) + " ;;" for key, value in values.items())
        definitions = self.definitions + "read_key() { case \"$1\" in\n" + cases + "\nesac; }\n"
        definitions += 'key_is_null() { [ "$(read_key "$1")" = null ]; }\n'
        return subprocess.run(
            ["/bin/bash", "--noprofile", "--norc", "-s"],
            input="set -euo pipefail\n" + definitions + body,
            env={"PATH": "/usr/bin:/bin", "HOME": str(self.operator), "LANG": "C",
                 "VIBE_HOME": str(self.operator / ".vibe"), "MISTRAL_API_KEY": "ambient-fixture-credential",
                 "VIBE_TEST_DISABLE_KEYRING": "0",
                 "OPENAI_API_KEY": "ambient-other-credential", "ANTHROPIC_API_KEY": "ambient-third-credential"},
            text=True, capture_output=True, timeout=15,
        )

    def doctor(self, alias: str, timeout: int = 3) -> subprocess.CompletedProcess[str]:
        command = self.template(alias)
        return self.shell(
            f"command={shlex.quote(command)}\n"
            f'prepare_execution "$REPO_ROOT" "$command" backend team feature full-stack doctor - 0 {shlex.quote(str(self.prompt))}\n'
            f'run_doctor_execution backend {shlex.quote(self.token)} {timeout} "$command"\n'
        )

    def traces(self) -> list[dict]:
        return [json.loads(line) for line in (self.agent / "trace.jsonl").read_text().splitlines()]

    def test_both_model_aliases_use_file_prompt_and_dedicated_sanitized_home(self) -> None:
        for alias in ("sf-mistral", "sf-gemma4"):
            with self.subTest(alias=alias):
                result = self.doctor(alias)
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                self.assertIn("doctor OK: backend", result.stdout)
        self.assertEqual([trace["model"] for trace in self.traces()], ["sf-mistral", "sf-gemma4"])
        for trace in self.traces():
            self.assertEqual(trace["prompt"], str(self.prompt))
            self.assertEqual(trace["environment"]["HOME"], str(self.agent))
            self.assertEqual(trace["environment"]["AWS_EC2_METADATA_DISABLED"], "true")
            self.assertEqual(trace["environment"]["VIBE_TEST_DISABLE_KEYRING"], "1")
            for name in ("VIBE_HOME", "MISTRAL_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
                self.assertNotIn(name, trace["environment"])
        self.assertEqual(list(self.operator.iterdir()), [])

    def test_doctor_preserves_exact_token_nonzero_and_timeout_failures(self) -> None:
        for alias, expected in (("sf-verbose", "exactly the prompt challenge token"),
                                ("sf-exit-1", "exit 1"), ("sf-exit-2", "exit 2"),
                                ("sf-exit-3", "exit 3"), ("sf-exit-4", "exit 4"),
                                ("sf-timeout", "timed out after 1s")):
            with self.subTest(alias=alias):
                result = self.doctor(alias, timeout=1)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)

    def test_missing_alias_and_unreachable_server_fail_without_success(self) -> None:
        for alias, expected in (("sf-unknown-alias", "Unknown model alias"), ("sf-server-down", "connection refused")):
            with self.subTest(alias=alias):
                result = self.doctor(alias)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)
                self.assertNotIn("doctor OK", result.stdout)

    def test_missing_vibe_key_points_to_dedicated_home_login(self) -> None:
        result = self.doctor("sf-missing-key")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exit 4", result.stderr)
        self.assertIn("login vibe", result.stderr)
        self.assertIn("AGENT_SANDBOX_HOME=" + str(self.agent), result.stderr)

    def test_role_and_task_profiles_select_explicit_aliases_through_prepare_execution(self) -> None:
        body = f'''
for profile in fast standard strong; do
  command="$(task_command_template backend "$profile")"
  [ "$(classify_command_runtime "$command")" = other ]
  prepare_execution "$REPO_ROOT" "$command" backend team feature full-stack task T-1 1 {shlex.quote(str(self.prompt))}
  "${{EXECUTION_ARGS[@]}}"
done
'''
        result = self.shell(body, TEAM_DEFAULT_CMD=self.template("sf-mistral"),
                            BACKEND_CMD=self.template("sf-gemma4"), TASK_FAST_CMD=self.template("sf-mistral"),
                            TASK_STRONG_CMD=self.template("sf-mistral"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([trace["model"] for trace in self.traces()], ["sf-mistral", "sf-gemma4", "sf-mistral"])
        self.assertTrue(all(trace["environment"]["STARTUP_FACTORY_EXECUTION_KIND"] == "task" for trace in self.traces()))
        self.assertTrue(all(trace["environment"]["VIBE_TEST_DISABLE_KEYRING"] == "1" for trace in self.traces()))

    def test_vibe_home_cannot_be_inherited_through_allowlist(self) -> None:
        result = self.shell("prepare_agent_env backend team feature full-stack doctor - 0\n", AGENT_ENV_ALLOWLIST="PATH VIBE_HOME")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("VIBE_HOME", result.stderr)

    def test_keyring_disable_cannot_be_overridden_through_allowlist(self) -> None:
        result = self.shell("prepare_agent_env backend team feature full-stack doctor - 0\n",
                            AGENT_ENV_ALLOWLIST="PATH VIBE_TEST_DISABLE_KEYRING")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("VIBE_TEST_DISABLE_KEYRING", result.stderr)


if __name__ == "__main__":
    unittest.main()
