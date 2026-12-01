#!/usr/bin/env python3
"""Run one Startup Factory assignment via Antigravity's native Gemini Swarm."""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from startup_factory_cli.antigravity import swarm_command


SWARM_BRIEF = (
    "/swarm Run the following Startup Factory assignment as a single role. "
    "Keep workers in the current Startup Factory workspace and give them disjoint work. "
    "Have them report findings to the coordinator. The coordinator is responsible for "
    "the assigned role's final artifact and any broker submission. "
    "Follow the assignment's worktree, heartbeat, and publication instructions. "
    "Swarm verifier feedback is internal to this role. Keep other roles, tracker claims, "
    "independent review verdicts, integration, and release with Startup Factory."
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    render = actions.add_parser("render")
    render.add_argument("template")
    render.add_argument("python")
    run = actions.add_parser("run")
    run.add_argument("executable")
    run.add_argument("model")
    for command in (render, run):
        command.add_argument("kind", choices=("gate", "task", "doctor"))
        command.add_argument("prompt", type=Path)
    args = parser.parse_args()
    if args.action == "render":
        selected = swarm_command(args.template)
        if selected is not None:
            print(shlex.join([
                args.python, "-I", "-B", str(Path(__file__).resolve()), "run",
                *selected, args.kind, str(args.prompt),
            ]))
        return

    settings = '{"disableSlashCommands":false}'
    base = [args.executable, "--settings", settings]
    version = subprocess.run([*base, "--version"], check=True, text=True, stdout=subprocess.PIPE, timeout=10)
    parsed = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", version.stdout.strip())
    if not parsed or tuple(map(int, parsed.groups())) < (1, 5, 21):
        raise ValueError("Antigravity CLI 1.5.21 or newer is required for Gemini Swarm")

    if args.kind == "gate":
        # Full role prompts exceed the Linux per-argument limit and are in the gate's workspace.
        path = json.dumps(str(args.prompt), ensure_ascii=False)
        prompt = f"{SWARM_BRIEF}\n\nRead the full assignment at {path} before delegating."
    else:
        prompt = args.prompt.read_text(encoding="utf-8")
        if args.kind == "task":
            prompt = f"{SWARM_BRIEF}\n\n{prompt}"
    argv = [args.executable, "--model", args.model, "--mode", "accept-edits",
            "--output-format", "text", "--settings", settings, "--print", prompt]
    os.execvp(args.executable, argv)


if __name__ == "__main__":
    try:
        main()
    except FileNotFoundError as exc:
        print(f"antigravity-swarm: {exc}. Install Antigravity CLI and run bin/setup-machine.sh.", file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"antigravity-swarm: {exc}", file=sys.stderr)
        sys.exit(1)
