#!/usr/bin/env python3
"""Explain automatic intake decisions for a normalized feature export."""

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from task_metadata import triage_tasks  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument(
        "--status-config", type=Path, help="custom board status configuration"
    )
    args = parser.parse_args()
    try:
        with args.snapshot.open("rb") as stream:
            raw = stream.read(64 * 1024 * 1024 + 1)
        if len(raw) > 64 * 1024 * 1024:
            raise ValueError
        data = json.loads(raw.decode("utf-8"))
        tasks = data["tasks"]
        if not isinstance(tasks, list) or not all(
            isinstance(task, dict)
            and isinstance(task.get("taskId"), str)
            and task["taskId"].strip()
            and (
                task.get("description") is None or isinstance(task["description"], str)
            )
            for task in tasks
        ):
            raise ValueError
        board = None
        if args.status_config:
            with args.status_config.open("rb") as stream:
                status_data = stream.read(2 * 1024 * 1024 + 1)
            if len(status_data) > 2 * 1024 * 1024:
                raise ValueError
            board = json.loads(status_data)
            if not isinstance(board, dict):
                raise ValueError
        report = triage_tasks(tasks, board)
        if len(report) != len(tasks):
            raise ValueError
    except (OSError, KeyError, TypeError, RecursionError, ValueError):
        parser.error(
            "expected a bounded feature export with distinct task IDs and a valid status config"
        )
    print(json.dumps({"schemaVersion": 1, "tasks": report}, sort_keys=True))


if __name__ == "__main__":
    main()
