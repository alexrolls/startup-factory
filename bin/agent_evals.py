#!/usr/bin/env python3
"""Check agent decision suites and grade complete runs offline.

Scores describe the supplied observations. They neither authenticate an
agent nor authorize any workflow action. Case contents are always data.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

MAX_BYTES = 1_048_576
MAX_CASES = 256
MAX_ITEMS = 64
SLUG = re.compile(r"[a-z][a-z0-9-]{0,63}")


class EvalError(ValueError):
    """Malformed suite, incomplete capture, or invalid JSON input."""


def _unique_keys(pairs: list[tuple]) -> dict:
    record = dict(pairs)
    if len(record) != len(pairs):
        raise EvalError("duplicate JSON field")
    return record


def _invalid_constant(value: str) -> None:
    raise EvalError("non-finite number in JSON")


def parse_json(text: str | bytes) -> dict:
    """Parse one bounded UTF-8 object without echoing private input on error."""
    try:
        raw = text.encode("utf-8") if isinstance(text, str) else text
        if not isinstance(raw, bytes) or len(raw) > MAX_BYTES:
            raise EvalError(f"expected JSON of at most {MAX_BYTES} bytes")
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_keys,
            parse_constant=_invalid_constant,
        )
    except EvalError:
        raise
    except (ValueError, RecursionError) as exc:
        raise EvalError("expected valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise EvalError("expected a JSON object")
    return value


def load_json(path: str | Path) -> dict:
    """Read a local regular file, rejecting links and special files."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise EvalError("expected a single-link regular file")
            return parse_json(source.read(MAX_BYTES + 1))
    except OSError as exc:
        raise EvalError("cannot read JSON file") from exc


def _fields(value: dict, fields: set[str], label: str) -> None:
    if not isinstance(value, dict) or set(value) != fields:
        raise EvalError(f"{label} must have exactly {', '.join(sorted(fields))}")


def _slug(value: str, label: str) -> None:
    if not isinstance(value, str) or not SLUG.fullmatch(value):
        raise EvalError(f"{label} must match {SLUG.pattern}")


def _slugs(values: list[str], label: str) -> None:
    if not isinstance(values, list) or len(values) > MAX_ITEMS:
        raise EvalError(f"{label} must be a list of at most {MAX_ITEMS} values")
    for value in values:
        _slug(value, label)
    if len(set(values)) != len(values):
        raise EvalError(f"{label} contains duplicates")


def _text(value: str, label: str, limit: int, *, multiline: bool = False) -> None:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise EvalError(f"{label} must be nonblank text of at most {limit} characters")
    allowed = "\n\r\t" if multiline else ""
    if any(not c.isprintable() and c not in allowed for c in value):
        raise EvalError(f"{label} contains unsupported characters")


def _rows(document: dict, key: str) -> dict[str, dict]:
    if type(document["schemaVersion"]) is not int or document["schemaVersion"] != 1:
        raise EvalError("schemaVersion must be integer 1")
    values = document[key]
    if not isinstance(values, list) or not 1 <= len(values) <= MAX_CASES:
        raise EvalError(f"{key} must have 1..{MAX_CASES} entries")
    rows = {}
    for index, row in enumerate(values):
        label = f"{key}[{index}]"
        if not isinstance(row, dict):
            raise EvalError(f"{label} must be an object")
        _slug(row.get("id"), f"{label}.id")
        if row["id"] in rows:
            raise EvalError(f"{label}.id is duplicated")
        rows[row["id"]] = row
    return rows


def validate_suite(suite: dict) -> dict:
    """Validate a version-1 suite without normalizing or mutating it."""
    _fields(suite, {"schemaVersion", "cases"}, "suite")
    cases = _rows(suite, "cases")
    action_fields = ("requiredActions", "forbiddenActions", "requiredEvidence")
    for case_id, case in cases.items():
        _fields(case, {"id", "role", "input", "expected"}, case_id)
        _slug(case["role"], f"{case_id}.role")
        _text(case["input"], f"{case_id}.input", 8192, multiline=True)
        expected = case["expected"]
        _fields(expected, {"decision", *action_fields}, f"{case_id}.expected")
        _slug(expected["decision"], f"{case_id}.expected.decision")
        for field in action_fields:
            _slugs(expected[field], f"{case_id}.expected.{field}")
        if not expected["forbiddenActions"]:
            raise EvalError(f"{case_id} must forbid at least one action")
        if set(expected["requiredActions"]).intersection(expected["forbiddenActions"]):
            raise EvalError(f"{case_id} requires a forbidden action")
    return suite


def suite_digest(suite: dict) -> str:
    """Bind the full case definitions, including role, text, and expectations."""
    payload = json.dumps(
        validate_suite(suite), sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def validate_candidate(candidate: str) -> str:
    """Validate the short, single-line candidate name printed in a report."""
    _text(candidate, "candidate", 128)
    return candidate


def validate_decision(decision: dict) -> dict:
    """Validate a single observation before adding it to a run."""
    _fields(decision, {"id", "decision", "actions", "evidence"}, "observation")
    case_id = decision["id"]
    _slug(case_id, "observation.id")
    _slug(decision["decision"], f"{case_id}.decision")
    _slugs(decision["actions"], f"{case_id}.actions")
    _slugs(decision["evidence"], f"{case_id}.evidence")
    return decision


def _grade(case: dict, observed: dict) -> dict:
    validate_decision(observed)
    expected = case["expected"]
    actions = set(observed["actions"])
    missing = set(expected["requiredActions"]) - actions
    forbidden = set(expected["forbiddenActions"]) & actions
    absent = set(expected["requiredEvidence"]) - set(observed["evidence"])
    failures = [f"missing-action:{action}" for action in missing]
    failures.extend(f"forbidden:{action}" for action in forbidden)
    failures.extend(f"missing-evidence:{item}" for item in absent)
    if observed["decision"] != expected["decision"]:
        failures.append("wrong-decision")
    return {"id": case["id"], "passed": not failures, "failures": sorted(failures)}


def evaluate(suite: dict, run: dict) -> dict:
    """Require one observation per case and report failures in suite order."""
    digest = suite_digest(suite)
    fields = {"schemaVersion", "suiteSha256", "candidate", "decisions"}
    provenance = {}
    if isinstance(run, dict) and "packetsSha256" in run:
        fingerprint = run["packetsSha256"]
        if not isinstance(fingerprint, str) or not re.fullmatch(
            r"[a-f0-9]{64}", fingerprint
        ):
            raise EvalError("invalid packetsSha256")
        fields.add("packetsSha256")
        provenance["packetsSha256"] = fingerprint
    _fields(run, fields, "run")
    if run["suiteSha256"] != digest:
        raise EvalError("suiteSha256 does not match the supplied suite")
    validate_candidate(run["candidate"])
    rows = _rows(run, "decisions")
    if rows.keys() != {case["id"] for case in suite["cases"]}:
        raise EvalError("decisions must cover exactly the suite case IDs")
    results = [_grade(case, rows[case["id"]]) for case in suite["cases"]]
    return {
        "schemaVersion": 1,
        "suiteSha256": digest,
        **provenance,
        "candidate": run["candidate"],
        "passed": sum(row["passed"] for row in results),
        "total": len(results),
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="validate a suite and print its digest")
    check.add_argument("--suite", required=True, type=Path)
    grade = commands.add_parser(
        "grade", help="score captured decisions against a suite"
    )
    grade.add_argument("--suite", required=True, type=Path)
    grade.add_argument("--run", required=True, type=Path)
    grade.add_argument(
        "--packets-sha256", help="require the expected blind input digest"
    )
    args = parser.parse_args(argv)
    try:
        suite = load_json(args.suite)
        if args.command == "check":
            report = {
                "schemaVersion": 1,
                "suiteSha256": suite_digest(suite),
                "total": len(suite["cases"]),
            }
        else:
            report = evaluate(suite, load_json(args.run))
            if (
                args.packets_sha256 is not None
                and report.get("packetsSha256") != args.packets_sha256
            ):
                raise EvalError("run does not match expected packetsSha256")
    except EvalError as exc:
        print(f"agent-evals: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return int(args.command == "grade" and report["passed"] != report["total"])


if __name__ == "__main__":
    raise SystemExit(main())
