# Intake and outcome checks

Suppose an invoice retry sometimes sends two notifications. The team needs
to know whether someone is already investigating it, how to prove a fix,
and whether duplicates return after release.

## Triage before launch

Use the [task] description for facts. Comments, model replies and suggested
matches from private memory never select a disposition. To see the same
classification as the supervisor, run these commands from the project root.
Set `SKILL_DIR` to the installed skill directory and `FEATURE` to the tracker
identifier.

```sh
umask 077
work=$(mktemp -d)
"$SKILL_DIR/bin/tracker-ops.sh" export "$FEATURE" "$work/tasks.json"
python3 "$SKILL_DIR/bin/triage.py" "$work/tasks.json"
```

For example, use the following lines when a reviewer can reproduce the
notification problem and wants to group reports from the same feature.

```text
work-kind: defect
triage-key: duplicate-invoice-on-retry
triage-reproduction: reproduced
preview-check: notification-inbox
```

| Facts in the description | Decision |
| --- | --- |
| `triage-duplicate-of: ABC-12` or the same `triage-key` as a primary report | `duplicate` |
| `triage-fixed-in:` with a full lowercase 40-character commit ID and `triage-reproduction: passes` | `already-fixed` |
| `triage-question: Which tenant is affected?`, pending reproduction, a declared defect with no reproduction, or invalid intake fields | `needs-clarification` |
| `triage-reproduction: failed` (the problem could not be reproduced) or `passes` without an identified fix | `unreproducible` |
| `triage-reproduction: reproduced` with no blocking evidence, or ordinary work without such evidence | `ready` |

A triage key uses 1–96 lowercase ASCII letters, digits, dots, underscores or
hyphens and starts with a letter or digit. Keys are scoped to one feature.
When keys match, only queued reports can become automatic duplicates.
Work in progress or review takes precedence, followed by an open report
with a reported fix. Ties use the lexicographically smallest eligible ID.
A match with completed work alone could signal a recurrence. It returns
`needs-clarification` with the earlier `relatedTaskId`. Use the board's
status names in your export. If the board file is stored elsewhere, pass
`--status-config /path/to/statuses.config.json` to `bin/triage.py`.

A link or reported fix is a reason to defer while a person checks
it. This step never closes work or vouches for a reported commit. Remove
obsolete facts after resolving the question. Repeated declarations, unknown
triage fields and invalid task metadata require clarification. For example,
two `work-kind` lines defer that report even if it says the defect was
reproduced. Invalid reports cannot become the primary for their key.

The supervisor checks the scan and the full export. Dispatch checks queued
and active work, including recovery. Claim preflight and packet creation
check again. A deferred task stays visible to dependency, concurrency and
release checks. If the dispatcher cannot read an active task's resource
declarations, it waits to start parallel work until the reservation is clear.
Triage does not stop a running process or override a hold.
Use [task holds](automation.md) for a stop. A ready task still needs its
ordinary design, review and release checks.

For defects use the [regression collector](review-proof.md). Add the
`preview-check` line only when an operator has configured the corresponding
check. Use [task services](task-services.md) for approved private handoffs.

## Schedule post-release measurements

The existing [portfolio supervisor](automation.md) checks configured goals
on its regular timer, including deployed generations. It never executes a
command from the tracker. Use a protected, external automation configuration
and an independent monitoring job. Add an `outcomes` object keyed by the exact
feature ID in the supervisor registry. For Markdown, use the canonical absolute
feature path and its numbered task ID. Use one integrated, automation-eligible
source task per feature.

```json
{
  "outcomes": {
    "billing": {
      "taskId": "billing-12",
      "metric": "duplicates_per_10000",
      "baseline": 10,
      "target": 2,
      "windowSeconds": 3600,
      "observationFile": "/srv/factory-monitor/billing.json"
    }
  }
}
```

Let the first window start at the successful release job's protected
`completedAt`. Window 1 covers the first hour in this example. After it
ends, the monitoring job writes an observation before window 2 ends. Use
`lastReleaseJob.identity.jobId` for the deployed generation. For a job
completed at 09:00 UTC a reading could look like this.

```json
{
  "jobId": "release-1234567890abcdef1234567890abcdef",
  "featureId": "billing",
  "metric": "duplicates_per_10000",
  "windowSeconds": 3600,
  "window": 1,
  "observedAt": "2026-12-15T10:02:00Z",
  "actual": 1
}
```

Write the latest reading by atomic rename as a mode-0600 file owned by the
supervisor or root. Use a protected directory outside the checkout and all
guest mounts. Keep the monitor interval shorter than the window. Windows
range from 60 seconds to 365 days. The source must aggregate the complete
window and report the same unit as the goal. The supervisor checks identity,
timing and file protection. The monitoring job owns measurement accuracy.

By default the supervisor accepts only the latest completed window. If it
can miss a poll, set `"allowPreviousWindow": true` in the protected goal
before the first observation. This permits a reading for the immediately
preceding window if it was recorded on time and has yet to be processed.
It cannot recover an overwritten file, replay a window or process older data.
The option is part of the goal digest, so keep it fixed for the release.

- An actual value of 1 meets the target. A value of 4 misses it. A value
  of 10 or more means the problem has returned. For increasing targets the
  comparisons reverse.
- Missing or stale data leaves the board unchanged. A future reading, wrong
  release, revoked authority or malformed reading raises an error. Other
  features continue. Run the normal supervisor with `--dry-run` to preview.
- The latest evaluated window is stored under the protected lifecycle root
  at `release-jobs/<jobId>/outcome.json`. Preserve each receipt before the
  next window for longitudinal analysis. A recorded goal is fixed for that
  generation. The supervisor checks the stored decision against the goal,
  measured value and window boundaries on each pass. An inconsistent receipt
  raises an error for that feature. A fresh generation starts with its own
  job and receipt.
- On recurrence the supervisor rechecks current routing, the integrated
  source and release authority. It saves the triggering observation in
  `outcome-pending.json` before the first tracker write. An interrupted handoff
  resumes with that observation and fresh authority checks, even if a later
  window has started. It records a deduplicated notice and reopens
  the feature. Markdown verifies the notice in the source task's comments
  and reads back a separate research task for the next scan. A delivery ID
  quoted in a description does not count as a notice or a follow-up.
  If a person edited the marked investigation before a retry, reconcile
  the existing task. The supervisor leaves the handoff pending to avoid
  creating a duplicate.
  On other trackers, assign fresh queued work under the reopened feature.
  Prior integrated tasks and their approvals remain intact. Human holds
  retain their normal protection.

Disable future checks by removing the goal from the protected configuration.
Keep receipts for audit. This action never undoes a release.
