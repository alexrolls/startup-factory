# Startup Factory 0.6 release notes

## 0.6.1

This patch makes blind evaluations stricter and prevents a new duplicate report from interrupting an active fix. It also checks the evidence behind a regression and makes interrupted post-release checks safer to resume.

- **Stricter [agent evaluations](../evals/README.md).** The v2 suite covers 41 decisions across the same 30 roles. It tests both allowed and denied private handoffs, rejects unlisted actions and evidence, and checks that the trial used the expected role briefs and vocabulary. The original v1 exercises remain available for replay.
- **Active work keeps its place.** A new duplicate can no longer displace work already in progress or review. A match with completed work asks for clarification because the defect may have returned. Malformed intake records are deferred individually.
- **Fewer false passes in [regression proof](../reference/review-proof.md).** A traceback that merely echoes an assertion message no longer proves the defect occurred. The collector rejects conflicting result markers. Both the collector and broker verify commit objects and ancestry.
- **Safer [outcome recovery](../reference/delivery-loop.md).** Interrupted handoffs recheck release authority and tracker holds before continuing. A retry stops if someone has changed the investigation. Set `allowPreviousWindow` to `true` when defining a new goal to recover one missed interval from an on-time reading. The default still requires a fresh reading.

### Upgrading from 0.6.0

- **For v2 manual trials**, use `--emit-packets --key-out "$work/key.json"` to save the private case mapping separately. Give candidates only their individual packets. The archived example scores 40/41 and exits 1 because one answer missed owner consultation. This is a rescore of existing answers.
- **For proof collection**, fetch both commits and the history connecting them on the runner and broker. Use distinct, single-line result markers that do not contain each other.
- **For existing release goals**, leave the goal fields unchanged. The supervisor checks them against the digest saved with the first outcome. Use the optional catch-up setting on the next release.

See [Safe updates](../README.md#safe-updates) for the preview, update and verification commands.

## 0.6.0

1. **Evaluate agents before changing a role or model.** Run 37 blind scenarios across 30 roles and grade the answers locally. For example, the Integrator must stop when a commit changes after approval. The exercises test proposed decisions and grant no workflow permissions.
2. **Triage reports before assigning a team.** Identify duplicates, reported fixes and defects that still need reproduction. Run `python3 bin/triage.py tasks.json` on a feature export to see why each task can proceed or must wait.
3. **Show that a fix works.** Run the same regression test against the reviewed base and candidate commits. Attach the failure, the passing result and a named preview check when required. Reviewers can trace the evidence to the exact change.
4. **Give isolated tasks limited private access.** With a compatible host relay, a job can read assigned context or evidence and send a message or evidence to an approved recipient. Credentials stay on the host. Jobs remain offline by default.
5. **Follow a fix into production.** Set a baseline, target and reporting interval, then supply readings from your monitor. If the result returns to baseline or worse, the supervisor can reopen the feature while preserving the original integration record. Markdown boards also get a new investigation task.

### Upgrading from 0.5.x

Finish releases for already-integrated defects and preview changes with the previous pinned version. Preserve their approvals and receipts. For confirmed open defects, record `triage-reproduction: reproduced` and refresh the review with collector proof.
