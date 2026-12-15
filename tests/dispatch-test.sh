#!/usr/bin/env bash
# dispatch smoke test: offline, Markdown adapter, stub agent commands.
set -euo pipefail

if sed --version >/dev/null 2>&1; then
  sed_i() { sed -i "$@"; }
else
  sed_i() { sed -i '' "$@"; }
fi

SKILL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEFAULT_STATUS_FIXTURE="$SKILL_DIR/tests/fixtures/statuses.default-profile.json"
TMP="$(mktemp -d)"; TMP="$(cd "$TMP" && pwd -P)"; trap 'rm -rf "$TMP"' EXIT
FAILURES=0
check() { local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "ok: $desc"; else echo "FAIL: $desc"; FAILURES=$((FAILURES+1)); fi; }

cd "$TMP"; git init -q repo && cd repo
git config user.email test@example.com
git config user.name Test
printf '/.startup-factory-retrospective.md\n/.startup-factory-retrospective.lock\n' > .gitignore
git add .gitignore
git commit -q -m init; git checkout -q -b feat-team
REVIEW_BASE="$(git rev-parse HEAD)"
printf 'value = 1\n' > app.py
git add app.py
git commit -q -m 'safe review fixture'
REVIEW_HEAD="$(git rev-parse HEAD)"
REVIEW_PACKAGE="sha256:$(printf '0%.0s' {1..64})"
RISK_REVIEW_BASE="$REVIEW_HEAD"
mkdir -p src
printf 'enabled = true\n' > src/auth.py
git add src/auth.py
git commit -q -m 'security-sensitive review fixture'
RISK_REVIEW_HEAD="$(git rev-parse HEAD)"
LIFECYCLE_ROOT="$TMP/protected-lifecycle"
mkdir -m 700 "$LIFECYCLE_ROOT"
mkdir -p .claude/skills/pm
cp -R "$SKILL_DIR/roles" "$SKILL_DIR/reference" "$SKILL_DIR/bin" \
  "$SKILL_DIR/src" "$SKILL_DIR/teams" .claude/skills/pm/
mkdir -p .claude/skills/pm/config
cp "$DEFAULT_STATUS_FIXTURE" .claude/skills/pm/config/statuses.config.json
cp "$SKILL_DIR/config/automation.config.json" .claude/skills/pm/config/
cat > .claude/skills/pm/config/project-management.config.md <<'EOF'
```
PRODUCT_MANAGEMENT_TOOL=Markdown
MARKDOWN_ROOT=.
STATUS_CONFIG=config/statuses.config.json
```
EOF
cat > .claude/skills/pm/config/team.config.md <<'EOF'
```
TEAM_DEFAULT_CMD="true"
TEAMWORK_ROOT=.teamwork
AGENT_ENV_ALLOWLIST="PATH TMPDIR LANG LC_ALL TERM"
AGENT_SANDBOX_ENFORCED=false
BROKER_LIFECYCLE_ROOT=__LIFECYCLE_ROOT__
POLL_INTERVAL_SECONDS=1
STUCK_AFTER_MINUTES=15
EXECUTION=sequential
VALIDATE_BUILD=null
VALIDATE_TEST=null
VALIDATE_LINT=null
```
EOF
sed_i "s|^BROKER_LIFECYCLE_ROOT=.*|BROKER_LIFECYCLE_ROOT=\"$LIFECYCLE_ROOT\"|" .claude/skills/pm/config/team.config.md
DISPATCH=".claude/skills/pm/bin/dispatch.sh"

bind_review_requests() { # markdown path [preset gates]
  python3 - "$1" "$REVIEW_BASE" "$REVIEW_HEAD" "$REVIEW_PACKAGE" \
    "$PWD" "$PWD/.claude/skills/pm/bin" "${2:-}" <<'PY'
import re, sys
from pathlib import Path

path, base, head, package, repo, bin_dir, preset_gates = sys.argv[1:]
sys.path.insert(0, bin_dir)
from delivery_profile import assess_review_diff
from task_metadata import effective_review_gates, parse_task_metadata

parts = re.split(r"(?m)(?=^## )", Path(path).read_text())
result = [parts[0]]
for part in parts[1:]:
    heading = re.match(r"^##\s+\S+\s+(.+?)\s+\[[^\]]+\]", part)
    description = part.split("\n>", 1)[0]
    task = {"title": heading.group(1) if heading else "", "description": description}
    decision = assess_review_diff(repo, base, head, task)
    metadata = parse_task_metadata(description, task["title"])
    preset = "REQUIRED_REVIEW_GATES=%s\n" % preset_gates if preset_gates else ""
    gates = effective_review_gates(metadata, preset, decision)
    fields = [
        "> Review-Base-Commit: " + base,
        "> Task-Branch-Head: " + head,
        "> Review-Package-SHA256: " + package,
        "> Review-Gates: " + (",".join(gates) if gates else "none"),
    ]
    lines = part.splitlines()
    expanded = []
    for line in lines:
        expanded.append(line)
        if re.match(r"^>\s*\[review-request\]", line):
            expanded.extend(fields)
    result.append("\n".join(expanded) + ("\n" if part.endswith("\n") else ""))
Path(path).write_text("".join(result))
PY
}

protect_preset() { # team feature preset: write canonical projection and protect it
  local team="$1" feature="$2" preset="$3" workspace="$PWD/.teamwork/$1"
  mkdir -p "$workspace"
  { printf 'PRESET=%s\n' "$preset"; grep -E '^(REVIEW_MODE|REQUIRED_REVIEW_GATES|PROTOCOL_)' \
      ".claude/skills/pm/teams/$preset.md" || true; } > "$workspace/preset.env"
  python3 .claude/skills/pm/bin/team-context.py issue \
    --repo "$PWD" --workspace "$workspace" --team "$team" --feature "$feature" \
    --preset "$preset" --skill "$PWD/.claude/skills/pm" >/dev/null
}
LAUNCH=".claude/skills/pm/bin/launch-team.sh"

mkdir -p feat
cat > feat/feature.md <<'EOF'
# Fixture [Active]

## 1 Done thing [Ready to deploy]

**Assignee:** backend

> [review-request] round 1

> [team-lead-approval] files ok — team-lead

> [architecture-approval] files ok — principal-architect

> [sceptical-architecture-approval] files ok — sceptical-architect

> [security-approval] files ok — senior-security-engineer

## 2 Blocked thing [Blocked]

**Assignee:** backend
**BlockedBy:** 1

> block-kind: dependency
> blocked-by: 1
> resume-status: Active

## 3 In review [Review]

**Assignee:** backend

review-gates: security

> [review-request] please review — backend

## 4 Needs design verdict [Active]

**Assignee:** backend

> [design-note] approach — backend

## 5 Ready to start [Planned]

**Assignee:** —

Independent.

## 6 Dual approved [Review]

**Assignee:** backend

files: app.py

> [review-request] round 1 — backend

> [team-lead-approval] files ok — team-lead

> [architecture-approval] files ok — principal-architect

> [sceptical-architecture-approval] files ok — sceptical-architect

> [security-approval] files ok — senior-security-engineer

> [team-lead-approval] final gate after independent reviews — team-lead
EOF
bind_review_requests feat/feature.md
FID="feat/feature.md"

# Authority-bearing environment values are assertions, never selectors.
FORGED_LIFECYCLE_ROOT="$TMP/forged-lifecycle"
mkdir -m 700 "$FORGED_LIFECYCLE_ROOT"
for case_name in lifecycle adapter labels; do
  case "$case_name" in
    lifecycle) authority_env=(env STARTUP_FACTORY_LIFECYCLE_STATE_ROOT="$FORGED_LIFECYCLE_ROOT"); needle='must exactly repeat canonical BROKER_LIFECYCLE_ROOT' ;;
    adapter) authority_env=(env TRACKER_ADAPTER=GitHubIssues); needle='must exactly repeat configured PRODUCT_MANAGEMENT_TOOL' ;;
    labels) authority_env=(env STARTUP_FACTORY_IGNORED_TASK_LABELS_JSON='[]'); needle='must exactly repeat configured ignoredTaskLabels' ;;
  esac
  if authority_out="$("${authority_env[@]}" "$DISPATCH" feat-team "$FID" --once --dry-run 2>&1)"; then
    echo "FAIL: dispatch accepted $case_name authority override"; FAILURES=$((FAILURES+1))
  elif printf '%s' "$authority_out" | grep -q "$needle"; then
    echo "ok: dispatch rejects $case_name authority override"
  else
    echo "FAIL: dispatch $case_name authority override reported wrong error: $authority_out"; FAILURES=$((FAILURES+1))
  fi
done

HOSTILE_PATH_DIR="$PWD/hostile-path"
HOSTILE_PATH_CANARY="$TMP/hostile-path-python-ran"
mkdir "$HOSTILE_PATH_DIR"
cat > "$HOSTILE_PATH_DIR/python3" <<EOF
#!/bin/sh
touch "$HOSTILE_PATH_CANARY"
exit 91
EOF
chmod +x "$HOSTILE_PATH_DIR/python3"
filtered_path_plan="$(PATH="$HOSTILE_PATH_DIR:$TMP/does-not-exist:/var/run/com.apple.security.cryptexd/codex.system/bootstrap/usr/local/bin:$PATH" \
  TEAM_RUNNER=background "$DISPATCH" feat-team "$FID" --once --dry-run)"
check "dispatch filters hostile/Codex/unavailable PATH entries and still plans" \
  grep -q "keep $FID#2" <<<"$filtered_path_plan"
check "dispatch never executes hostile PATH python" test ! -e "$HOSTILE_PATH_CANARY"

# -- dry-run prints the full action plan, changes nothing ----------------------
plan="$(TEAM_RUNNER=background "$DISPATCH" feat-team "$FID" --once --dry-run)"
echo "$plan" | grep -q "keep $FID#2 \[Blocked\].*human-held" \
  && echo "ok: plans human-held block" \
  || { echo "FAIL: blocked task was not held: $plan"; FAILURES=$((FAILURES+1)); }
echo "$plan" | grep -q "launch senior-security-engineer" && echo "ok: plans security-review queue" || { echo "FAIL: security-review queue"; FAILURES=$((FAILURES+1)); }
echo "$plan" | grep "launch senior-security-engineer" | grep -q "$FID#6" \
  && { echo "FAIL: ordinary task entered security queue without a declared gate"; FAILURES=$((FAILURES+1)); } \
  || echo "ok: ordinary task does not require Security by default"
echo "$plan" | grep -q "launch principal-architect" && echo "ok: plans PA queue" || { echo "FAIL: PA queue"; FAILURES=$((FAILURES+1)); }
echo "$plan" | grep -q "launch sceptical-architect" && echo "ok: plans independent architecture queue" || { echo "FAIL: sceptical queue"; FAILURES=$((FAILURES+1)); }
echo "$plan" | grep -q "launch team-lead" && echo "ok: plans team-lead review and Planned-task supervision" || { echo "FAIL: lead launch"; FAILURES=$((FAILURES+1)); }
echo "$plan" | grep -q "launch integrator" && echo "ok: plans integrator merge queue (#6)" || { echo "FAIL: integrator queue"; FAILURES=$((FAILURES+1)); }
check "dry-run does not move status" grep -q '^## 2 Blocked thing \[Blocked\]$' "$FID"
check "dry-run launches nothing"     test ! -d .teamwork/feat-team/pids

# -- targeted dry-run retains full evidence but emits only the requested scope -
target_plan="$(TEAM_RUNNER=background "$DISPATCH" feat-team "$FID" --once --dry-run --task "$FID#3")"
echo "$target_plan" | grep -q "launch senior-security-engineer.*$FID#3" \
  && echo "ok: targeted plan includes the requested task" \
  || { echo "FAIL: targeted task was absent: $target_plan"; FAILURES=$((FAILURES+1)); }
if echo "$target_plan" | grep -Eq "$FID#(2|4|5|6)"; then
  echo "FAIL: targeted plan widened to sibling tasks: $target_plan"; FAILURES=$((FAILURES+1))
else
  echo "ok: targeted plan does not widen to sibling tasks"
fi
if target_apply_out="$(TEAM_RUNNER=background "$DISPATCH" feat-team "$FID" --once --task "$FID#3" 2>&1)"; then
  echo "FAIL: targeted dispatch mutated without an explicit task launch"; FAILURES=$((FAILURES+1))
elif printf '%s' "$target_apply_out" | grep -q "read-only scope preview and requires --dry-run"; then
  echo "ok: targeted dispatch is a read-only scope preview"
else
  echo "FAIL: targeted live dispatch produced wrong error: $target_apply_out"; FAILURES=$((FAILURES+1))
fi
if missing_target_out="$(TEAM_RUNNER=background "$DISPATCH" feat-team "$FID" --once --dry-run --task "$FID#99" 2>&1)"; then
  echo "FAIL: targeted plan accepted an absent task"; FAILURES=$((FAILURES+1))
elif printf '%s' "$missing_target_out" | grep -q "targeted dispatch task is absent.*$FID#99"; then
  echo "ok: targeted plan identifies an absent task exactly"
else
  echo "FAIL: absent targeted task produced wrong error: $missing_target_out"; FAILURES=$((FAILURES+1))
fi

mkdir -p .teamwork/feat-missing-sceptical
cat > .teamwork/feat-missing-sceptical/preset.env <<'EOF'
PRESET=full-stack
PROTOCOL_TEAM_LEAD=team-lead
PROTOCOL_PRINCIPAL_ARCHITECT=principal-software-architect
PROTOCOL_SECURITY_REVIEWER=senior-security-engineer
EOF
protect_preset feat-missing-sceptical "$FID" full-stack
sed_i '/^PROTOCOL_SCEPTICAL_ARCHITECT=/d' .teamwork/feat-missing-sceptical/preset.env
if missing_sceptical_out="$(TEAM_RUNNER=background "$DISPATCH" feat-missing-sceptical "$FID" --once --dry-run 2>&1)"; then
  echo "FAIL: dispatch accepted a preset without its mandatory Sceptical Architect"; FAILURES=$((FAILURES+1))
elif printf '%s' "$missing_sceptical_out" | grep -q 'protected team preset authority'; then
  echo "ok: dispatch refuses a preset missing the mandatory Sceptical Architect"
else
  echo "FAIL: missing mandatory dispatch gate produced wrong error: $missing_sceptical_out"; FAILURES=$((FAILURES+1))
fi

mkdir -p .teamwork/feat-duplicate-review-board
cat > .teamwork/feat-duplicate-review-board/preset.env <<'EOF'
PRESET=full-stack
PROTOCOL_TEAM_LEAD=team-lead
PROTOCOL_PRINCIPAL_ARCHITECT=principal-software-architect
PROTOCOL_SCEPTICAL_ARCHITECT=sceptical-architect
PROTOCOL_SECURITY_REVIEWER=team-lead
EOF
protect_preset feat-duplicate-review-board "$FID" full-stack
sed_i 's/^PROTOCOL_SECURITY_REVIEWER=.*/PROTOCOL_SECURITY_REVIEWER=team-lead/' .teamwork/feat-duplicate-review-board/preset.env
if duplicate_review_out="$(TEAM_RUNNER=background "$DISPATCH" feat-duplicate-review-board "$FID" --once --dry-run 2>&1)"; then
  echo "FAIL: dispatch accepted duplicate concrete agents on the mandatory review board"; FAILURES=$((FAILURES+1))
elif printf '%s' "$duplicate_review_out" | grep -q 'protected team preset authority'; then
  echo "ok: dispatch refuses a security reviewer duplicated on the core review board"
else
  echo "FAIL: duplicate review board produced wrong error: $duplicate_review_out"; FAILURES=$((FAILURES+1))
fi

# -- PM-supervisor label policy excludes human-owned work but keeps siblings --
cat > feat/human-work.md <<'EOF'
# Human/agent split [Active]

## 1 Manual decision [Planned]

**Assignee:** —
**Labels:** human-work

track: backend
parallel-safe: true
files: src/manual.py

> [design-note] round 1
> - backend
>
> [design-approved] round 1
> - principal-architect
>
> [sceptical-design-approved] round 1
> - sceptical-architect

## 2 Automatic implementation [Planned]

**Assignee:** —

track: backend
parallel-safe: true
files: src/automatic.py

> [design-note] round 1
> - backend
>
> [design-approved] round 1
> - principal-architect
>
> [sceptical-design-approved] round 1
> - sceptical-architect

## 3 Automatic but human-dependent [Planned]

**Assignee:** —
**BlockedBy:** 1

track: backend
parallel-safe: true
files: src/dependent.py

> [design-note] round 1
> - backend
>
> [design-approved] round 1
> - principal-architect
>
> [sceptical-design-approved] round 1
> - sceptical-architect
EOF
HUMAN_FID="feat/human-work.md"
human_plan="$(STARTUP_FACTORY_IGNORED_TASK_LABELS_JSON='["human-work"]' TEAM_RUNNER=background "$DISPATCH" feat-human-team "$HUMAN_FID" --once --dry-run)"
if echo "$human_plan" | grep -q "claim $HUMAN_FID#1"; then
  echo "FAIL: human-work task entered autonomous plan"; FAILURES=$((FAILURES+1))
else
  echo "ok: human-work task is absent from autonomous plan"
fi
echo "$human_plan" | grep -q "claim $HUMAN_FID#2.*backend" \
  && echo "ok: non-human sibling remains automatically claimable" \
  || { echo "FAIL: automatic sibling was not claimed: $human_plan"; FAILURES=$((FAILURES+1)); }
human_dependency_plan="$(STARTUP_FACTORY_IGNORED_TASK_LABELS_JSON='["human-work"]' TEAM_RUNNER=background "$DISPATCH" feat-human-team "$HUMAN_FID" --once --dry-run --task "$HUMAN_FID#3")"
if echo "$human_dependency_plan" | grep -q "claim $HUMAN_FID#3"; then
  echo "FAIL: targeted scope ignored its human-owned dependency"; FAILURES=$((FAILURES+1))
else
  echo "ok: targeted scope retains excluded sibling dependency evidence"
fi

# -- real pass: blocked task stays held while unrelated gate queues still run --
TEAM_RUNNER=background "$DISPATCH" feat-team "$FID" --once
check "dispatcher never moves Blocked outbound" grep -q '^## 2 Blocked thing \[Blocked\]$' "$FID"
if grep -q 'Auto-unblocked by dispatcher' "$FID"; then
  echo "FAIL: dispatcher left an obsolete auto-unblock comment"; FAILURES=$((FAILURES+1))
else
  echo "ok: dispatcher leaves no auto-unblock comment"
fi
check "security queue in mailbox"    grep -rq "$FID#3" .teamwork/feat-team/mailbox/senior-security-engineer/
check "PA queue in mailbox"          grep -rq "$FID#4" .teamwork/feat-team/mailbox/principal-architect/
check "sceptical queue in mailbox"   grep -rq "$FID#4" .teamwork/feat-team/mailbox/sceptical-architect/
check "security reviewer launched"   test -f .teamwork/feat-team/pids/senior-security-engineer.pid
check "first pass recorded a change token" test -s .teamwork/feat-team/dispatch.change-token
check "first pass recorded a pass marker"  test -s .teamwork/feat-team/dispatch.last-pass

# -- idle passes reuse the cached export instead of re-reading the tracker -----
# The export dominates a pass; re-reading an unchanged [feature] every cadence
# is what exhausts a hosted tracker's request budget.
# Exercise this policy on a quiet feature. The real queue/launch assertions
# above remain end-to-end; repeating those actionable gates here would keep
# relaunching their deliberately short-lived stub agents on every cache pass.
CACHE_TEAM=feat-cache-team
CACHE_FID=feat/cache.md
CACHE_WORKSPACE=".teamwork/$CACHE_TEAM"
cat > "$CACHE_FID" <<'EOF'
# Cache policy [Active]

## 1 Already complete [Ready to deploy]

**Assignee:** backend
EOF
TEAM_RUNNER=background "$DISPATCH" "$CACHE_TEAM" "$CACHE_FID" --once >/dev/null 2>&1
reuse_out="$(TEAM_RUNNER=background "$DISPATCH" "$CACHE_TEAM" "$CACHE_FID" --once 2>&1)"
if echo "$reuse_out" | grep -q "tracker unchanged; reusing the cached feature export"; then
  echo "ok: unchanged tracker reuses the cached export"
else
  echo "FAIL: unchanged tracker still paid for a full export"; FAILURES=$((FAILURES+1))
fi
# A real edit must defeat the cache: a missed change would strand the work.
# A pass now refreshes twice (before planning and after the brokers), and the
# second read legitimately reuses when the first just exported, so the evidence
# of a full export is the stamp, not the log line.
echo 0 > "$CACHE_WORKSPACE/dispatch.export-at"
printf '\n## 9 Fresh work [Ready to deploy]\n' >> "$CACHE_FID"
TEAM_RUNNER=background "$DISPATCH" "$CACHE_TEAM" "$CACHE_FID" --once >/dev/null 2>&1
if [ "$(cat "$CACHE_WORKSPACE/dispatch.export-at")" != "0" ]; then
  echo "ok: an edited [feature] forces a fresh export"
else
  echo "FAIL: an edited [feature] was skipped as unchanged"; FAILURES=$((FAILURES+1))
fi
check "edited task reached the snapshot" grep -q "Fresh work" "$CACHE_WORKSPACE/tasks.json"
# An elapsed reuse window forces a full export even when the token has not moved.
echo 0 > "$CACHE_WORKSPACE/dispatch.export-at"
TEAM_RUNNER=background "$DISPATCH" "$CACHE_TEAM" "$CACHE_FID" --once >/dev/null 2>&1
if [ "$(cat "$CACHE_WORKSPACE/dispatch.export-at")" != "0" ]; then
  echo "ok: reuse is bounded even when the token has not moved"
else
  echo "FAIL: reuse was not bounded by EXPORT_MAX_REUSE_SECONDS"; FAILURES=$((FAILURES+1))
fi
# Host evidence may arrive after the producer exits. A pending broker must
# stop the watched pass before its planner can recover the same assignment.
outbox_script=.claude/skills/pm/bin/process-outbox.sh
mv "$outbox_script" "$outbox_script.original"
printf '%s\n' '#!/usr/bin/env bash' 'echo "awaiting host proof" >&2' 'exit 75' > "$outbox_script"
chmod +x "$outbox_script"
printf 'pending\n' > "$CACHE_WORKSPACE/dispatch.last-pass"
watch_log="$TMP/pending-watch.log"
TEAM_RUNNER=background "$DISPATCH" "$CACHE_TEAM" "$CACHE_FID" --watch >"$watch_log" 2>&1 &
watch_pid=$!
for _ in $(seq 1 150); do grep -q 'pass failed' "$watch_log" && break; sleep 0.2; done
pkill -P "$watch_pid" 2>/dev/null || true
kill "$watch_pid" 2>/dev/null || true
wait "$watch_pid" 2>/dev/null || true
mv "$outbox_script.original" "$outbox_script"
check "watch attempted host proof publication" grep -q 'awaiting host proof' "$watch_log"
check "pending host proof retries on the next interval" grep -q 'pass failed' "$watch_log"
check "pending host proof defers planning" grep -qx pending "$CACHE_WORKSPACE/dispatch.last-pass"
# A failed export must not leave a token vouching for the old snapshot. The
# watch loop runs each pass under `||`, where set -e does not apply, so this is
# exercised there: an unmatched progress marker fails the export while the
# change token still reads, as a tracker outage between the two calls would.
cp "$CACHE_FID" "$CACHE_FID.good"
printf '\n## 10 Broken [Ready to deploy]\n\n<!-- agent-squad:progress:start -->\n' >> "$CACHE_FID"
watch_log="$(mktemp)"
TEAM_RUNNER=background "$DISPATCH" "$CACHE_TEAM" "$CACHE_FID" --watch >"$watch_log" 2>&1 &
watch_pid=$!
for _ in $(seq 1 150); do grep -q 'pass failed' "$watch_log" && break; sleep 0.2; done
pkill -P "$watch_pid" 2>/dev/null || true
kill "$watch_pid" 2>/dev/null || true
wait "$watch_pid" 2>/dev/null || true
if grep -q 'pass failed' "$watch_log" && [ ! -s "$CACHE_WORKSPACE/dispatch.change-token" ]; then
  echo "ok: a failed export in the watch loop clears the change token"
else
  echo "FAIL: a failed export left a change token claiming the snapshot is current"
  cat "$watch_log"; FAILURES=$((FAILURES+1))
fi
rm -f "$watch_log"
mv "$CACHE_FID.good" "$CACHE_FID"
# Queued broker work forces the post-broker export. The brokers' writes are our
# own, and a hosted tracker does not promise a read microseconds later reflects
# them, so the token must not be allowed to vouch for that snapshot.
mkdir -p "$CACHE_WORKSPACE/outbox/pending"
echo '{}' > "$CACHE_WORKSPACE/outbox/pending/probe-entry.json"
echo 0 > "$CACHE_WORKSPACE/dispatch.export-at"
TEAM_RUNNER=background "$DISPATCH" "$CACHE_TEAM" "$CACHE_FID" --once >/dev/null 2>&1 || true
if [ "$(cat "$CACHE_WORKSPACE/dispatch.export-at")" != "0" ]; then
  echo "ok: queued broker work forces a fresh post-broker export"
else
  echo "FAIL: pending broker work still reused a cached export"; FAILURES=$((FAILURES+1))
fi
rm -f "$CACHE_WORKSPACE/outbox/pending/probe-entry.json"

# -- agent-writable PID text is not a liveness authority -----------------------
mkdir -p .teamwork/feat-team/pids
echo $$ > .teamwork/feat-team/pids/senior-security-engineer.pid
plan2="$(TEAM_RUNNER=background "$DISPATCH" feat-team "$FID" --once --dry-run)"
echo "$plan2" | grep -q "launch senior-security-engineer" \
  && echo "ok: workspace PID spoof cannot suppress protected liveness lookup" \
  || { echo "FAIL: workspace PID spoof affected dedup"; FAILURES=$((FAILURES+1)); }

# -- legacy unblock option is a compatibility no-op, never an authority -------
legacy_out="$(TEAM_RUNNER=background "$DISPATCH" feat-team "$FID" --once --dry-run --unblock=auto 2>&1)"
echo "$legacy_out" | grep -q "deprecated and ignored.*human-only" \
  && echo "ok: legacy unblock option reports human-only policy" \
  || { echo "FAIL: legacy unblock option was not safely deprecated: $legacy_out"; FAILURES=$((FAILURES+1)); }
check "legacy unblock option cannot move Blocked" grep -q '^## 2 Blocked thing \[Blocked\]$' "$FID"

# -- anomaly: [Review] task with no [review-request] routes to team-lead -------
cat >> "$FID" <<'EOF'

## 7 Anomalous review [Review]

**Assignee:** backend

Independent, no comments.
EOF
plan4="$(TEAM_RUNNER=background "$DISPATCH" feat-team "$FID" --once --dry-run)"
echo "$plan4" | grep -q "anomalous" \
  && echo "ok: anomalous [Review] routed to team-lead" || { echo "FAIL: anomalous [Review] not in lead detail"; FAILURES=$((FAILURES+1)); }
echo "$plan4" | grep "launch senior-security-engineer" | grep -q "#7" \
  && { echo "FAIL: #7 incorrectly in security-review queue"; FAILURES=$((FAILURES+1)); } || echo "ok: #7 not in security-review queue"
echo "$plan4" | grep "launch principal-architect" | grep -q "#7" \
  && { echo "FAIL: #7 incorrectly in PA queue"; FAILURES=$((FAILURES+1)); } || echo "ok: #7 not in PA queue"

# -- nothing actionable exits cleanly ------------------------------------------
cat > feat/quiet.md <<'EOF'
# Quiet [Active]

## 1 Done [Ready to deploy]

**Assignee:** backend
EOF
out="$("$DISPATCH" feat-quiet-team feat/quiet.md --once --dry-run)"
echo "$out" | grep -q "nothing actionable" && echo "ok: clean exit" || { echo "FAIL: clean exit"; FAILURES=$((FAILURES+1)); }

# -- Team Lead desired state: one-shot exit is idle; only live stalls auto-restart --
cat > feat/lead-queue.md <<'EOF'
# Lead Queue [Active]

## 1 Anomalous review [Review]

**Assignee:** backend

No review request was published, so Team Lead supervision is required.
EOF
LEAD_QUEUE_FID=feat/lead-queue.md
EXITED_LEAD_TEAM=feat-exited-lead
TEAM_RUNNER=background "$LAUNCH" start "$EXITED_LEAD_TEAM" "$LEAD_QUEUE_FID" team-lead >/dev/null
exited_lead_status=""
for _i in $(seq 1 40); do
  exited_lead_status="$("$LAUNCH" status "$EXITED_LEAD_TEAM" --json)"
  printf '%s\n' "$exited_lead_status" | grep -q '"verdict":"exited"' && break
  sleep 0.05
done
exited_lead_plan="$(TEAM_RUNNER=background "$DISPATCH" "$EXITED_LEAD_TEAM" "$LEAD_QUEUE_FID" --once --dry-run 2>&1)"
if printf '%s\n' "$exited_lead_plan" | grep -q 'recover stalled Team Lead'; then
  echo "FAIL: normal one-shot Team Lead exit was treated as a crash: $exited_lead_plan"; FAILURES=$((FAILURES+1))
else
  echo "ok: normal one-shot Team Lead exit does not consume automatic restart authority"
fi
printf '%s\n' "$exited_lead_plan" | grep -Eq 'launch .*team-lead' \
  && echo "ok: exited Team Lead remains eligible for concrete queue-driven activation" \
  || { echo "FAIL: exited Team Lead was not available to its real queue: $exited_lead_plan"; FAILURES=$((FAILURES+1)); }

STALLED_LEAD_TEAM=feat-stalled-lead
printf '\nMAX_AUTOMATIC_RESTARTS=0\n' >> .claude/skills/pm/config/team.config.md
sed_i 's|^TEAM_DEFAULT_CMD=.*|TEAM_DEFAULT_CMD="sleep 30"|' .claude/skills/pm/config/team.config.md
TEAM_RUNNER=background "$LAUNCH" start "$STALLED_LEAD_TEAM" "$LEAD_QUEUE_FID" team-lead >/dev/null
sed_i 's|^TEAM_DEFAULT_CMD=.*|TEAM_DEFAULT_CMD="true"|' .claude/skills/pm/config/team.config.md
printf '2020-01-01T00:00:00Z | - | reviewing queue | 2020-01-01T00:01:00Z\n' \
  > ".teamwork/$STALLED_LEAD_TEAM/heartbeats/team-lead"
stalled_lead_out="$(TEAM_RUNNER=background "$DISPATCH" "$STALLED_LEAD_TEAM" "$LEAD_QUEUE_FID" --once 2>&1)"
printf '%s\n' "$stalled_lead_out" | grep -q 'automatic Team Lead recovery was suppressed' \
  && echo "ok: live stalled Team Lead is governed by the protected restart circuit breaker" \
  || { echo "FAIL: stalled Team Lead did not report protected recovery suppression: $stalled_lead_out"; FAILURES=$((FAILURES+1)); }
printf '%s\n' "$stalled_lead_out" | grep -q 'skipped (live instance)' \
  && echo "ok: ordinary queue start cannot bypass suppressed live Team Lead recovery" \
  || { echo "FAIL: suppressed Team Lead recovery was bypassed by ordinary start: $stalled_lead_out"; FAILURES=$((FAILURES+1)); }
if find ".teamwork/$STALLED_LEAD_TEAM/mailbox/team-lead" -type f -print -quit 2>/dev/null | grep -q .; then
  echo "FAIL: dispatcher wrote recovery escalation into the stalled Team Lead mailbox"; FAILURES=$((FAILURES+1))
else
  echo "ok: suppressed Team Lead recovery stays in operator logs, not the stalled role mailbox"
fi
"$LAUNCH" stop "$STALLED_LEAD_TEAM" >/dev/null
sed_i '/^MAX_AUTOMATIC_RESTARTS=0$/d' .claude/skills/pm/config/team.config.md

# -- all-terminal product closeout routes exact release request -----------------
cat > feat/product-close.md <<'EOF'
# Product Close [Active]

## 1 Integrated [Ready to deploy]

**Assignee:** backend
EOF
PRODUCT_FID="feat/product-close.md"
PRODUCT_TEAM="feat-product-team"
mkdir -p ".teamwork/$PRODUCT_TEAM"
cat > ".teamwork/$PRODUCT_TEAM/preset.env" <<'EOF'
PRESET=full-stack
PROTOCOL_TEAM_LEAD=principal-software-architect
PROTOCOL_PRINCIPAL_ARCHITECT=principal-architect
PROTOCOL_SCEPTICAL_ARCHITECT=sceptical-architect
PROTOCOL_SECURITY_REVIEWER=senior-security-engineer
PROTOCOL_PRODUCT_MANAGER=senior-technical-product-manager
EOF
protect_preset "$PRODUCT_TEAM" "$PRODUCT_FID" full-stack
python3 - "$PRODUCT_FID" ".teamwork/$PRODUCT_TEAM/product-acceptance-request.json" ".claude/skills/pm/bin" <<'PY'
import json,sys
sys.path.insert(0,sys.argv[3])
from product_acceptance import request_payload
fid,out=sys.argv[1:3]
snapshot={'featureId':fid,'tasks':[{'taskId':fid+'#1','comments':[]}]}
payload=request_payload(snapshot,feature_id=fid,commit='a'*40,
                        integration_evidence_digest='sha256:'+'b'*64,reason='missing')
json.dump(payload,open(out,'w'),indent=2)
PY
product_plan="$(TEAM_RUNNER=background "$DISPATCH" "$PRODUCT_TEAM" "$PRODUCT_FID" --once --dry-run)"
echo "$product_plan" | grep -q "launch product-manager (→senior-technical-product-manager)" \
  && echo "ok: product closeout routes configured product-manager" \
  || { echo "FAIL: product closeout not routed: $product_plan"; FAILURES=$((FAILURES+1)); }
python3 - "$PRODUCT_FID" ".teamwork/$PRODUCT_TEAM/product-acceptance-request.json" <<'PY'
import json,sys
path,request_path=sys.argv[1:]
body=json.load(open(request_path))['canonicalBody']
with open(path,'a') as handle:
    handle.write('\n\n'+'\n'.join('> '+line for line in body.splitlines())+'\n')
PY
approved_plan="$(TEAM_RUNNER=background "$DISPATCH" "$PRODUCT_TEAM" "$PRODUCT_FID" --once --dry-run)"
if echo "$approved_plan" | grep -q "launch product-manager"; then
  echo "FAIL: exact product approval did not close queue"; FAILURES=$((FAILURES+1))
else
  echo "ok: exact product approval closes product queue"
fi
cat >> "$PRODUCT_FID" <<'EOF'

> [product-pushback]
> reason: feature criterion regressed
EOF
pushback_plan="$(TEAM_RUNNER=background "$DISPATCH" "$PRODUCT_TEAM" "$PRODUCT_FID" --once --dry-run)"
echo "$pushback_plan" | grep -q "launch product-manager" \
  && echo "ok: later product pushback reopens closeout" \
  || { echo "FAIL: later product pushback did not reopen closeout"; FAILURES=$((FAILURES+1)); }

FALLBACK_TEAM="feat-product-fallback"
mkdir -p ".teamwork/$FALLBACK_TEAM"
cp ".teamwork/$PRODUCT_TEAM/product-acceptance-request.json" ".teamwork/$FALLBACK_TEAM/product-acceptance-request.json"
fallback_plan="$(TEAM_RUNNER=background "$DISPATCH" "$FALLBACK_TEAM" "$PRODUCT_FID" --once --dry-run)"
echo "$fallback_plan" | grep -q "launch team-lead" \
  && echo "ok: no product role falls back to team-lead" \
  || { echo "FAIL: missing product-role fallback: $fallback_plan"; FAILURES=$((FAILURES+1)); }

# -- null-CMD: skips launch instead of dying, no mailbox written ---------------
# Inject SENIOR_SECURITY_ENGINEER_CMD=null into the fixture config so the
# security-review role is disabled for this direct/manual dispatch fixture.
printf '\nSENIOR_SECURITY_ENGINEER_CMD=null\n' >> .claude/skills/pm/config/team.config.md
# Restore task 3 to [Review] in case earlier blocks altered it.
sed_i 's/^## 3 In review \[.*\]$/## 3 In review [Review]/' "$FID"
# Clear security-review pid and mailbox so this is a clean slate for the assertion.
rm -rf .teamwork/feat-team/pids/senior-security-engineer.pid .teamwork/feat-team/mailbox/senior-security-engineer
null_out="$(TEAM_RUNNER=background "$DISPATCH" feat-team "$FID" --once)"
echo "$null_out" | grep -q "skipped (SENIOR_SECURITY_ENGINEER_CMD=null" \
  && echo "ok: null-CMD security reviewer skipped" || { echo "FAIL: null-CMD security reviewer not skipped"; FAILURES=$((FAILURES+1)); }
check "null-CMD: security-reviewer pid not created" test ! -f .teamwork/feat-team/pids/senior-security-engineer.pid
check "null-CMD: security-reviewer mailbox not written" test ! -d .teamwork/feat-team/mailbox/senior-security-engineer
# Remove the injected line to leave the config clean for any future assertions.
sed_i '/^SENIOR_SECURITY_ENGINEER_CMD=null$/d' .claude/skills/pm/config/team.config.md

# -- tracker comments cannot grant automated authority to leave Blocked -------
cat > feat/human-held.md <<'EOF'
# Human-held fixture [Active]

## 1 Finished dependency [Ready to deploy]

**Assignee:** backend

Done.

## 2 Human-held ticket [Blocked]

**Assignee:** backend
**BlockedBy:** 1

> block-kind: dependency
> blocked-by: 1
> resume-status: Active

## 3 Independent Todo [Planned]

**Assignee:** —

track: backend

> [design-note] ready — backend

> [design-approved] approved — principal-architect

> [sceptical-design-approved] approved — sceptical-architect

## 4 Potential dependent [Planned]

**Assignee:** —
**BlockedBy:** 2

track: backend

> [design-note] ready — backend

> [design-approved] approved — principal-architect

> [sceptical-design-approved] approved — sceptical-architect
EOF
HELD_FID="feat/human-held.md"
held_plan="$(TEAM_RUNNER=background "$DISPATCH" feat-human-held "$HELD_FID" --once --dry-run)"
echo "$held_plan" | grep -q "keep $HELD_FID#2 \[Blocked\].*human-held" \
  && echo "ok: resume-status metadata cannot release a human hold" \
  || { echo "FAIL: human hold missing from plan: $held_plan"; FAILURES=$((FAILURES+1)); }
echo "$held_plan" | grep -q "claim $HELD_FID#3.*backend" \
  && echo "ok: human-held ticket does not stop independent Todo work" \
  || { echo "FAIL: independent Todo not dispatched: $held_plan"; FAILURES=$((FAILURES+1)); }
if echo "$held_plan" | grep -q "claim $HELD_FID#4"; then
  echo "FAIL: dependent Todo was dispatched through a Blocked prerequisite"; FAILURES=$((FAILURES+1))
else
  echo "ok: dependent Todo remains undispatched"
fi
echo "$held_plan" | grep -q "possible downstream impact: $HELD_FID#4" \
  && echo "ok: queued direct dependent is sent for lead dependency review" \
  || { echo "FAIL: queued direct dependent was not routed for dependency review: $held_plan"; FAILURES=$((FAILURES+1)); }
git branch feat-human-held
TEAM_RUNNER=background "$DISPATCH" feat-human-held "$HELD_FID" --once >/dev/null
check "resume-status metadata leaves task Blocked" grep -q '^## 2 Human-held ticket \[Blocked\]$' "$HELD_FID"
check "independent Todo is claimed"              grep -q '^## 3 Independent Todo \[Active\]$' "$HELD_FID"
check "dependent stays queued pending lead verdict" grep -q '^## 4 Potential dependent \[Planned\]$' "$HELD_FID"

# -- D2.5: Linear+MCP → dispatch fails before tracker-ops ----------------------
cat > .claude/skills/pm/config/project-management.config.md <<'EOF'
```
PRODUCT_MANAGEMENT_TOOL=Linear
LINEAR_ACCESS=mcp                 # mcp = Linear MCP server
STATUS_CONFIG=config/statuses.config.json
```
EOF
if mcp_d_out="$(TEAM_RUNNER=background "$DISPATCH" feat-team-mcp "$FID" --once --dry-run 2>&1)"; then
  echo "FAIL: Linear+MCP dispatch should exit non-zero"; FAILURES=$((FAILURES+1))
elif echo "$mcp_d_out" | grep -q "dispatch requires scriptable tracker access"; then
  echo "ok: Linear+MCP dispatch fails with scriptable-access message"
else
  echo "FAIL: wrong dispatch MCP error: $mcp_d_out"; FAILURES=$((FAILURES+1))
fi
# Negative guard: false MCP flag with shipped inline-comment format must NOT trip the MCP guard
cat > .claude/skills/pm/config/project-management.config.md <<'EOF'
```
PRODUCT_MANAGEMENT_TOOL=GitHubIssues
GITHUB_USE_MCP=false              # false = gh CLI
STATUS_CONFIG=config/statuses.config.json
```
EOF
neg_d_out="$(TEAM_RUNNER=background "$DISPATCH" feat-team-gh "$FID" --once --dry-run 2>&1 || true)"
if echo "$neg_d_out" | grep -q "dispatch requires scriptable tracker access"; then
  echo "FAIL: GITHUB_USE_MCP=false incorrectly triggered MCP guard"; FAILURES=$((FAILURES+1))
else
  echo "ok: GITHUB_USE_MCP=false (with inline comment) not treated as MCP-only"
fi
# restore to Markdown
cat > .claude/skills/pm/config/project-management.config.md <<'EOF'
```
PRODUCT_MANAGEMENT_TOOL=Markdown
MARKDOWN_ROOT=.
STATUS_CONFIG=config/statuses.config.json
```
EOF

# -- D3.8: preset routing + signer check ---------------------------------------
cat > feat/preset-test.md <<'EOF'
# Preset Test [Active]

## 1 Design pending [Active]

**Assignee:** senior-full-stack-engineer

> [design-note] approach — senior-full-stack-engineer
EOF
PT_FID="feat/preset-test.md"
mkdir -p .teamwork/feat-preset-team
cat > .teamwork/feat-preset-team/preset.env <<'EOF'
PRESET=full-stack
PROTOCOL_TEAM_LEAD=team-lead
PROTOCOL_PRINCIPAL_ARCHITECT=principal-software-architect
PROTOCOL_SCEPTICAL_ARCHITECT=sceptical-architect
PROTOCOL_SECURITY_REVIEWER=senior-security-engineer
PROTOCOL_QA=senior-qa-engineer
PROTOCOL_INTEGRATOR=integrator
PROTOCOL_BACKEND=senior-full-stack-engineer
PROTOCOL_FRONTEND=senior-full-stack-engineer
EOF
protect_preset feat-preset-team "$PT_FID" full-stack
preset_plan="$(TEAM_RUNNER=background "$DISPATCH" feat-preset-team "$PT_FID" --once --dry-run 2>&1)"
echo "$preset_plan" | grep -q "launch principal-architect (→principal-software-architect)" \
  && echo "ok: preset: PA routes to principal-software-architect" \
  || { echo "FAIL: preset routing wrong; plan: $preset_plan"; FAILURES=$((FAILURES+1)); }
# real pass: concrete-role pid written, generic protocol-role pid absent
TEAM_RUNNER=background "$DISPATCH" feat-preset-team "$PT_FID" --once
check "preset: concrete role pid written"   test -f .teamwork/feat-preset-team/pids/principal-software-architect.pid
check "preset: generic protocol pid absent" test ! -f .teamwork/feat-preset-team/pids/principal-architect.pid

# D3.8.1: specialist LLM track routes to the concrete Senior LLM Engineer
cat > feat/llm-track-test.md <<'EOF'
# LLM Track Test [Active]

## 1 Evaluate retrieval behavior [Planned]

**Assignee:** —

track: llm
parallel-safe: true
files: evals/retrieval.py
resources: eval-set:retrieval-v1

> [design-note] frozen evaluation contract
> - senior-llm-engineer
>
> [design-approved] approved
> - principal-llm-architect
>
> [sceptical-design-approved] approved
> - sceptical-principal-llm-architect
EOF
LLM_FID="feat/llm-track-test.md"
mkdir -p .teamwork/feat-llm-track-team
cat > .teamwork/feat-llm-track-team/preset.env <<'EOF'
PRESET=deep-llm
PROTOCOL_TEAM_LEAD=team-lead
PROTOCOL_PRINCIPAL_ARCHITECT=principal-llm-architect
PROTOCOL_SCEPTICAL_ARCHITECT=sceptical-principal-llm-architect
PROTOCOL_SECURITY_REVIEWER=senior-llm-security-engineer
PROTOCOL_PRODUCT_MANAGER=senior-technical-product-manager
PROTOCOL_QA=senior-llm-qa-engineer
PROTOCOL_INTEGRATOR=integrator
PROTOCOL_LLM=senior-llm-engineer
PROTOCOL_BACKEND=senior-staff-backend-engineer
PROTOCOL_FRONTEND=senior-llm-full-stack-engineer
EOF
protect_preset feat-llm-track-team "$LLM_FID" deep-llm
llm_track_plan="$(TEAM_RUNNER=background "$DISPATCH" feat-llm-track-team "$LLM_FID" --once --dry-run 2>&1)"
echo "$llm_track_plan" | grep -q "claim $LLM_FID#1 for senior-llm-engineer" \
  && echo "ok: deep-llm specialist track routes to Senior LLM Engineer" \
  || { echo "FAIL: llm track routing wrong; plan: $llm_track_plan"; FAILURES=$((FAILURES+1)); }
llm_fallback_plan="$(TEAM_RUNNER=background "$DISPATCH" feat-llm-fallback-team "$LLM_FID" --once --dry-run 2>&1)"
echo "$llm_fallback_plan" | grep -q "claim $LLM_FID#1 for backend" \
  && echo "ok: llm track without an explicit preset mapping safely falls back to backend" \
  || { echo "FAIL: unmapped llm track did not fall back safely; plan: $llm_fallback_plan"; FAILURES=$((FAILURES+1)); }

# D3.8.2+3: signer check
cat > feat/signer-test.md <<'EOF'
# Signer Test [Active]

## 1 Terminal [Ready to deploy]

**Assignee:** senior-full-stack-engineer

Done.

## 2 Wrong security signer [Review]

**Assignee:** senior-full-stack-engineer

review-gates: security

> [review-request] ready — senior-full-stack-engineer

> [architecture-approval] LGTM — principal-software-architect

> [sceptical-architecture-approval] LGTM — sceptical-architect

> [security-approval] LGTM — reviewer

> [review-approval] verified — senior-qa-engineer

> [team-lead-approval] LGTM — team-lead

## 3 Security reviewer approved [Review]

**Assignee:** senior-full-stack-engineer

review-gates: security

> [review-request] ready — senior-full-stack-engineer

> [architecture-approval] LGTM — principal-software-architect

> [sceptical-architecture-approval] LGTM — sceptical-architect

> [security-approval] LGTM — senior-security-engineer

> [review-approval] verified — senior-qa-engineer

> [team-lead-approval] LGTM — team-lead
EOF
bind_review_requests feat/signer-test.md
SIG_FID="feat/signer-test.md"
mkdir -p .teamwork/feat-signer-team
cat > .teamwork/feat-signer-team/preset.env <<'EOF'
PRESET=full-stack
PROTOCOL_TEAM_LEAD=team-lead
PROTOCOL_PRINCIPAL_ARCHITECT=principal-software-architect
PROTOCOL_SCEPTICAL_ARCHITECT=sceptical-architect
PROTOCOL_SECURITY_REVIEWER=senior-security-engineer
PROTOCOL_QA=senior-qa-engineer
PROTOCOL_INTEGRATOR=integrator
PROTOCOL_BACKEND=senior-full-stack-engineer
PROTOCOL_FRONTEND=senior-full-stack-engineer
EOF
protect_preset feat-signer-team "$SIG_FID" full-stack
signer_plan="$(TEAM_RUNNER=background "$DISPATCH" feat-signer-team "$SIG_FID" --once --dry-run 2>&1)"
echo "$signer_plan" | grep -q "\\[security-approval\\] signed by 'reviewer', expected required gate 'senior-security-engineer'" \
  && echo "ok: wrong security signer: warning printed" \
  || { echo "FAIL: no signer warning in: $signer_plan"; FAILURES=$((FAILURES+1)); }
echo "$signer_plan" | grep "launch integrator" | grep -qv "signer-test.*#2" \
  && echo "ok: wrong security signer: task 2 not in merge queue" \
  || { echo "FAIL: task 2 incorrectly in merge queue"; FAILURES=$((FAILURES+1)); }
echo "$signer_plan" | grep -q "launch integrator.*signer-test.*#3" \
  && echo "ok: declared security gate plus core signers unlock integrator" \
  || { echo "FAIL: integrator not in plan or missing task 3; plan: $signer_plan"; FAILURES=$((FAILURES+1)); }
echo "$signer_plan" | grep -q "launch team-lead" \
  && echo "ok: signer anomaly notifies team-lead" \
  || { echo "FAIL: team-lead not in plan"; FAILURES=$((FAILURES+1)); }

# Exact committed scope may only raise rigor. A docs/micro declaration cannot
# hide an authentication diff behind a request that omitted supporting gates.
cat > feat/exact-diff-gate-test.md <<EOF
# Exact Diff Gate Test [Active]

## 1 Innocent wording [Review]

**Assignee:** senior-full-stack-engineer

delivery-profile: micro

> [review-request] ready — senior-full-stack-engineer
> Review-Base-Commit: $RISK_REVIEW_BASE
> Task-Branch-Head: $RISK_REVIEW_HEAD
> Review-Package-SHA256: $REVIEW_PACKAGE
> Review-Gates: none

> [architecture-approval] LGTM — principal-software-architect

> [sceptical-architecture-approval] LGTM — sceptical-architect

> [team-lead-approval] LGTM — team-lead
EOF
EXACT_FID="feat/exact-diff-gate-test.md"
protect_preset feat-exact-diff-team "$EXACT_FID" full-stack
exact_plan="$(TEAM_RUNNER=background "$DISPATCH" feat-exact-diff-team "$EXACT_FID" --once --dry-run 2>&1)"
echo "$exact_plan" | grep -q "launch senior-security-engineer.*exact-diff-gate-test.md#1" \
  && echo "ok: undeclared authentication diff forces Security" \
  || { echo "FAIL: exact diff omitted Security: $exact_plan"; FAILURES=$((FAILURES+1)); }
echo "$exact_plan" | grep -q "launch senior-qa-engineer.*exact-diff-gate-test.md#1" \
  && echo "ok: undeclared authentication diff forces QA" \
  || { echo "FAIL: exact diff omitted QA: $exact_plan"; FAILURES=$((FAILURES+1)); }
echo "$exact_plan" | grep "launch integrator" | grep -q "exact-diff-gate-test.md#1" \
  && { echo "FAIL: stale exact-diff gates reached integrator"; FAILURES=$((FAILURES+1)); } \
  || echo "ok: stale exact-diff gates cannot reach integrator"

# -- D2.4: multiline [security-approval] with signer on last line --------------
cat > feat/ml-signer-test.md <<'EOF'
# Multiline Signer Test [Active]

## 1 Multiline security approved [Review]

**Assignee:** senior-full-stack-engineer

review-gates: security

> [review-request] ready — senior-full-stack-engineer

> [architecture-approval] LGTM — principal-software-architect

> [sceptical-architecture-approval] LGTM — sceptical-architect

> [security-approval] round 1
> verdict: approved
> — senior-security-engineer

> [review-approval] verified — senior-qa-engineer

> [team-lead-approval] LGTM — team-lead

## 2 Multiline wrong security signer [Review]

**Assignee:** senior-full-stack-engineer

review-gates: security

> [review-request] ready — senior-full-stack-engineer

> [architecture-approval] LGTM — principal-software-architect

> [sceptical-architecture-approval] LGTM — sceptical-architect

> [security-approval] round 1
> verdict: approved
> — reviewer

> [review-approval] verified — senior-qa-engineer

> [team-lead-approval] LGTM — team-lead

## 3 As-role suffix [Review]

**Assignee:** senior-full-stack-engineer

review-gates: security

> [review-request] ready — senior-full-stack-engineer

> [architecture-approval] LGTM — principal-software-architect

> [sceptical-architecture-approval] LGTM — sceptical-architect

> [security-approval] round 1
> verdict: approved
> — senior-security-engineer (as security-reviewer)

> [review-approval] verified — senior-qa-engineer

> [team-lead-approval] LGTM — team-lead

## 4 Posted-by suffix [Review]

**Assignee:** senior-full-stack-engineer

review-gates: security

> [review-request] ready — senior-full-stack-engineer

> [architecture-approval] LGTM — principal-software-architect

> [sceptical-architecture-approval] LGTM — sceptical-architect

> [security-approval] round 1
> verdict: approved
> — senior-security-engineer (posted by team-lead)

> [review-approval] verified — senior-qa-engineer

> [team-lead-approval] LGTM — team-lead
EOF
bind_review_requests feat/ml-signer-test.md
ML_FID="feat/ml-signer-test.md"
mkdir -p .teamwork/feat-ml-team
cat > .teamwork/feat-ml-team/preset.env <<'EOF'
PRESET=full-stack
PROTOCOL_TEAM_LEAD=team-lead
PROTOCOL_PRINCIPAL_ARCHITECT=principal-software-architect
PROTOCOL_SCEPTICAL_ARCHITECT=sceptical-architect
PROTOCOL_SECURITY_REVIEWER=senior-security-engineer
PROTOCOL_QA=senior-qa-engineer
PROTOCOL_INTEGRATOR=integrator
PROTOCOL_BACKEND=senior-full-stack-engineer
PROTOCOL_FRONTEND=senior-full-stack-engineer
EOF
protect_preset feat-ml-team "$ML_FID" full-stack
ml_plan="$(TEAM_RUNNER=background "$DISPATCH" feat-ml-team "$ML_FID" --once --dry-run 2>&1)"
echo "$ml_plan" | grep -q "launch integrator.*ml-signer.*#1" \
  && echo "ok: multiline security approval unlocks integrator" \
  || { echo "FAIL: multiline security approval did not unlock integrator; plan: $ml_plan"; FAILURES=$((FAILURES+1)); }
echo "$ml_plan" | grep "launch integrator" | grep -q "ml-signer.*#2" \
  && { echo "FAIL: multiline wrong security signer: task 2 incorrectly in merge queue"; FAILURES=$((FAILURES+1)); } \
  || echo "ok: multiline wrong security signer: task 2 not in merge queue"
echo "$ml_plan" | grep -q "\\[security-approval\\] signed by 'reviewer'.*expected required gate 'senior-security-engineer'" \
  && echo "ok: multiline wrong security signer: warning printed" \
  || { echo "FAIL: no warning for multiline wrong security signer; plan: $ml_plan"; FAILURES=$((FAILURES+1)); }
echo "$ml_plan" | grep -q "launch integrator.*ml-signer.*#3" \
  && echo "ok: (as security-reviewer) suffix: signer accepted, integrator unlocked" \
  || { echo "FAIL: (as security-reviewer) suffix not accepted; plan: $ml_plan"; FAILURES=$((FAILURES+1)); }
echo "$ml_plan" | grep -q "launch integrator.*ml-signer.*#4" \
  && echo "ok: (posted by team-lead) suffix: signer accepted, integrator unlocked" \
  || { echo "FAIL: (posted by team-lead) suffix not accepted; plan: $ml_plan"; FAILURES=$((FAILURES+1)); }

# -- bounded parallel scheduler: two same-role task instances, one conflict held --
cat > feat/parallel-test.md <<'EOF'
# Parallel Test [Active]

## 1 Backend A [Planned]

**Assignee:** —

track: backend
parallel-safe: true
files: src/a.py
resources: cache:a

> [design-note] round 1
> - backend
>
> [design-approved] round 1
> - principal-architect
>
> [sceptical-design-approved] round 1
> - sceptical-architect

## 2 Backend B [Planned]

**Assignee:** —

track: backend
parallel-safe: true
files: src/b.py
resources: cache:b

> [design-note] round 1
> - backend
>
> [design-approved] round 1
> - principal-architect
>
> [sceptical-design-approved] round 1
> - sceptical-architect

## 3 Conflicts with A [Planned]

**Assignee:** —

track: backend
parallel-safe: true
files: src
resources: cache:c

> [design-note] round 1
> - backend
>
> [design-approved] round 1
> - principal-architect
>
> [sceptical-design-approved] round 1
> - sceptical-architect
EOF
PAR_FID=feat/parallel-test.md
sed_i 's/^EXECUTION=sequential$/EXECUTION=parallel/' .claude/skills/pm/config/team.config.md
printf 'MAX_ACTIVE_IMPLEMENTERS=2\n' >> .claude/skills/pm/config/team.config.md
PAR_TEAM=feat-parallel-team
parallel_plan="$(TEAM_RUNNER=background "$DISPATCH" "$PAR_TEAM" "$PAR_FID" --once --dry-run)"
echo "$parallel_plan" | grep -q "claim $PAR_FID#1.*backend" && echo "ok: parallel scheduler claims task 1" || { echo "FAIL: task 1 not claimed"; FAILURES=$((FAILURES+1)); }
echo "$parallel_plan" | grep -q "claim $PAR_FID#2.*backend" && echo "ok: parallel scheduler claims task 2" || { echo "FAIL: task 2 not claimed"; FAILURES=$((FAILURES+1)); }
echo "$parallel_plan" | grep -q "constrained ready tasks: $PAR_FID#3" && echo "ok: conflicting resource held" || { echo "FAIL: conflict not constrained"; FAILURES=$((FAILURES+1)); }

cat > feat/unsafe-test.md <<'EOF'
# Unsafe Test [Active]

## 1 Exclusive migration [Planned]

**Assignee:** —

track: backend
parallel-safe: false

> [design-note] round 1
> - backend
>
> [design-approved] round 1
> - principal-architect
>
> [sceptical-design-approved] round 1
> - sceptical-architect

## 2 Otherwise parallel safe [Planned]

**Assignee:** —

track: backend
parallel-safe: true
files: src/safe.py

> [design-note] round 1
> - backend
>
> [design-approved] round 1
> - principal-architect
>
> [sceptical-design-approved] round 1
> - sceptical-architect
EOF
UNSAFE_FID=feat/unsafe-test.md
unsafe_plan="$(TEAM_RUNNER=background "$DISPATCH" feat-unsafe-team "$UNSAFE_FID" --once --dry-run)"
echo "$unsafe_plan" | grep -q "claim $UNSAFE_FID#1.*backend" && echo "ok: unsafe task can claim an empty wave" || { echo "FAIL: unsafe task not claimed"; FAILURES=$((FAILURES+1)); }
if echo "$unsafe_plan" | grep -q "claim $UNSAFE_FID#2"; then
  echo "FAIL: scheduler mixed a parallel-safe task into an unsafe wave"; FAILURES=$((FAILURES+1))
else
  echo "ok: unsafe task remains exclusive within its wave"
fi
sed_i -e 's/^## 1 Exclusive migration \[Planned\]$/## 1 Exclusive migration [Active]/' \
  -e '/^## 1 Exclusive migration /,/^## 2 /s/^\*\*Assignee:\*\* —$/**Assignee:** backend/' "$UNSAFE_FID"
active_unsafe_plan="$(TEAM_RUNNER=background "$DISPATCH" feat-unsafe-team "$UNSAFE_FID" --once --dry-run)"
if echo "$active_unsafe_plan" | grep -q "claim $UNSAFE_FID#2"; then
  echo "FAIL: scheduler launched beside an active unsafe task"; FAILURES=$((FAILURES+1))
else
  echo "ok: active unsafe task keeps the wave exclusive"
fi
git branch "$PAR_TEAM"
TEAM_RUNNER=background "$DISPATCH" "$PAR_TEAM" "$PAR_FID" --once >/dev/null
check "parallel task 1 becomes Active" grep -q '^## 1 Backend A \[Active\]$' "$PAR_FID"
check "parallel task 2 becomes Active" grep -q '^## 2 Backend B \[Active\]$' "$PAR_FID"
check "conflicting task remains Planned" grep -q '^## 3 Conflicts with A \[Planned\]$' "$PAR_FID"
check "same role gets two isolated worktrees" test "$(find ".teamwork/$PAR_TEAM/worktrees" -maxdepth 1 -type d -name 'backend#1-*' | wc -l | tr -d ' ')" -ge 2
check "two execution records persisted" test "$(find ".teamwork/$PAR_TEAM/executions" -type f -name '*.json' | wc -l | tr -d ' ')" -ge 2
sed_i '/^MAX_ACTIVE_IMPLEMENTERS=2$/d;s/^EXECUTION=parallel$/EXECUTION=sequential/' .claude/skills/pm/config/team.config.md

# -- a first successful claim advances the feature lifecycle -----------------
cat > feat/activation-test.md <<'EOF'
# Activation Test [Planned]

## 1 First implementation [Planned]

**Assignee:** —

track: backend
parallel-safe: true
files: src/activation.py

> [design-note] round 1
> - backend
>
> [design-approved] round 1
> - principal-architect
>
> [sceptical-design-approved] round 1
> - sceptical-architect
EOF
ACT_FID=feat/activation-test.md
git branch feat-activation-team
TEAM_RUNNER=background "$DISPATCH" feat-activation-team "$ACT_FID" --once >/dev/null
check "first claim moves queued feature to Active" grep -q '^# Activation Test \[Active\]$' "$ACT_FID"
check "first claim still moves task to Active" grep -q '^## 1 First implementation \[Active\]$' "$ACT_FID"

# -- planner never follows agent-controlled execution/heartbeat symlinks -----
cat > feat/planner-path-test.md <<'EOF'
# Planner Path Test [Active]

## 1 Existing worker [Active]

**Assignee:** backend
EOF
PATH_FID=feat/planner-path-test.md
PATH_TEAM=feat-planner-path-team
mkdir -p ".teamwork/$PATH_TEAM/executions" ".teamwork/$PATH_TEAM/heartbeats"
PATH_TASK="$PATH_FID#1"
PATH_KEY="$(python3 .claude/skills/pm/bin/runtime-state.py key "$PATH_TASK")"
ln -s /etc/passwd ".teamwork/$PATH_TEAM/executions/$PATH_KEY.json"
if path_out="$(TEAM_RUNNER=background "$DISPATCH" "$PATH_TEAM" "$PATH_FID" --once --dry-run 2>&1)"; then
  echo "FAIL: planner followed or ignored a symlink execution record"; FAILURES=$((FAILURES+1))
elif echo "$path_out" | grep -q 'cannot securely open task execution record'; then
  echo "ok: planner rejects a symlink execution record"
else
  echo "FAIL: wrong execution-symlink failure: $path_out"; FAILURES=$((FAILURES+1))
fi
rm ".teamwork/$PATH_TEAM/executions/$PATH_KEY.json"
ln -s /etc/passwd ".teamwork/$PATH_TEAM/heartbeats/forged"
heartbeat_out="$(TEAM_RUNNER=background "$DISPATCH" "$PATH_TEAM" "$PATH_FID" --once --dry-run 2>&1)"
if echo "$heartbeat_out" | grep -q 'unsafe non-file heartbeat\|root:'; then
  echo "FAIL: managed planner trusted or exposed an agent-controlled heartbeat: $heartbeat_out"; FAILURES=$((FAILURES+1))
else
  echo "ok: managed planner ignores agent-controlled heartbeats in favor of protected health"
fi

# -- remote adapters may not persist role names in the assignee field ---------
cat > feat/remote-claim-test.md <<'EOF'
# Remote Claim Recovery [Active]

## 1 Claimed remotely [Active]

**Assignee:** —
EOF
REMOTE_FID=feat/remote-claim-test.md
REMOTE_TEAM=feat-remote-claim-team
REMOTE_TASK="$REMOTE_FID#1"
REMOTE_WORKSPACE="$(pwd)/.teamwork/$REMOTE_TEAM"
REMOTE_CLAIM_ID="$(python3 - "$REMOTE_TEAM" "$REMOTE_FID" "$REMOTE_TASK" <<'PY'
import hashlib,sys
team,feature,task=sys.argv[1:]
print('dispatch-' + hashlib.sha256('\0'.join(
    (team,feature,task,'backend','1','Active')
).encode()).hexdigest()[:32])
PY
)"
python3 .claude/skills/pm/bin/runtime-state.py claim \
  --workspace "$REMOTE_WORKSPACE" --repo "$(pwd)" --team "$REMOTE_TEAM" --feature "$REMOTE_FID" \
  --task "$REMOTE_TASK" --role backend --attempt 1 --claim-id "$REMOTE_CLAIM_ID" \
  --target Active >/dev/null
python3 - "$REMOTE_FID" "$REMOTE_CLAIM_ID" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
claim_id = sys.argv[2]
body = (
    f"[claim]\nclaim-id: {claim_id}\nrole: backend\n"
    "target-status: Active\n\n— dispatcher"
)
with path.open("a", encoding="utf-8") as handle:
    handle.write("\n\n" + "\n".join("> " + line for line in body.splitlines()) + "\n")
PY
remote_plan="$(TEAM_RUNNER=background "$DISPATCH" "$REMOTE_TEAM" "$REMOTE_FID" --once --dry-run)"
echo "$remote_plan" | grep -q "launch task $REMOTE_TASK as backend (attempt 1)" \
  && echo "ok: durable claim relaunches remote active task with null assignee" \
  || { echo "FAIL: remote null-assignee claim was stranded: $remote_plan"; FAILURES=$((FAILURES+1)); }
REMOTE_KEY="$(python3 .claude/skills/pm/bin/runtime-state.py key "$REMOTE_TASK")"
python3 - "$REMOTE_WORKSPACE/claims/$REMOTE_KEY.json" <<'PY'
import json,sys
path=sys.argv[1]; value=json.load(open(path)); value['taskId']='forged-task'; json.dump(value,open(path,'w'))
PY
if forged_claim_out="$(TEAM_RUNNER=background "$DISPATCH" "$REMOTE_TEAM" "$REMOTE_FID" --once --dry-run 2>&1)"; then
  echo "FAIL: planner accepted a forged durable claim binding"; FAILURES=$((FAILURES+1))
elif echo "$forged_claim_out" | grep -q 'claim record does not match its team/feature/task/attempt binding'; then
  echo "ok: durable claim fallback fails closed on identity tampering"
else
  echo "FAIL: forged durable claim produced wrong error: $forged_claim_out"; FAILURES=$((FAILURES+1))
fi

# -- automatic recovery validates lineage before issuing a protected grant ----
cat > feat/recovery-lineage.md <<'EOF'
# Recovery lineage fence [Active]

## 1 Preserve dead attempt [Active]

**Assignee:** backend

track: backend
parallel-safe: true
files: src/recovery-lineage.txt
resources: recovery:lineage

A corrupted immutable lineage must suppress automatic recovery without effects.
EOF
RECOVERY_FID=feat/recovery-lineage.md
RECOVERY_TEAM=feat-recovery-lineage
RECOVERY_TASK="$RECOVERY_FID#1"
RECOVERY_KEY="$(python3 .claude/skills/pm/bin/runtime-state.py key "$RECOVERY_TASK")"
RECOVERY_WORKSPACE="$PWD/.teamwork/$RECOVERY_TEAM"
RECOVERY_CLAIM_ID="$(python3 - "$RECOVERY_TEAM" "$RECOVERY_FID" "$RECOVERY_TASK" <<'PY'
import hashlib,sys
team,feature,task=sys.argv[1:]
print("dispatch-"+hashlib.sha256("\0".join(
    (team,feature,task,"backend","1","Active")
).encode()).hexdigest()[:32])
PY
)"
git branch "$RECOVERY_TEAM"
python3 .claude/skills/pm/bin/runtime-state.py claim \
  --repo "$PWD" --workspace "$RECOVERY_WORKSPACE" --team "$RECOVERY_TEAM" \
  --feature "$RECOVERY_FID" --task "$RECOVERY_TASK" --role backend \
  --attempt 1 --claim-id "$RECOVERY_CLAIM_ID" --target Active >/dev/null
printf '[claim]\nclaim-id: %s\nrole: backend\ntarget-status: Active\n\n— dispatcher\n' \
  "$RECOVERY_CLAIM_ID" | \
  .claude/skills/pm/bin/tracker-ops.sh comment "$RECOVERY_TASK" - >/dev/null
TEAM_RUNNER=background "$LAUNCH" start-task \
  "$RECOVERY_TEAM" "$RECOVERY_FID" backend "$RECOVERY_TASK" 1 >/dev/null
for _i in $(seq 1 80); do
  if "$LAUNCH" live-task "$RECOVERY_TEAM" backend "$RECOVERY_TASK" 1 >/dev/null 2>&1; then
    sleep 0.05
  else
    break
  fi
done
RECOVERY_EXECUTION="$RECOVERY_WORKSPACE/executions/$RECOVERY_KEY.json"
python3 - "$RECOVERY_EXECUTION" <<'PY'
import json,sys
path=sys.argv[1]
value=json.load(open(path))
value["lineageDigest"]="sha256:"+"0"*64
with open(path,"w",encoding="utf-8") as stream:
    json.dump(value,stream,indent=2)
    stream.write("\n")
PY
count_regular_files() {
  if [ -d "$1" ]; then find "$1" -type f | wc -l | tr -d ' '; else printf '0\n'; fi
}
grant_count_before="$(count_regular_files "$LIFECYCLE_ROOT/control-grants")"
active_count_before="$(count_regular_files "$(git rev-parse --git-common-dir)/startup-factory-broker/outbox-active")"
record_count_before="$(python3 .claude/skills/pm/bin/process-lifecycle.py list \
  --root "$LIFECYCLE_ROOT" --repo "$PWD" --team "$RECOVERY_TEAM" | wc -l | tr -d ' ')"
if recovery_lineage_out="$(TEAM_RUNNER=background "$DISPATCH" "$RECOVERY_TEAM" "$RECOVERY_FID" \
    --once 2>&1)"; then
  echo "FAIL: dispatcher accepted corrupted lineage before automatic recovery"; FAILURES=$((FAILURES+1))
elif printf '%s\n' "$recovery_lineage_out" | grep -qi 'lineage\|claim'; then
  echo "ok: dispatcher rejects corrupted lineage before automatic recovery"
else
  echo "FAIL: dispatcher lineage refusal had wrong error: $recovery_lineage_out"; FAILURES=$((FAILURES+1))
fi
grant_count_after="$(count_regular_files "$LIFECYCLE_ROOT/control-grants")"
active_count_after="$(count_regular_files "$(git rev-parse --git-common-dir)/startup-factory-broker/outbox-active")"
record_count_after="$(python3 .claude/skills/pm/bin/process-lifecycle.py list \
  --root "$LIFECYCLE_ROOT" --repo "$PWD" --team "$RECOVERY_TEAM" | wc -l | tr -d ' ')"
check "failed recovery lineage check issues no protected grant" \
  test "$grant_count_after" = "$grant_count_before"
check "failed recovery lineage check revokes no capability" \
  test "$active_count_after" = "$active_count_before"
check "failed recovery lineage check forgets no lifecycle generation" \
  test "$record_count_after" = "$record_count_before"
check "failed recovery lineage check preserves prior worktree" \
  test -d "$RECOVERY_WORKSPACE/worktrees/backend#1-$RECOVERY_KEY"
check "failed recovery lineage check starts no replacement" \
  test ! -e "$RECOVERY_WORKSPACE/worktrees/backend#2-$RECOVERY_KEY"

# -- declared QA review gate: QA first, then team lead, then integration --------
cat > feat/qa-gate-test.md <<'EOF'
# QA Gate Test [Active]

## 1 Awaiting QA [Review]

**Assignee:** backend

review-gates: qa

> [review-request] ready — backend
>
> [architecture-approval] approved — principal-llm-architect
>
> [sceptical-architecture-approval] approved — sceptical-principal-llm-architect
>
> [security-approval] approved — senior-llm-security-engineer

## 2 Awaiting team lead after QA [Review]

**Assignee:** backend

review-gates: qa

> [review-request] ready — backend
>
> [review-approval] verified — senior-llm-qa-engineer
>
> [architecture-approval] approved — principal-llm-architect
>
> [sceptical-architecture-approval] approved — sceptical-principal-llm-architect
>
> [security-approval] approved — senior-llm-security-engineer

## 3 Fully approved [Review]

**Assignee:** backend

review-gates: qa

> [review-request] ready — backend
>
> [review-approval] verified — senior-llm-qa-engineer
>
> [team-lead-approval] approved — team-lead
>
> [architecture-approval] approved — principal-llm-architect
>
> [sceptical-architecture-approval] approved — sceptical-principal-llm-architect
>
> [security-approval] approved — senior-llm-security-engineer

> [team-lead-approval] final approval after all independent gates — team-lead

## 4 Early team-lead verdict [Review]

**Assignee:** backend

review-gates: qa

> [review-request] ready — backend
>
> [team-lead-approval] approved too early — team-lead
>
> [review-approval] verified — senior-llm-qa-engineer
>
> [architecture-approval] approved — principal-llm-architect
>
> [sceptical-architecture-approval] approved — sceptical-principal-llm-architect
>
> [security-approval] approved — senior-llm-security-engineer
EOF
bind_review_requests feat/qa-gate-test.md
QA_GATE_FID="feat/qa-gate-test.md"
mkdir -p .teamwork/feat-qa-gate-team
cat > .teamwork/feat-qa-gate-team/preset.env <<'EOF'
PRESET=deep-llm
PROTOCOL_TEAM_LEAD=team-lead
PROTOCOL_PRINCIPAL_ARCHITECT=principal-architect
PROTOCOL_SCEPTICAL_ARCHITECT=sceptical-architect
PROTOCOL_SECURITY_REVIEWER=senior-security-engineer
PROTOCOL_QA=senior-qa-engineer
PROTOCOL_INTEGRATOR=integrator
EOF
protect_preset feat-qa-gate-team "$QA_GATE_FID" deep-llm
qa_gate_plan="$(TEAM_RUNNER=background "$DISPATCH" feat-qa-gate-team "$QA_GATE_FID" --once --dry-run 2>&1)"
echo "$qa_gate_plan" | grep -q "launch senior-llm-qa-engineer.*qa-gate-test.md#1" \
  && echo "ok: declared QA gate routes the task to the configured QA role" \
  || { echo "FAIL: missing QA gate launch: $qa_gate_plan"; FAILURES=$((FAILURES+1)); }
echo "$qa_gate_plan" | grep -q "launch team-lead.*qa-gate-test.md#2.*qa-gate-test.md#4" \
  && echo "ok: team-lead review waits for a current QA approval and re-runs after an early verdict" \
  || { echo "FAIL: team-lead QA ordering wrong: $qa_gate_plan"; FAILURES=$((FAILURES+1)); }
echo "$qa_gate_plan" | grep -q "launch integrator.*qa-gate-test.md#3" \
  && echo "ok: current QA then team-lead approval unlocks integration" \
  || { echo "FAIL: fully approved QA-gated task did not integrate: $qa_gate_plan"; FAILURES=$((FAILURES+1)); }
echo "$qa_gate_plan" | grep "launch integrator" | grep -q "qa-gate-test.md#4" \
  && { echo "FAIL: early team-lead approval bypassed QA ordering"; FAILURES=$((FAILURES+1)); } \
  || echo "ok: early team-lead approval cannot unlock integration"

# -- preset-required security: Deep Infra activates the gate without task metadata
cat > feat/infra-security-gate-test.md <<'EOF'
# Infra Security Gate Test [Active]

## 1 Awaiting required security [Review]

**Assignee:** backend

> [review-request] ready — backend
>
> [architecture-approval] approved — principal-cloud-infrastructure-architect
>
> [sceptical-architecture-approval] approved — sceptical-architect
EOF
bind_review_requests feat/infra-security-gate-test.md security
INFRA_GATE_FID="feat/infra-security-gate-test.md"
mkdir -p .teamwork/feat-infra-gate-team
cat > .teamwork/feat-infra-gate-team/preset.env <<'EOF'
PRESET=deep-infra
REQUIRED_REVIEW_GATES=security
PROTOCOL_TEAM_LEAD=team-lead
PROTOCOL_PRINCIPAL_ARCHITECT=principal-cloud-infrastructure-architect
PROTOCOL_SCEPTICAL_ARCHITECT=sceptical-architect
PROTOCOL_SECURITY_REVIEWER=senior-security-engineer
PROTOCOL_QA=senior-qa-engineer
PROTOCOL_INTEGRATOR=integrator
EOF
protect_preset feat-infra-gate-team "$INFRA_GATE_FID" deep-infra
infra_gate_plan="$(TEAM_RUNNER=background "$DISPATCH" feat-infra-gate-team "$INFRA_GATE_FID" --once --dry-run 2>&1)"
echo "$infra_gate_plan" | grep -q "launch senior-security-engineer.*infra-security-gate-test.md#1" \
  && echo "ok: Deep Infra activates Security through its preset-required gate" \
  || { echo "FAIL: Deep Infra did not route its required Security review: $infra_gate_plan"; FAILURES=$((FAILURES+1)); }

# -- read_key: inline comments stripped; quoted values with inner # untouched -----
cat > feat/rk-test.md <<'EOF'
# ReadKey Test [Active]

## 1 In review [Review]

**Assignee:** backend

> [review-request] ready — backend
EOF
bind_review_requests feat/rk-test.md
RK_FID="feat/rk-test.md"

# Unquoted key with inline comment: Python int(STUCK_AFTER_MINUTES) must succeed
sed_i 's/^STUCK_AFTER_MINUTES=.*/STUCK_AFTER_MINUTES=7   # inline comment/' .claude/skills/pm/config/team.config.md
if TEAM_RUNNER=background "$DISPATCH" feat-rk-team "$RK_FID" --once --dry-run >/dev/null 2>&1; then
  echo "ok: read_key: unquoted value with inline comment parses clean (int(7) ok)"
else
  echo "FAIL: read_key: inline comment not stripped — Python int() threw ValueError"; FAILURES=$((FAILURES+1))
fi
sed_i 's/^STUCK_AFTER_MINUTES=.*/STUCK_AFTER_MINUTES=15/' .claude/skills/pm/config/team.config.md

# Quoted key with outer inline comment: CMD must still be executable (inner content preserved)
sed_i 's|^TEAM_DEFAULT_CMD=.*|TEAM_DEFAULT_CMD="true"   # outer-comment|' .claude/skills/pm/config/team.config.md
TEAM_RUNNER=background "$DISPATCH" feat-rk-team "$RK_FID" --once >/dev/null 2>&1 || true
sleep 0.2
if [ -f .teamwork/feat-rk-team/pids/principal-architect.log ] && \
   ! grep -q "command not found\|unexpected EOF\|not found" .teamwork/feat-rk-team/pids/principal-architect.log 2>/dev/null; then
  echo "ok: read_key: quoted CMD with outer inline comment ran cleanly (inner preserved)"
else
  echo "FAIL: read_key: quoted CMD broken by outer-comment stripping (or core reviewer not launched)"; FAILURES=$((FAILURES+1))
fi
sed_i 's|^TEAM_DEFAULT_CMD=.*|TEAM_DEFAULT_CMD="true"|' .claude/skills/pm/config/team.config.md

echo "---"
[ "$FAILURES" -eq 0 ] && echo "ALL PASS" || { echo "$FAILURES FAILURE(S)"; exit 1; }
