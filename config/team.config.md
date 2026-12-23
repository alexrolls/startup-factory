# Team Configuration

The **one file you edit per project to run an agent team.** It maps each role to the
CLI command that runs it (this is the entire LLM coupling — one line per role), sets
coordination timings, and tells the Integrator how to validate work in *your* stack.
Read through the same fail-closed parser by launch, dispatch, runtime, recovery,
readiness, and upgrade paths, and included in every agent's startup prompt.

The project-management tool itself is configured separately in
`project-management.config.md` — the team layer only consumes that port.

---

## Role → command map

`{prompt_file}` is replaced by the launcher with the path to the composed startup
prompt. The examples inline the file's content with `$(cat '{prompt_file}')`
because these CLIs take the prompt as a string argument. Shell command
substitution removes every trailing newline from that content. A CLI that reads
a prompt from a file can use `{prompt_file}` directly and preserve the file
bytes, including trailing newlines. Any agentic CLI works if it can read files,
run shell commands, and use git.
Configuration parsing is inert — it never runs a shell, expands `$(...)`, or
classifies a runtime — and normalizes exactly one `KEY=value` line per key:

- Spaces and horizontal tabs around the value are trimmed. Interior horizontal
  tabs are permitted and preserved along with ordinary command characters.
- An **unquoted** value is kept byte-for-byte, minus a true trailing comment
  (a `#` preceded by a space or tab and outside any quotes).
- One matching pair of **outer double quotes** is removed and only the two
  documented escapes are folded to the single byte they denote: `\"` → `"` and
  `\\` → `\`. This is what makes the shipped
  `"claude -p \"$(cat '{prompt_file}')\" ..."` form work: the parsed value is the
  command string `claude -p "$(cat '{prompt_file}')" ...`, so the interior quotes
  still group the prompt into one argument when the launcher later executes it.
  Any other `\x` sequence is rejected rather than guessed.
- One matching pair of **outer single quotes** is removed with no escape
  handling at all; every interior byte, including `"` and `\`, is literal.
- After an outer quote only a true trailing comment may follow.
- Assignment prefixes such as `STARTUP_FACTORY_LLM_RUNTIME=other cli ...` are
  ordinary value bytes and survive unchanged.
- After whitespace and outer-quote normalization, the exact token `null` means
  "absent" and disables the mapping. Spaced or outer-quoted `null` therefore has
  the same disable semantics and never falls back to `TEAM_DEFAULT_CMD`.
- A value that normalizes to an empty string is rejected; `null` is the only
  supported absent-value spelling.
- Unmatched quotes, unsupported escapes, trailing bytes after an outer quote,
  control characters other than horizontal tab, and duplicate keys are rejected
  before any launch.

`launch-team.sh config-value <KEY>` exposes that shared parser read-only, so an
operator can confirm what a template normalizes to without starting an agent.
`bin/setup-machine.sh` can resolve supported bare CLI executables to absolute
paths on a new machine, leaving the prompt and flags unchanged. It also records
`CLAUDE_CLI_PATH` / `CODEX_CLI_PATH` / `VIBE_CLI_PATH` for `launch-team.sh login`; those optional
keys select only the login executable, not any role command. For npm CLIs,
setup may also record `CLAUDE_CLI_INTERPRETER_PATH` /
`CODEX_CLI_INTERPRETER_PATH` to start them with a validated Node interpreter.
Set an implementation or optional specialist role to `null` to exclude it from
launches (e.g. no frontend [tasks] → no frontend agent). Team Lead, Principal
Architect, and Sceptical Principal Architect are mandatory, distinct rostered
reviewers. Every preset also retains a distinct Senior Security Engineer mapping,
role brief, and resolvable command for on-demand `review-gates: security`; it is
absent from ordinary startup rosters. Deep Infra and Deep Security are the
exceptions: they require and roster Security for every task.

```
TEAM_LEAD_CMD="claude -p \"$(cat '{prompt_file}')\" --permission-mode acceptEdits"
PRINCIPAL_ARCHITECT_CMD="claude -p \"$(cat '{prompt_file}')\" --permission-mode acceptEdits"
SCEPTICAL_ARCHITECT_CMD="codex exec --approve-for-me \"$(cat '{prompt_file}')\""
SENIOR_SECURITY_ENGINEER_CMD="codex exec --approve-for-me \"$(cat '{prompt_file}')\""
INTEGRATOR_CMD="claude -p \"$(cat '{prompt_file}')\" --permission-mode acceptEdits"
BACKEND_CMD="codex exec --approve-for-me \"$(cat '{prompt_file}')\""
FRONTEND_CMD="codex exec --approve-for-me \"$(cat '{prompt_file}')\""
QA_CMD=null
REVIEWER_CMD="agy --model gemini-4-hydrogen-medium {prompt_file}"
TEAM_DEFAULT_CMD="claude -p \"$(cat '{prompt_file}')\" --permission-mode acceptEdits"
TASK_FAST_CMD=null               # Optional task-level override for explicit or auto-detected
                                 # low-risk documentation/format/test/config tasks
TASK_STANDARD_CMD=null           # Optional task-level override; null falls back to the role command
TASK_STRONG_CMD=null             # Optional override for security/schema/concurrency/contract work
```

> Mixing LLMs is the design intent — e.g. Claude for team-lead/principal-architect,
> Codex for the sceptical-architect, Senior Security Engineer, and implementers,
> Gemini through Antigravity or DeepSeek Harness (`dsh --profile headless "$(cat '{prompt_file}')"`)
> for optional review diversity.
> Use a different model family or provider for the two architect roles when
> possible; role separation without model diversity reduces authority bias but
> does less to reduce correlated reasoning errors. Same-LLM teams still work.
>
> **Preset teams** (`teams/`) carry many specialized role names. Rather than a key
> per role, an *absent* key falls back to `TEAM_DEFAULT_CMD`. Add a `<ROLE>_CMD`
> line — e.g. `SENIOR_STAFF_ENGINEER_CMD` — only to pin a specific CLI to that
> role, or set it explicitly to `null` to disable an optional role (a `team`
> launch skips it; a direct `start`/`relaunch` of it is refused). The three core
> review-board roles are exceptions: a preset/team launch fails before any
> agent starts if a core command is `null` or unresolved, if a core mapping or
> roster entry is missing/duplicated, or if one concrete agent fills two seats.
> The separately mapped Security role must also remain resolvable and distinct,
> but is a roster member only when the preset requires security. Resolution for
> other roles: explicit `null` → disabled; a set value → used; absent →
> `TEAM_DEFAULT_CMD`.
>
> Deep LLM routes `track: llm` through `PROTOCOL_LLM=senior-llm-engineer`.
> Pin that specialist with `SENIOR_LLM_ENGINEER_CMD`; its backend, product, QA,
> architecture, and security peers follow the same concrete-role key rule.

### Gemini via Antigravity

Set a Gemini role command to `agy --model gemini-4-hydrogen-medium {prompt_file}`
or choose Orchestrator (Neon) with
`agy --model gemini-pro-orchestrator-neon {prompt_file}`. Startup Factory supplies
the headless prompt and runs Google's `/swarm` within the assigned role. Doctor
uses a plain authentication prompt. [Swarm docs](https://antigravity.google/docs/swarm)
[Model selection](https://antigravity.google/docs/models)

Use Antigravity CLI 1.5.21 or later on the native host or protected runner.
Enrolled Docker Sandboxes currently support OpenAI credentials.

Run `bin/setup-machine.sh --skip-doctor` to resolve `agy`, then
`bin/launch-team.sh login agy` to sign in inside `AGENT_SANDBOX_HOME`. Pass
`--share-macos-keychain` to the login command if Antigravity needs access to your
macOS login keychain. Use `agy models` under that account to choose an available
model, and grant the role's tools scoped permissions in
`~/.gemini/antigravity-cli/settings.json` inside the dedicated agent home.
Use canonical paths for task packets, reports, and heartbeats outside the
task worktree. [Google's CLI permission rules](https://antigravity.google/docs/permissions)

### Mistral and Gemma 4 via Vibe

Use `vibe --model sf-mistral --prompt-file '{prompt_file}' --output text --auto-approve`
for a hosted Mistral role, `sf-mistral-local` for self-hosted Devstral Small 2,
or `sf-gemma4` for a served Gemma 4 model.
The model aliases, endpoints and context limits live in the dedicated agent
home's `.vibe/config.toml`; credentials use its private `.vibe/.env` file.
Factory fixes Vibe 3.2.8's keyring-disable switch; requalify before CLI upgrades.
See the [setup guide](../reference/mistral-gemma.md) and
[example presets](vibe.config.example.toml). Native/protected-runner only;
enrolled Docker model custody remains OpenAI-only. Review headless tool
permissions and executor isolation before enabling unattended tool execution.

## Coordination

```
TEAMWORK_ROOT=.teamwork          # Team workspace root (repo-relative). Add to .gitignore.
AGENT_ENV_ALLOWLIST="PATH TMPDIR LANG LC_ALL TERM NO_COLOR"
                                 # Complete environment inherited by LLM processes. The launcher
                                 # starts them with env -i, then adds only these non-secret names
                                 # plus fixed STARTUP_FACTORY_* role metadata, VIBE_TEST_DISABLE_KEYRING=1
                                 # (Vibe 3.2.8 file credentials), and the hardening
                                 # value AWS_EC2_METADATA_DISABLED=true. With a dedicated HOME,
                                 # USER/LOGNAME come from the OS executor account. PATH is required.
AGENT_SANDBOX_HOME=null          # Optional absolute mode-0700 directory outside the repository
                                 # containing only the minimum CLI login/state needed by configured
                                 # agent commands. The launcher passes it as HOME without inheriting
                                 # the operator's ambient home. Keep null when CLIs do not need HOME.
                                 # Run bin/setup-machine.sh to provision it, then
                                 # bin/launch-team.sh login claude (or codex or agy) to sign in here.
                                 # Native/protected-runner only; Docker credentials use its deployment.
CLAUDE_CLI_PATH=null             # Optional absolute login executable; discovered by setup-machine.sh.
CODEX_CLI_PATH=null              # Optional absolute login executable; discovered by setup-machine.sh.
AGY_CLI_PATH=null                # Optional absolute Antigravity login executable; discovered by setup-machine.sh.
VIBE_CLI_PATH=null               # Optional absolute Mistral Vibe setup executable; discovered by setup-machine.sh.
DOCTOR_TIMEOUT_SECONDS=60        # Per distinct configured command. team/gate-team runs one
                                 # non-mutating prompt/auth round trip before launching any role.
POLL_INTERVAL_SECONDS=120        # Fallback only; local runtime events wake dispatch within ~1s
EXPORT_MAX_REUSE_SECONDS=900     # Longest a dispatch pass may reuse the cached [feature] export when
                                 # the adapter reports the tracker unchanged. A full export always
                                 # runs once this elapses, so a change token that misses an edit
                                 # delays an export rather than cancelling one. Adapters without a
                                 # change token export every pass regardless.
STUCK_AFTER_MINUTES=15           # Lead treats silence longer than this as "stuck"
ESCALATE_AFTER_ATTEMPTS=2        # Failed unblock attempts before the Lead escalates to the human
TURBO_MODE=off                   # off|safe. Safe is a fail-closed readiness profile; it never
                                 # weakens gates or silently overrides conflicting settings.
START_GRACE_SECONDS=60           # Missing semantic heartbeat is tolerated only during startup.
STALE_NUDGE_GRACE_SECONDS=120    # Grace after one named-artifact nudge before Lead-authorized restart.
MAX_AUTOMATIC_RESTARTS=1         # Per-target dead worker/Team Lead recovery before escalation.
MAX_AUTHORIZED_RESTARTS=2        # Team Lead restart circuit breaker per task or gate role.
RESTART_BACKOFF_SECONDS=30       # Minimum delay before a replacement attempt is eligible.
TRACKER_WRITERS=broker           # broker = single-writer mode: only deterministic dispatcher/
                                 # supervisor processes hold credentials and post on agents' behalf
                                 # (reference/orchestration.md → "Tracker write modes")
EXECUTION=sequential             # Both modes use one task branch/worktree per task attempt.
                                 # sequential = one implementation task in flight; parallel =
                                 # dependency/resource-aware bounded waves. Gate roles stay
                                 # batched queue consumers and feature-branch integration is serial.
MAX_ACTIVE_IMPLEMENTERS=null     # Only under EXECUTION=parallel. 1 = pipelined dispatch:
                                 # full worktree isolation, but the team-lead dispatches
                                 # the next [task] when the current one enters [Review]
                                 # instead of after integration (reference/orchestration.md
                                 # → "Execution modes"). >=2 = bounded full parallelism;
                                 # null = conservative default of 2. Setting it under sequential
                                 # is a config error — the launcher refuses to run.
WORKTREE_SETUP=null              # Run once inside every freshly created task worktree, fail-loud
                                 # through the same sandbox runner and env -i boundary as workers
                                 # (e.g. "pnpm install --frozen-lockfile && pnpm build").
                                 # null = bare worktree. Provisioning is what makes
                                 # implementer validation claims executable — an
                                 # unprovisioned tree produces misleading dependency/type failures.
BROKER_LIFECYCLE_ROOT=null       # Absolute pre-created mode-0700 directory, external and disjoint
                                 # from the repository. Required by the team doctor, whenever
                                 # AGENT_SANDBOX_ENFORCED=true, and for dispatch/integration/release
                                 # authority. The doctor diagnoses but never creates or configures
                                 # this directory; bin/setup-machine.sh provisions it. An ambient
                                 # STARTUP_FACTORY_LIFECYCLE_STATE_ROOT may only repeat this exact
                                 # canonical configured path; it can never replace this setting.
                                 # Authenticated PID/start-time/tmux records, control receipts, and
                                 # preserved dirty-attempt worktrees live here; size it accordingly.
                                 # .teamwork contains non-authoritative markers/manifests only.
                                 # Agent sandboxes must not be able to read or write this directory.
                                 # Protected-runner publication needs connect-only access to
                                 # the exact socket locator injected for that launch. Keep listing
                                 # and every read/write/create/rename/unlink operation on this root
                                 # denied to workers. Docker guests use the host relay and never
                                 # access this root or its sockets.
```

`bin/launch-team.sh health [--json] [--watch]` renders only lifecycle-authenticated
agents bound to the current canonical Git project. Watch mode publishes immediately
and then every 300 seconds from a monotonic observer; it does not wake an LLM.
Percentages are optional, self-reported, current-attempt-bound, fresh for at most
300 seconds, and presentation-only. Missing or ineligible percentages fall back to
protected lifecycle elapsed time for live agents. Unmanaged agents are never inferred
from workspace PID markers. Deterministic release lifecycle processes are not agents;
the health envelope omits them and reports only a non-identifying omission count.

The external `bin/pm-agent.py --healthcheck` command publishes the same JSON
semantics atomically at the canonical primary worktree's
`.teamwork/pm-agent/agent-health.json`. Its default five-minute watch deadline is
independent of the board scan clock. This cache is presentation-only and must
never be read as lifecycle, scheduling, recovery, review, integration, or
release authority. A refresh failure before the atomic rename commit point
preserves its previous generation. A post-rename directory durability error
warns while the new complete generation remains published.

Review depth (`REVIEW_MODE=sequential|parallel|tiered`) is a **per-team** choice
and lives in the team file (`teams/<preset>.md`, next to `ROSTER=`), not here —
see `teams/_PLAYBOOK.md` → *Review modes*.

## Agent sandbox isolation (optional)

Additional operating-system isolation is **disabled by default** to keep manual
runs fast and avoid VM startup, repeated setup, and extra resource costs. Task
worktrees still separate working copies when this option is off.

To enable Docker Sandboxes, set `AGENT_SANDBOX_ENFORCED` to `true` and
`AGENT_EXECUTION_BACKEND` to `docker-sandboxes`, then supply the enrolled
deployment path and Linux agent command below. Each implementation, review, and
validation job receives a fresh VM. Follow the
[deployment and qualification guide](../reference/docker-sandboxes-deployment.md)
before enabling it; configuration alone does not grant execution authority.
Restore both default settings below to disable it. Autonomous operation still
requires enforced isolation and all readiness checks.

```
AGENT_SANDBOX_ENFORCED=false     # Opt-in: true requires the selected isolation backend.
                                 # The autonomous PM supervisor refuses to launch while false.
AGENT_EXECUTION_BACKEND=protected-runner  # protected-runner | docker-sandboxes; no automatic fallback.
AGENT_SANDBOX_DEPLOYMENT=null    # Docker: absolute root-owned enrolled deployment manifest.
SANDBOX_DEFAULT_CMD=null        # Docker: explicit Linux model command consuming {prompt_file}.
                                 # SANDBOX_<ROLE>_CMD and SANDBOX_TASK_<PROFILE>_CMD override it.
                                 # Agent commands and WORKTREE_SETUP run in each fresh guest.
AGENT_SANDBOX_RUNNER=null        # Protected-runner only: canonical absolute root-owned executable
                                 # outside the repository, under protected root-owned ancestors.
                                 # Invoked as: runner --workdir <absolute> -- /usr/bin/env -i ...
                                 # Symlinks, non-executable files, and executor/group/world-writable
                                 # files or ancestors are rejected and rechecked before execution.
```

## Validation commands (framework-agnostic Integrator)

Workers and the Integrator run these exact commands. Set them to your project's
real CI-equivalent commands; `null` skips that check (allowed, but the
Integrator records the skip in its completion comment on the [task]). A worker
must not replace a configured whole-tree command with a hand-scoped subset.

```
VALIDATE_BUILD=null              # e.g. "npm run build" / "dotnet build" / "cargo build"
VALIDATE_TEST=null               # e.g. "npm test" / "pytest" / "go test ./..."
VALIDATE_LINT=null               # e.g. "npm run lint" / "ruff check ."
VALIDATE_FORMAT=null             # e.g. "pnpm format:check" / "black --check ." — the CI
                                 # formatting gate. Runs after VALIDATE_LINT; null skips
                                 # (recorded). A formatter CI enforces but integration
                                 # doesn't run is a post-merge CI failure waiting to happen.
VALIDATE_SCRIPT=null             # alternative to the four above: a repo-relative script
                                 # that receives the changed-file list as arguments and
                                 # runs whatever applies (per-area suites, tools that only
                                 # exist mid-feature). When set, it replaces VALIDATE_*.
```

Put stable, non-secret validation environment assignments directly in the
command (for example `TEST_DATABASE_PORT=5544 pytest`). If a value is secret,
inject it through the protected executor instead; never store it in this file or
`BASELINE.md`. The baseline records required environment variable names and tool
versions so a green command is reproducible rather than machine-specific.

Validation **evolves during a feature**: the [task] that introduces a tool (a
linter, a new suite) updates `VALIDATE_SCRIPT` (or these keys) *and* the team's
`BASELINE.md` in the same diff, so every later [task] is judged by the new bar.
Results are always judged against `<TEAMWORK_ROOT>/<team>/BASELINE.md` — the bar
is "no new failures", not "all green".

## Rules

- These keys are read by the inert configuration parser described above. Keep
  exactly one uppercase `KEY=value` assignment per line inside the fenced
  blocks, beginning in column one with no spaces around `=`.
- `TEAMWORK_ROOT` must be repository-relative and contain no `..`. Managed paths
  are resolved before use; an absolute root or any existing symlink component is
  rejected, including links between two in-repository team workspaces.
- `AGENT_ENV_ALLOWLIST` is a space-separated list of environment variable names,
  not values. Keep it small and non-secret. Privileged cloud/release variables are
  always refused, and tracker credentials are refused unless the explicit unsafe
  `TRACKER_WRITERS=all` mode is in use. Ambient `HOME` is always refused. If a
  model CLI requires a home for authentication, configure `AGENT_SANDBOX_HOME`
  as a dedicated external mode-0700 directory containing only its minimum
  reviewed CLI state. Do not point it at the operator's normal home.
  For DeepSeek Harness, that state is `$DSH_HOME` (`.credentials.yaml`,
  `settings.yaml`, `profiles/headless/`), which resolves under `HOME` by default.
- Run `bin/launch-team.sh doctor <preset> <team> <featureId>` after changing a
  role command, CLI login, sandbox runner, allowlist, or dedicated CLI-state
  home. Normal `team` and `gate-team` launches run it automatically after the
  tracker preflight and before any persistent role starts. A successful binary
  lookup without a prompt/authentication round trip is not a viable team.
- For `protected-runner`, `AGENT_SANDBOX_RUNNER` must be a canonical absolute protected executable
  outside the repository. The file and its complete ancestor chain must be
  root-owned and not writable by the executor, group, or world. It is
  responsible for enforcing worktree-only writes, hiding host/broker state, and
  applying network and process isolation before it executes the argv after `--`.
- Provision `BROKER_LIFECYCLE_ROOT` with mode `0700` under a path whose parent
  components are owned by root/the broker executor and not group/world-writable.
  No component may be a symlink; a leaf below shared `/tmp` is therefore refused.
  Keep the root outside every path mounted into an agent sandbox. In enforced mode the launcher refuses to start
  without this root. With both settings absent, manual launches are deliberately
  unmanaged: `status` never probes workspace-authored PIDs and `stop` refuses to
  signal anything, so the operator must supervise those processes directly.
- Never put tracker credentials here. API keys live in environment variables named
  by the active adapter (see `adapters/<Tool>.md` → *Access mechanisms*).
