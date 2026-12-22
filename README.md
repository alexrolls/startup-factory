# Startup Factory

> **Your AI agents can write code. Startup Factory turns them into a delivery team.**

**From product intent to reviewed, tested, production-ready software — coordinated through the project board you already use.**

Startup Factory posts agent progress, review findings, and completion updates directly to
issues on GitLab.com and GitLab Self-Managed. [Set up the GitLab Issues adapter](adapters/GitLabIssues.md).

**Open source · MIT licensed · Multi-model · Tracker-native · Cloud-agnostic · Fail-closed**

AI made implementation faster. It did not make product delivery automatic.

I'm [Alex Ischenko](https://www.linkedin.com/in/alexischenko/), an AI-first CTO and product builder. For more than 20 years, I have built and scaled software across Fintech, Insurance, SaaS, E-commerce, Healthcare, Gaming, and AI. I have led engineering organizations of up to 150 people and helped build products serving 20M+ daily users and platforms handling billions of clicks each month.

When I started building [ExecMatchAI](https://www.execmatch.ai/) with more than 30 AI agents and supporting AI-native startups as a fractional CTO, I found a new bottleneck. The agents could produce code quickly. I was still acting as the message bus — clarifying scope, routing work, reconciling branches, checking reviews, updating the board, recovering failed runs, and deciding what was safe to ship.

**Startup Factory is my answer.** It turns your product board into the operating system for an AI engineering team. A Product Manager turns intent into executable work. A Principal Architect designs the solution. A Sceptical Principal Architect tries to break it. Builders implement isolated slices. Independent reviewers judge exact packages. A deterministic integrator verifies and merges. Production delivery stays behind explicit policy, current evidence, and human approval.

And you are not locked into one AI model. Mix Claude, Codex, Gemini, Mistral, Gemma 4, DeepSeek, or other agents across different roles — using different models to challenge each other, reduce correlated bias, and bring different perspectives to the same problem.

This is the system I use for real startup delivery. I am sharing it as open source because builders should not have to choose between AI speed and engineering discipline.

**The unit of progress is not a prompt, a diff, or a line of code. It is a verified product outcome.**

Startup Factory does not replace your coding agent, repository, project-management tool, CI/CD system, cloud, or engineering stack. It coordinates them.

Scaling agent teams with security and speed in mind? [Explore First Factory Pro](#first-factory-pro).

![Startup Factory coordinating delivery through a project board](https://raw.githubusercontent.com/alexrolls/startup-factory/main/exports/execmatchai-issues-57s-70s.gif)

## Table of contents

- [Who it is for](#who-it-is-for)
- [Quick start (local Markdown, no tracker account)](#quick-start-local-markdown-no-tracker-account)
  - [Installing on a new machine](#installing-on-a-new-machine)
  - [Safe updates](#safe-updates)
- [Ten easy prompts for startup delivery](#ten-easy-prompts-for-startup-delivery)
- [See the factory work](#see-the-factory-work)
- [This is not another coding copilot](#this-is-not-another-coding-copilot)
- [The delivery loop](#the-delivery-loop)
- [Agent evaluations](#agent-evaluations)
- [First Factory Pro](#first-factory-pro)
- [Meet the team](#meet-the-team)
- [Six team presets](#six-team-presets)
- [Bring your own agents, tracker, and stack](#bring-your-own-agents-tracker-and-stack)
- [Choose how much autonomy you want](#choose-how-much-autonomy-you-want)
- [Safety is part of the architecture](#safety-is-part-of-the-architecture)
- [What's new](#whats-new-in-061)
- [Documentation](#documentation)
- [Project status](#project-status)
- [Contributing](#contributing)
- [License](#license)

## Who it is for

| You are | Startup Factory helps you |
|---|---|
| **A founder or CTO who still ships** | Turn product intent into structured execution without becoming the dispatcher for every AI coding session. |
| **A solo builder who wants a team, not a blank prompt** | Add product, architecture, implementation, QA, security, and review roles around the agent you already use. |
| **A technical lead adopting coding agents** | Separate design, implementation, review, integration, and release authority instead of trusting one long agent loop. |
| **An AI-first engineering team** | Mix Claude, Codex, Gemini, Mistral Vibe (including served Gemma 4), Aider, DeepSeek Harness, or another file-reading CLI by role while keeping one shared workflow. |
| **A team already living in a product board** | Keep scope, progress, findings, approvals, blockers, and delivery state where product decisions already happen. |

Use your coding agent directly for a one-line fix. Startup Factory earns its keep when work crosses roles, branches, reviews, trackers, or production. See [Meet the team](#meet-the-team) for the roles it adds.

## Quick start (local Markdown, no tracker account)

Start with one agent and the local Markdown tracker. You need
[`uv`](https://docs.astral.sh/uv/getting-started/installation/) and a git
repository. Pick **one** of the three options below.

#### Option A: Claude Code (default)

From your project root:

```bash
uvx startup-factory@latest install --agent claude-code
uvx startup-factory@latest init --agent claude-code --mode solo \
  --product-management-tool Markdown --apply
uvx startup-factory@latest verify --agent claude-code
```

The skill is installed into `.claude/skills/startup-factory/`. Restart Claude
Code (or open a new session) so it picks up the skill.

#### Option B: Codex

Same commands, different `--agent`:

```bash
uvx startup-factory@latest install --agent codex
uvx startup-factory@latest init --agent codex --mode solo \
  --product-management-tool Markdown --apply
uvx startup-factory@latest verify --agent codex
```

The skill is installed into `.agents/skills/startup-factory/`. Other supported
values are `aider`, `deepseek-harness`, `mistral-vibe` and its alias `vibe`.

#### Option C: Ask Claude Code to install it for you

Open Claude Code in your project root and paste this prompt:

```text
Install Startup Factory in this project for Claude Code, using the local
Markdown tracker:

1. Run: uvx startup-factory@latest install --agent claude-code
2. Run: uvx startup-factory@latest init --agent claude-code --mode solo --product-management-tool Markdown --apply
3. Run: uvx startup-factory@latest verify --agent claude-code

Stop and show me the output if any step fails. Do not pass --overwrite-config.
When done, tell me which files were created and remind me to restart Claude Code
so the startup-factory skill loads.
```

For Codex, paste the same prompt into Codex and replace `claude-code` with
`codex` in all three commands.

#### Your first feature

Ask your agent:

```text
Plan a feature: add CSV export to the reports page.
```

Continue with `Start task 1`, `Send task 1 to review`, and `Finalize task 1`.
That exercises the smallest useful loop: **plan → build → review → verify**.

For a governed team delivery, guided integration-pack setup, prerequisites, and
the explicit non-production boundary, follow the
[`governed delivery benchmark path`](reference/quickstart.md). A reproducible
example is in
[`reference/governed-delivery-example.md`](reference/governed-delivery-example.md).

### Installing on a new machine

After installing the skill, run its machine setup command from your project
root. For Claude Code:

```bash
bash .claude/skills/startup-factory/bin/setup-machine.sh --skip-doctor
bash .claude/skills/startup-factory/bin/launch-team.sh login claude
bash .claude/skills/startup-factory/bin/launch-team.sh doctor
```

For Codex, use `.agents/skills/startup-factory/` and `login codex`. Setup creates
private CLI-state and lifecycle directories, configures their paths, resolves
bare agent commands to installed executables, and creates the Markdown tracker
directory. It is safe to rerun; without `--skip-doctor`, it finishes with the
real CLI authentication check.

Python discovery includes versioned Homebrew installs, so a missing unversioned
`python3` no longer requires a shell-profile edit. Login uses the configured
agent home. On macOS, Claude keychain sharing requires an explicit opt-in;
read the [machine setup guide](reference/machine-setup.md) before choosing it.
The guide also covers installing through an AI agent and existing config paths
copied from another laptop.

### Mistral and Gemma 4

Use Mistral Vibe for hosted or self-hosted Mistral and self-hosted Gemma 4 through an
OpenAI-compatible endpoint. Install with `--agent mistral-vibe`, configure a
model alias per role or task profile, complete any required authentication,
and run the team doctor.
This support uses native/protected runners. Follow the
[Mistral and Gemma 4 guide](reference/mistral-gemma.md) for dedicated credentials,
nonsecret presets, tool permissions and live model qualification.

### Safe updates

Preview, apply, and verify an update with the same release CLI:

```bash
uvx startup-factory@latest update --agent claude-code --dry-run
uvx startup-factory@latest update --agent claude-code
uvx startup-factory@latest verify --agent claude-code
```

Use `--agent codex` for a Codex installation.

Updates are staged, locked, verified, and rollback-capable. Existing project
configuration and project-owned extensions are preserved by default; conflicts
fail before mutation. Replacing preserved configuration requires the explicit
`--overwrite-config` flag. Both supported updaters report preserved 0.1.x
authority settings that need migration in dry-run and applied output. The
release CLI also returns them as structured `migrationDiagnostics`; it never
rewrites the preserved settings. Reprovision a legacy operator-owned sandbox
runner under a canonical root-owned, non-executor-writable system path, and set
the protected lifecycle root explicitly before restarting governed services.
See [`SKILL.md`](SKILL.md#self-update-request) for the
release-managed and legacy/source-managed procedures and
[`reference/troubleshooting.md`](reference/troubleshooting.md) for fail-closed
recovery guidance.

## Ten easy prompts for startup delivery

Replace the brackets and paste. Each prompt assumes the same rules: use the
installed Startup Factory skill, keep agents inside their assigned roles, require
current tests and independent review, deploy only through the protected release
executor, and stop visibly when a gate or approval is missing.

> The **Senior Security Engineer** already exists and reviews independently; an
> implementation engineer writes the fix. For continuous work, use bounded
> `pm-agent.py` passes — not one endless LLM session.

### 1. Ship a product feature

```text
Deliver [FEATURE] from [TRACKER] to production with Startup Factory. Launch the
full-stack team, define measurable acceptance criteria, build and test isolated
slices, review independently, deploy the approved commit, and verify [OUTCOME].
```

### 2. Clear the Linear bug queue

```text
In Linear [TEAM/PROJECT], process queued tickets labelled "Bug". Choose the right
team per ticket, require security review, reproduce each bug with a failing test,
fix it, run regressions, deploy safely, and report the result.
```

### 3. Fix cloud infrastructure and backups

```text
Audit [CLOUD/ENVIRONMENT] with the deep-infra team. Fix drift through IaC, review
IAM, networking, monitoring, cost, backups, and restore readiness; validate the
plan and rollback, obtain production approval, then verify the service.
```

### 4. Harden product security

```text
Harden [SERVICE/FEATURE] with the deep-security team. Threat-model it, implement
the highest-risk fixes, run authorized abuse tests, require independent security
approval, deploy the verified commit, and monitor for regressions.
```

### 5. Build a regression safety net

```text
Create a regression suite for [PRODUCT]. Launch the appropriate engineering team
with QA review, cover critical journeys and past incidents with reliable
unit/API/E2E tests, remove flakiness, run them in CI, and publish release criteria.
```

### 6. Turn customer feedback into a roadmap

```text
Analyze [FEEDBACK SOURCE] with Startup Factory. Group evidence-backed themes,
rank them by impact, confidence, and effort, create scoped tracker features, and
deliver the approved top priority with measurable acceptance criteria.
```

### 7. Improve onboarding conversion

```text
Improve [ONBOARDING STEP] from [BASELINE] to [TARGET]. Launch the full-stack
team, instrument the funnel, define experiment guardrails, ship the change,
verify real analytics, and recommend keep, iterate, or rollback.
```

### 8. Prevent a production incident from recurring

```text
Investigate [INCIDENT] with the appropriate backend or infra team. Build an
evidence-based timeline, fix the root cause, add tests, alerts, and a runbook,
rehearse recovery safely, then verify the production signals.
```

### 9. Run a safe data migration

```text
Migrate [DATA/SYSTEM] with the deep-backend team. Use a backward-compatible
expand/contract plan, rehearse on representative non-production data, verify
integrity and rollback, obtain production approval, then monitor completion.
```

### 10. Ship an AI feature responsibly

```text
Deliver [AI FEATURE] with the deep-llm team. Define quality, safety, latency,
and cost thresholds; secure prompts, tools, and data; run reproducible evals,
release gradually, and monitor drift, failures, and spend.
```

## See the factory work

Here is the shape of a typical governed feature:

```text
You
  "Deliver organization invitations with roles and audit logging."

Product Manager
  Creates one [feature], measurable acceptance criteria, and a dependency-aware
  set of [tasks].

Principal Architect
  Designs the data model, API, authorization boundaries, rollout, and tests.

Sceptical Principal Architect
  Challenges tenant isolation, replay behavior, migration safety, and rollback.
  The design does not proceed until material objections are resolved.

Builders
  Implement backend, frontend, infrastructure, or LLM slices in isolated task
  branches and worktrees.

Independent review board
  Reviews one exact package. Findings return the [task] to a fresh, traceable
  attempt instead of silently approving changed code.

Integrator
  Runs the configured build, test, lint, and format checks, then merges only the
  approved package.

Protected release (optional)
  Deploys only the approved commit with current CI, policy, and human-approval
  evidence, then verifies the target.

Project board
  Keeps the scope, owners, decisions, progress, blockers, findings, approvals,
  and delivery state visible throughout the run.
```

One board. Different roles. No agent grades its own homework.

## This is not another coding copilot

Startup Factory is the coordination and governance layer around the coding agents you already use.

| A typical agent loop | Startup Factory |
|---|---|
| One chat contains the plan and state | The project board and durable task records remain the source of truth |
| The same agent plans, builds, and reviews | Product, architecture, implementation, review, integration, and release authority are separated |
| One model does every job | Different models and CLIs can be assigned by role and task profile |
| Agents edit one shared checkout | Each implementation attempt gets its own task branch and worktree |
| Review can become stale while the code keeps changing | Reviewers judge an exact, digest-bound package |
| Failure means restarting or guessing | Events, checkpoints, attempts, and outboxes make interrupted work recoverable |
| Success is claimed in prose | Status changes, checks, evidence, and approvals are written and verified |
| The coding session can reach production | Production credentials stay with a separate, policy-gated release executor |

**No single agent is asked to be the product manager, architect, implementer, reviewer, integrator, and release authority for its own work.**

## The delivery loop

**Triage → Plan → Design → Challenge → Build → Review → Integrate → Release → Measure**

```mermaid
flowchart LR
    A[Product intent] --> T[Intake triage]
    T -->|ready| B[Product plan]
    B --> C[Architecture]
    C --> D[Adversarial challenge]
    D --> E[Task workers in isolated worktrees]
    E --> F[Independent review board]
    F -->|findings| E2[Fresh traceable attempt]
    E2 --> F
    F -->|approved exact package| G[Deterministic integration]
    G --> H[Ready to deploy]
    H --> I[Protected release]
    I --> J[Production verification]
    J --> K[Measure outcomes]
    K -->|recurrence| T
```

Every stage has an owner, an allowed set of actions, and a visible handoff. The complete lifecycle is documented in [`reference/lifecycle.md`](reference/lifecycle.md), and the multi-agent protocol lives in [`reference/orchestration.md`](reference/orchestration.md).

For example, a retry sends a second invoice notification. [Triage](reference/delivery-loop.md)
groups matching reports without displacing work already in progress or review.
It defers a defect until someone can reproduce it.
The builder [runs the same regression test](reference/review-proof.md) before
and after the fix. Reviewers see both revisions and the preview result. After
release, the supervisor checks the measured duplicate rate against the goal
and reopens the feature if it returns to baseline. Set `allowPreviousWindow`
on the goal before release to recover one missed reporting interval.

## Agent evaluations

Would the Team Lead catch an approval from the wrong attempt? Would a
backend engineer share private data only with the authorized recipient?
The [evaluation suite](evals/README.md) covers 41 decisions across all
30 role briefs. Version 2 checks every proposed action and evidence label.
It also verifies the inputs used for a trial against the installed briefs.
For manual trials, `--emit-packets` keeps descriptive case IDs out of the
version 2 export. Use `--key-out` to save the private mapping separately.

Replay the example from this checkout with Python 3.10 or later.

```sh
python3 bin/agent_evals.py grade --suite evals/agents.json --run evals/examples/role-trial.json
```

Expect **40/41 and exit 1**. The full-stack engineer skipped owner
consultation. This is a retrospective rescore of the same answers that
originally scored 38/41. [Review the archived trials](evals/README.md#recorded-trials)
or [run a new candidate](evals/README.md#run-a-new-trial). The grader
evaluates proposed decisions. It cannot authorize tracker changes,
approvals or releases.

## First Factory Pro

**Run more agents at full pace. Keep their context private.**

Startup Factory is the MIT-licensed delivery engine. It coordinates work through
your board and governs reviews, integration, and release. **First Factory Pro**
is the commercial companion for teams that want fast access to agent context,
private evidence, and tighter control over where agents run.

Pro can also search permitted incident summaries across projects, collect
private diffs, screenshots and traces in a reviewer inbox, and compare review
time, cost per accepted change, regressions and business outcomes. Each
additional project requires its own authenticated identity. The open-source
tools work independently of the Pro service.

### Keep the board fast as agent traffic grows

Linear and Jira Cloud both throttle API traffic. Linear raises API quotas on
its higher-priced Business and Enterprise plans. Jira Cloud applies burst limits
even to API-token integrations, and higher Jira plans offer more built-in
automation. Board updates still follow the provider’s limits.

Pro gives high-volume agent context its own path. Capture queues locally,
approved memory is recalled from a local cache, and sync runs in the
background. Your board stays focused on status and approvals, while session
history, private handoffs, and recall use infrastructure you control. Size that
deployment for your agent load without buying extra tracker capacity just to
carry that context.

**About 50 ms for local recall** in a synthetic test, even during a simulated
network outage.

### Secure context at every layer

| Persistence layer | What it gives your team |
|---|---|
| **Local queue and recall cache** | Capture work as it happens and surface approved context in later prompts. Background sync keeps this path independent of tracker requests. |
| **Private system of record** | Keep sessions, handoffs, and review evidence together. Project credentials and audience rules control access, and submissions are screened for recognized credential patterns. Reviewers approve which lessons become reusable team memory. |
| **Versioned archive** | Retain accepted records in private storage with checksum receipts, so teams can trace decisions back to their evidence. |

Pro also includes an **offline Linux isolation pilot** with a signed package,
pinned runtime and job image, and host qualification. Jobs use scoped
workspaces with networking disabled. The full governed gVisor team run remains
in qualification.

```mermaid
flowchart TB
    FACTORY["Startup Factory · Open source (MIT)<br/>Dispatch · review · release gates"]:::workflow
    BOARD["Linear · Jira Cloud · GitLab<br/>Status and approvals · API limits apply"]:::workflow
    AGENTS["Agent teams<br/>Claude Code · Codex · other harnesses"]:::workflow
    FACTORY -->|Board updates| BOARD
    FACTORY -->|Dispatches| AGENTS

    subgraph PRO["FIRST FACTORY PRO · PRIVATE CONTEXT ON YOUR INFRASTRUCTURE"]
        direction LR
        LOCAL["Local fast path<br/>Capture queue · recall cache"]:::fast
        ACCESS["Security checks<br/>Project identity · audience · screening"]:::security
        RECORDS[("Private records and memory<br/>Sessions · handoffs · review evidence<br/>Reviewer-approved lessons")]:::storage
        ARCHIVE[("Versioned private archive<br/>Accepted records · checksum receipts")]:::storage
        LOCAL <-->|Background sync| ACCESS
        ACCESS <-->|Scoped access| RECORDS
        RECORDS --> ARCHIVE
    end

    LINUX["Offline Linux isolation pilot<br/>Signed package · host qualification"]:::pilot
    FACTORY -.->|Protected runner hook| LINUX
    AGENTS <-->|Capture and recall| PRO

    style PRO fill:#eff7ff,stroke:#8daed1,stroke-width:1.5px,color:#244265
    classDef workflow fill:#dcecff,stroke:#4a76ad,stroke-width:1.5px,color:#16365d;
    classDef fast fill:#dcf7ed,stroke:#479478,stroke-width:1.5px,color:#164a3a;
    classDef security fill:#e0eaf8,stroke:#597ab0,stroke-width:1.5px,color:#183c67;
    classDef storage fill:#eae3ff,stroke:#775ab3,stroke-width:1.5px,color:#33245e;
    classDef pilot fill:#fff0d4,stroke:#ad790f,stroke-width:1.5px,stroke-dasharray:4 3,color:#4c330d;
```

### Security architecture for regulated teams

**Know who can access agent context, what was approved, and which evidence was preserved.**
Pro separates the agent’s local work buffer, the private review record, and the
archive. Access is scoped at the service. Reviewers cannot approve their own
evidence, and each verdict binds to a manifest containing the exact commits
and file list.

```mermaid
---
config:
  flowchart:
    wrappingWidth: 430
    rankSpacing: 42
---
flowchart TB
    CAPTURE["<b>01 · Controlled capture and recall</b><br/>Redact recognized credentials from queued text.<br/>Cache summaries the agent was authorized to access."]:::capture
    RECORD["<b>02 · Project-scoped records and independent review</b><br/>Revocable project credentials and audience checks.<br/>Separate reviewer verdicts tied to exact commits and files."]:::record
    ARCHIVE["<b>03 · Private, versioned evidence archive</b><br/>A dedicated worker archives accepted records.<br/>Verify object checksums before recording receipts."]:::archive

    CAPTURE -->|Authenticated sync and content screening| RECORD
    RECORD -->|Accepted records through the transactional outbox| ARCHIVE

    classDef capture fill:#e1f4ef,stroke:#28785e,stroke-width:2px,color:#134533;
    classDef record fill:#e4edff,stroke:#3d6399,stroke-width:2px,color:#173866;
    classDef archive fill:#eee8ff,stroke:#6f4aab,stroke-width:2px,color:#372256;
```

The AWS pilot template blocks public archive access, requires TLS, and encrypts
the versioned archive at rest. Startup Factory’s own gates retain merge and
release authority.

**Evaluating agent deployment in a regulated environment?**
[Message Alex on LinkedIn](https://www.linkedin.com/in/alexischenko/) or
email `alex [ ] ai-firstmatch.com` to discuss a Pro
pilot. Bring your data access rules, evidence retention needs, and expected
agent load.

## Meet the team

| Role | Responsibility | What it does not do |
|---|---|---|
| **Product Manager** | Turns product intent into acceptance criteria, tasks, dependencies, and measurable outcomes | Does not write code or waive architecture and review gates |
| **Team Lead** | Owns dispatch, coordination, process integrity, and independent quality review | Does not write implementation code or override another mandatory gate |
| **Principal Architect** | Proposes the architecture, contracts, risks, migration path, and validation strategy | Does not implement and then approve its own design |
| **Sceptical Principal Architect** | Tries to disprove the design, expose hidden assumptions, and force safer alternatives | Does not become a second implementer |
| **Builders** | Implement bounded backend, frontend, infrastructure, security, data, or LLM tasks | Do not merge or declare themselves production-ready |
| **QA and Security reviewers** | Add independent evidence for the gates required by the task or team | Do not rewrite the reviewed package while approving it |
| **Integrator** | Verifies the approved package with deterministic repository checks and performs serialized integration | Does not redesign or silently repair rejected work |
| **Release Executor** | Applies an approved production plan using isolated credentials and verifies the result | Is not an LLM and does not infer missing approval |

Every preset team includes three distinct core review-board roles — Team Lead, Principal Architect, and Sceptical Principal Architect — plus a dedicated integrator. The presets are listed in [Six team presets](#six-team-presets).

## Six team presets

| Preset | Use it for |
|---|---|
| [`full-stack`](teams/full-stack.md) | Product features spanning schema, API, and UI |
| [`deep-backend`](teams/deep-backend.md) | Domain logic, data models, APIs, migrations, and performance |
| [`deep-frontend`](teams/deep-frontend.md) | UI architecture, complex client state, and design-system work |
| [`deep-security`](teams/deep-security.md) | Threat-model-driven security work and hardening of your own codebase |
| [`deep-infra`](teams/deep-infra.md) | Cloud infrastructure, CI/CD, reliability, observability, and operations |
| [`deep-llm`](teams/deep-llm.md) | LLM products, RAG, evaluation, serving, safety, latency, and cost |

Each team uses the same [delivery loop](#the-delivery-loop) and authority model. Only the specialist roster changes. See [`teams/README.md`](teams/README.md) for launch and extension details.

## Bring your own agents, tracker, and stack

### Coding agents and models

The package installer has first-class targets for:

| Agent | Installer value |
|---|---|
| Claude Code | `--agent claude-code` |
| OpenAI Codex CLI | `--agent codex` |
| Aider | `--agent aider` |
| DeepSeek Harness | `--agent deepseek-harness` |

Team roles are configured through command templates, so you can mix runtimes. For example, use Claude for the Team Lead and Principal Architect, Codex for the Sceptical Principal Architect and security review, Gemini for review diversity, and DeepSeek Harness or Aider for selected implementation tasks.

[`config/team.config.md`](config/team.config.md) is the entire LLM coupling: one line per role giving the shell command that runs it. The launcher composes each agent's startup prompt into a file and substitutes its path for `{prompt_file}`:

```
TEAM_LEAD_CMD="claude -p \"$(cat '{prompt_file}')\" --permission-mode acceptEdits"
PRINCIPAL_ARCHITECT_CMD="claude -p \"$(cat '{prompt_file}')\" --permission-mode acceptEdits"
SCEPTICAL_ARCHITECT_CMD="codex exec --approve-for-me \"$(cat '{prompt_file}')\""
BACKEND_CMD="codex exec --approve-for-me \"$(cat '{prompt_file}')\""
REVIEWER_CMD="agy --model gemini-4-hydrogen-medium {prompt_file}"
TEAM_DEFAULT_CMD="claude -p \"$(cat '{prompt_file}')\" --permission-mode acceptEdits"
```

Command templates for common CLIs:

| LLM / CLI | Command template |
|---|---|
| Claude Code | `claude -p "$(cat '{prompt_file}')" --permission-mode acceptEdits` |
| Codex CLI | `codex exec --approve-for-me "$(cat '{prompt_file}')"` |
| Gemini via Antigravity | `agy --model gemini-4-hydrogen-medium {prompt_file}` |
| Legacy Gemini CLI | `gemini --yolo "$(cat '{prompt_file}')"` |
| DeepSeek Harness | `dsh --profile headless "$(cat '{prompt_file}')"` |
| Any file-reading CLI | `yourcli --prompt-file {prompt_file}` |

Command resolution per role: an explicit `<ROLE>_CMD` value is used; `<ROLE>_CMD=null` disables the role; an absent key falls back to `TEAM_DEFAULT_CMD`. That fallback is why the many specialist preset roles need no per-role keys — set `TEAM_DEFAULT_CMD` once and override only the roles you want on a different model. The three core review-board roles are the exception: a launch fails before any agent starts if one of their commands is `null` or unresolved.

Server operators can keep role commands and `AGENT_ENV_ALLOWLIST` in a
protected external team config via `STARTUP_FACTORY_TEAM_CONFIG`. See the
[configuration selection rules](reference/automation.md#team-config-selection).

> ⚠️ **Safety:** these templates use unattended execution modes (`acceptEdits`, `--approve-for-me`, `--yolo`). Codex keeps its workspace-write sandbox and routes approval requests through automatic review. Workers may commit untrusted checkpoints only to task branches; only the integrator writes the feature branch. Every implementer is isolated in its own git worktree — but still run teams on a branch you can throw away, and review the tracker before merging to your main branch.

The contract is intentionally thin: provide the prompt, let the agent read and edit files within its assigned boundary, capture the result, and trust the exit status. Adding another compatible CLI should not require rewriting the orchestration core.

#### Gemini Swarm and Orchestrator

Startup Factory runs Google's native `/swarm` headlessly for each assignment
configured with an `agy` role command. Antigravity coordinates the workers
inside that assignment. Startup Factory owns task claims, worktrees,
independent review, and integration.
[Google's Swarm guide](https://antigravity.google/docs/swarm)

Install Antigravity CLI 1.5.21 or later. Run it on the native host or through
Startup Factory's protected runner. Enrolled Docker Sandboxes currently
support OpenAI through their scoped model credential broker.
[Antigravity CLI setup](https://antigravity.google/docs/getting-started?tab=cli)

For pinned server installs, select a specific `agy` release at or above the
required version, download the archive for your OS and architecture from its
**Assets**, and verify the archive against the `sha256` shown for that asset
before extraction. For example, the 1.5.27 assets include a Linux x64 archive
and its digest. Confirm the installed version with `agy --version` and use the
verified binary path in your role command. Set `AGY_CLI_DISABLE_AUTO_UPDATE=true`
in the service environment and add that name to `AGENT_ENV_ALLOWLIST` so the
pin survives unattended launches. Legacy Gemini CLI remains an option for
installations with compatible Gemini Code Assist access. [Antigravity CLI releases](https://github.com/google-antigravity/antigravity-cli/releases) ·
[1.5.27 archives and SHA-256 digests](https://github.com/google-antigravity/antigravity-cli/releases/expanded_assets/1.5.27) ·
[Antigravity CLI updater settings](https://antigravity.google/docs/cli/troubleshooting/#resolve-self-updater-locks-and-failures) ·
[Gemini CLI access and releases](https://github.com/google-gemini/gemini-cli)

Open the team config selected for this installation. When replacing a legacy
`gemini` command, keep its role key, such as `REVIEWER_CMD`, and change the
value. For the `full-stack`
implementer, set this key:

```text
SENIOR_FULL_STACK_ENGINEER_CMD="agy --model gemini-4-hydrogen-medium {prompt_file}"
```

For the same role with Orchestrator (Neon), use this line instead. It pairs
a Gemini 4 Neon planner with a Gemini 4 Hydrogen executor by default.
Run `agy models` to see which model IDs your account offers.
[Google's model guide](https://antigravity.google/docs/models)

```text
SENIOR_FULL_STACK_ENGINEER_CMD="agy --model gemini-pro-orchestrator-neon {prompt_file}"
```

From your project root, run the following, using the path for your installation:

```bash
sf_skill=.claude/skills/startup-factory  # For Codex, use .agents/skills/startup-factory
bash "$sf_skill/bin/setup-machine.sh" --skip-doctor
bash "$sf_skill/bin/launch-team.sh" login agy
bash "$sf_skill/bin/launch-team.sh" doctor full-stack
```

In the Antigravity sign-in flow, choose your Google account. This uses cached
Antigravity credentials in the dedicated agent environment and requires no API
key. On macOS, add `--share-macos-keychain` to the login command if Antigravity
needs access to your login keychain. Configure scoped CLI permissions for the
role's tools. Doctor uses a non-mutating prompt to verify the selected model and
credentials. [Google's headless CLI guide](https://antigravity.google/docs/cli/headless/)

### Requirements and specification planning

Choose `PLANNING_PROVIDER=auto|native|superpowers|egm` in
[`config/planning.config.md`](config/planning.config.md). The default `auto`
preserves the existing behavior: enabled Superpowers intake for Claude Code,
native Factory planning for other runtimes. Explicit selection overrides the
legacy `USE_SUPERPOWERS` flag and fails visibly if its prerequisites are missing.

EGM can help shape a brief, draft a specification and plan, and challenge them
with fresh document-comprehension and implementation-readiness reviewers. To opt
in, obtain a reviewed complete checkout of
[`google/elephant-goldfish-model`](https://github.com/google/elephant-goldfish-model)
outside the project, then set these keys in the existing planning config:

```text
PLANNING_PROVIDER=egm
EGM_PLUGIN_ROOT=/absolute/tools/egm
EGM_SPEC_ROOT=docs/egm/specs
EGM_PLAN_ROOT=docs/egm/plans
```

From a source checkout, check the prerequisites and bind the final committed
planning inputs with:

```bash
python3 bin/planning.py preflight --runtime codex
bash bin/launch-team.sh planning-handoff full-stack \
  docs/egm/specs/export.md docs/egm/plans/export.md brainstormed codex
```

For an installed skill, use its `bin/` path. Pass `deepseek-harness`, `claude`, or
`other` for those planning sessions. This is a portable Factory adaptation using
EGM's complete canonical bundle and the host's actual fresh-agent tools;
DeepSeek Harness is not claimed as an upstream native EGM plugin integration.
Local preflight does not prove a live model workflow or reviewer isolation.

The [planning guide](reference/planning.md) covers provider selection, supplied
specifications, native handoffs, and compatibility. The
[EGM guide](reference/egm-planning.md) supplies setup and the compact review
workflow; the [Superpowers guide](reference/superpowers-planning.md) preserves the
Claude integration. Startup Factory retains task shaping, authenticated design
and review gates, execution, worktrees, dispatch, integration, and release.

### Project-management tools

| Tracker | Best for | Adapter |
|---|---|---|
| **Markdown** | Local evaluation, offline work, and zero-account setup | [`adapters/Markdown.md`](adapters/Markdown.md) |
| **Linear** | Product-led startup and scale-up teams | [`adapters/Linear.md`](adapters/Linear.md) |
| **Jira** | Established engineering and enterprise workflows | [`adapters/Jira.md`](adapters/Jira.md) |
| **GitHub Issues** | Teams that keep planning close to the repository | [`adapters/GitHubIssues.md`](adapters/GitHubIssues.md) |
| **GitLab Issues** | Teams that track work on GitLab.com or GitLab Self-Managed | [`adapters/GitLabIssues.md`](adapters/GitLabIssues.md) |
| **Your own tool** | Internal systems or another project-management platform | [`adapters/_TEMPLATE.md`](adapters/_TEMPLATE.md) |

The workflow speaks one generic vocabulary — `[feature]`, `[task]`, `[subtask]`, and configured statuses — while each adapter translates it into the selected tool.

Store hosted tracker credentials in the service environment. The tracker access
guide covers adapter scopes, server config permissions, and versioned JSON
snapshots. [Tracker access guide](reference/tracker-access.md)

Validated integration packs provide a guided `validate → preview → apply → doctor`
path for the shipped trackers, exact-commit GitHub Actions evidence, and inactive
Docker Compose or Kubernetes deployment boundaries. Packs are data-only, plans
are digest-bound, and doctor checks names/presence without reading credential
values or authenticating a provider. See
[`extensions/integration-packs/README.md`](extensions/integration-packs/README.md).

### Engineering stack

Startup Factory is language-, framework-, cloud-, and CI-provider-agnostic. Your repository defines the real build, test, lint, format, deployment, rollback, and verification commands.

## Choose how much autonomy you want

Start small and add authority only when the environment is ready.

| Mode | What runs | Best use |
|---|---|---|
| **Solo** | One installed agent follows the lifecycle; self-review is labelled as self-review and cannot impersonate independent approval | Learning the workflow and shipping small features |
| **Team** | Specialist agents work through separate roles, packages, worktrees, and mandatory review gates | Normal multi-agent delivery after protected runtime setup |
| **Autonomous** | A deterministic supervisor scans the board, restores in-flight state, and launches only eligible bounded work | Carefully controlled unattended queues |
| **Release** | A separate executor applies an exact, approved production plan and verifies the target | Governed production delivery |

`init --apply` configures the safe `solo` and `team` starting modes; the full flag list is in [Safe updates](#safe-updates). Autonomous board processing and production release are intentionally off by default and require external configuration, identities, sandboxes, hooks, and readiness checks. Read [Safety is part of the architecture](#safety-is-part-of-the-architecture) before turning either on.

Team initialization alone does not grant authenticated publication authority.
That requires a separately provisioned isolation backend (a protected runner or
enrolled Docker Sandboxes deployment), broker-only tracker writes, lifecycle
authority, and successful doctor probes documented in
the [governed delivery benchmark path](reference/quickstart.md). Without that
boundary, team processes are manually supervised and cannot publish governed
review, integration, or release evidence.

## Safety is part of the architecture

Autonomous agents are useful only when their authority is bounded.

Startup Factory provides:

- A code-owned **DENY / REQUIRE HUMAN APPROVAL / ALLOW** policy contract.
- Exact package, commit, artifact, environment, expiry, and approval binding.
- Independent roles that cannot approve work outside their authority.
- Serialized integration and verified status transitions.
- Durable denial, blocker, attempt, and delivery records.
- Automation and production delivery that remain disabled until explicitly configured.
- A credential-separated release executor. Ordinary coding agents do not receive production credentials.
- Fail-closed behavior when evidence is missing, stale, malformed, or inconsistent.

Startup Factory is not an operating-system sandbox. Run agents with real filesystem, process, network, and identity isolation appropriate to your environment. Repository-level policy is an additional boundary, not a replacement for host security.

**Optional Docker Sandboxes isolation is disabled by default** to avoid VM startup
overhead, repeated setup, and extra resource costs. Enable it in the
[Agent sandbox isolation configuration](config/team.config.md#agent-sandbox-isolation-optional)
by selecting `docker-sandboxes`, setting `AGENT_SANDBOX_ENFORCED=true`, and supplying
an enrolled deployment and Linux agent command. Each agent job gets a fresh VM;
see the [setup and qualification guide](reference/docker-sandboxes-deployment.md).

Read the full contracts before enabling unattended or production operation:

- [`reference/guardrails.md`](reference/guardrails.md)
- [`reference/automation.md`](reference/automation.md)
- [`reference/deployment.md`](reference/deployment.md)
- [`reference/orchestration.md`](reference/orchestration.md)

## What's new in 0.6.2

Mistral Vibe is available as an installation target and discovered CLI, with
dedicated-home setup and authentication diagnostics. Run hosted or self-hosted
Mistral and served Gemma 4 aliases through existing role and task-profile commands.
See the [configuration and qualification guide](reference/mistral-gemma.md).

## What's new in 0.6.1

Suppose a customer receives two invoice notifications. A second report arrives
while the team is reviewing a fix. Version 0.6.1 keeps that review moving,
checks the regression test's failure and success signals, and helps
the team investigate if duplicates return after release.

### Blind evaluations cover 41 decisions across 30 roles

The [v2 suite](evals/README.md) adds four scenarios to the original 37.
Two ask a backend engineer when to send a private diagnostic summary and
when to stop because a tracker comment changed the recipient. The other
two check whether security and architecture reviewers approve work when
all required evidence is present.

The grader now rejects unlisted actions and evidence, even when the answer
also includes the right decision. By default it checks the input fingerprint
against the installed role briefs, vocabulary and instructions. You can
still [replay v1 trials](evals/README.md#recorded-trials) with their original rubric.

For a manual trial, run the following from the checkout or installed skill.

```sh
umask 077
work=$(mktemp -d)
python3 bin/run_agent_evals.py --emit-packets --key-out "$work/key.json" > "$work/packets.json"
```

Give each candidate only its individual packet. The v2 export now uses
opaque IDs. Keep `key.json` private to map answers back to the original cases.
The [automatic runner](evals/README.md#run-a-new-trial) handles this mapping for you.

### New reports no longer displace active work

When two reports share a `triage-key`, [triage](reference/delivery-loop.md#triage-before-launch)
keeps work in progress or review ahead of queued duplicates. If the only
match is a completed task, the report gets `needs-clarification` and the
earlier task's ID so someone can check for recurrence. Tasks with malformed
metadata are deferred individually. If an active task's resource claims
are unreadable, parallel starts wait until those claims are clear.

### Regression proof rejects conflicting test results

A traceback can echo an assertion containing “duplicate notification” even
when setup failed before the assertion ran. The [collector](reference/review-proof.md)
ignores echoed test source and rejects logs containing both outcome markers.
Choose distinct single-line failure and success phrases that do not contain
each other. Both the runner and broker now verify the exact commit objects
and their ancestry. Fetch both commits and the history connecting them.
Reviewers should still inspect the logs to confirm the intended assertion failed.

### Interrupted outcome checks resume safely

The [supervisor](reference/delivery-loop.md#schedule-post-release-measurements)
checks saved results against the release goal and rechecks holds and release
authority between tracker updates. On Markdown boards, a retry pauses if
someone has retitled the investigation, so the team can reconcile the
existing task without creating a duplicate.

By default only the latest completed reporting window is eligible. If your
monitor can miss a poll, set `"allowPreviousWindow": true` on a new goal
before the first observation. This lets the supervisor process the immediately
preceding window once, provided the reading was recorded on time and is still
available. Leave goals with existing receipts unchanged.

See [Safe updates](#safe-updates) to preview, apply and verify the upgrade.

## What's new in 0.6.0

| Capability | How to use it |
| --- | --- |
| [Agent evaluations](evals/README.md) | Replay the [original 37 scenarios](evals/examples/v1/agents.json) across 30 roles, or run a candidate against blind inputs. |
| [Intake triage](reference/delivery-loop.md#triage-before-launch) | Run `python3 bin/triage.py tasks.json` on a feature export to explain which tasks can proceed. |
| [Regression and preview evidence](reference/review-proof.md) | Collect failure and success evidence against exact commits, plus a named preview check when requested. |
| [Task services](reference/task-services.md) | Give an isolated job a named private operation while its host retains the credential. Requires a compatible relay. |
| [Outcome checks](reference/delivery-loop.md#schedule-post-release-measurements) | Define a baseline, target and window in protected automation settings. Supply observations from your monitor. |

**Before upgrading**, finish any already-integrated defects or preview
changes awaiting release with the previous pinned version. Keep those
approvals and receipts intact. For open defects, confirm the problem and
record `triage-reproduction: reproduced`. Refresh in-flight reviews with
the collector's proof. One-pass Docker jobs can ask the host to attach
proof after import. Automation, release and external services remain opt-in.

## What's new in 0.5.5

This documentation release adds release notes for GitLab Issues support, which
shipped in 0.5.4. Startup Factory posts agent progress, review findings, and
completion updates as issue notes on GitLab.com and GitLab Self-Managed. It
updates managed progress in place and tracks delivery against project milestones.
[Set up the GitLab Issues adapter](adapters/GitLabIssues.md).

## What's new in 0.5.1

- **Faster orchestration:** Launcher, dispatcher and outbox commands start far
  fewer helper processes. An idle `dispatch.sh --once` pass drops from about
  11 s to about 7.5 s, and `launch-team.sh doctor` from about 4.5 s to 1.2 s.
- **Tracker outages:** When a tracker export fails during `dispatch.sh --watch`,
  the pass now stops and the cached export is not reused on the next pass.
- **macOS Bash 3.2:** `finalize-integrations.sh` recovery validation works when
  the Docker sandbox backend is off.

## What's new in 0.5.0

- **Gemini Swarm:** Antigravity runs native `/swarm` for Gemini assignments.
  Choose a Gemini model or an Orchestrator model that pairs a planner with a
  faster executor.
- **Dedicated Antigravity sign-in:** Machine setup resolves `agy` and
  `launch-team.sh login agy` authenticates in the dedicated agent environment.
  [Gemini setup and migration](#gemini-swarm-and-orchestrator)

## What's new in 0.4.0

This release adds optional EGM-assisted requirements and specification planning
for Codex, Claude Code, DeepSeek Harness, and compatible file-reading agents.
Choose `PLANNING_PROVIDER=egm` and configure a complete external EGM bundle;
the default `auto` keeps existing planning behavior.

The shared planning handoff binds committed specifications and plans to their
provider and source revision, including the EGM resource digest. Native planning
can use the same handoff, and existing Superpowers handoffs remain compatible.
Startup Factory continues to own task execution, authenticated reviews,
integration, and release. See the [EGM setup guide](reference/egm-planning.md).

Local validation covers resource checks, handoffs, and composed instructions;
live model execution and reviewer isolation must be qualified for each host.

## What's new in 0.2.3

- **Faster CI feedback:** the full runtime suite runs in six isolated jobs,
  with per-test timings and an aggregate required check. Version validation
  runs before the runtime tests so release mistakes fail early.
- **Less repeated work:** dispatcher cache checks use a quiet fixture, and
  launcher environment validation reads the tracker-writer policy once per
  validation instead of once per environment variable.

## What's new in 0.2.2

- **Repeatable machine setup:** `bin/setup-machine.sh` provisions private CLI
  state and lifecycle directories, creates the Markdown tracker directory, and
  resolves installed CLI and Node paths without editing every role by hand.
- **Clearer authentication:** `launch-team.sh login claude|codex` signs in
  inside the dedicated agent home. macOS keychain sharing requires an explicit
  opt-in and preserves the original credential store.
- **Earlier, clearer diagnosis:** versioned Homebrew Python is discovered
  automatically. `launch-team.sh doctor` accepts no arguments, explains sandbox
  login failures, and saves timestamped diagnostic results. See the
  [new-machine setup guide](reference/machine-setup.md).
- **Clearer quick start:** [Quick start](#quick-start-local-markdown-no-tracker-account)
  now defaults to Claude Code, shows the Codex variant side by side, verifies
  the installation, and includes a copy-paste prompt that lets Claude Code run
  the install for you.
- **No personal paths in the package:** a maintainer's machine path was removed
  from the shipped documentation, and a packaging test now fails if any tracked
  file contains a non-placeholder `/Users/<name>`, `/home/<name>`, or
  `C:\Users\<name>` path.

## What's new in 0.2.1

Delivery experience highlighted three gaps between a passing test suite and a
verified outcome:

- **Isolated harness reviews:** `compose-review` now creates a fresh detached
  worktree at the package's exact commit, with unique prompt and verdict paths.
  Repeated or concurrent compositions never reuse another reviewer's tree.
- **Target-environment evidence:** a strict offline
  [live-probe transcript validator](extensions/evidence-providers/live-probe/README.md)
  checks commit, deployment, acceptance ids, preconditions, locale/variant
  coverage, and transcript digests against independent expectations. It collects
  no live data and grants no workflow authority. Pre-review live verification,
  captured model-output fixtures, and real-model traces are now explicit
  [review-protocol requirements](reference/orchestration.md#target-environment-acceptance);
  their admission is not yet enforced by the broker.
- **Reusable environment context:** task packets snapshot the canonical
  project's optional `.startup-factory-caveats.md`, bounded to 16 KiB and marked
  as untrusted data. Unsafe files or potential credentials fail visibly.

The role briefs also define review budgets in rounds, a default 45-minute
operator-measured review limit, sibling-path checks, recorded batch bases, and
environment-drift checks. Timeouts and advisory harness reviews never replace
mandatory approvals, required CI, or protected release verification.

## What's new in 0.2.0

This release candidate introduces three improvements:

- **Risk-based delivery:** `micro` covers small, declared documentation changes;
  `standard` covers ordinary code and tests; `high-risk` covers unknown scope,
  security, control-plane, and release work. A requested profile cannot lower
  inferred risk; the exact committed diff is checked again before review and
  can add gates. High-risk work uses a strong-model floor, exclusive
  implementation, and QA and Security gates. The core review board, exact
  package evidence, immutable deny rules, integration authority, and production
  authority do not change. Common fused auth, role, and key/token-rotation
  filenames are treated as high risk. See
  [`reference/delivery-profiles.md`](reference/delivery-profiles.md).
- **Guided integration packs:** `validate → preview → apply → doctor` covers the
  shipped Markdown, GitHub Issues, Jira, and Linear trackers, plus inactive
  boundary descriptors for GitHub Actions exact-commit verification, Docker
  Compose, and Kubernetes. Packs are validated data, saved plans bind their
  source and target, and credentials stay outside repository config. Malformed
  pack JSON fails validation; apply never executes commands or activates CI or
  deployment.
  Doctor reports local setup without authenticating a provider. See
  [`extensions/integration-packs/README.md`](extensions/integration-packs/README.md).
- **Objective beta readiness:** [`SECURITY.md`](SECURITY.md) defines disclosure;
  a shorter [quickstart](reference/quickstart.md),
  [compatibility boundaries](reference/compatibility.md), a reproducible
  walkthrough, and [benchmark and usage methodology](reference/benchmarks.md)
  make evaluation repeatable. Native Windows is unsupported and WSL remains
  experimental and untested. The exact-release-set checker reports **not ready**
  until fresh protected validation, package, review, disclosure, compatibility,
  walkthrough, benchmark, and usage evidence is supplied. The under-15-minute
  delivery target is not yet a measured result.

Release is manual and fail-closed: merging to `main` does not publish. The
workflow binds the exact current-main and protected evidence-branch commits,
serializes release runs, and checks live `release` and `pypi` environments for
required reviewers, self-review prevention, and disabled administrator bypass.
The separate PyPI approval and exact bundle, wheel, and sdist checks remain
mandatory. These safeguards do not themselves authorize a production release.

**0.1.x upgrade action:** project configuration is preserved during updates.
Before restarting autonomous or release services, update the protected
installed `config/team.config.md`: set `BROKER_LIFECYCLE_ROOT` to the exact
canonical external lifecycle path and, for `protected-runner` with
`AGENT_SANDBOX_ENFORCED=true`,
replace a missing, null, or legacy operator-owned `AGENT_SANDBOX_RUNNER` with a
canonical external executable whose file and complete ancestor chain are
root-owned and not writable by the executor, group, or world. The scheduler's
`STARTUP_FACTORY_LIFECYCLE_STATE_ROOT` may only repeat that value; it no longer
substitutes for a null or missing config assignment. Follow the bounded
[migration procedure](reference/deployment.md#required-01x-lifecycle-authority-migration).

## What's new in 0.1.23

Updating an installation could quietly undo work, in three different ways.

A local edit to a shipped file was replaced without a word. The updater already
records the hash of every file it installs, but only consulted it when deciding
whether a *retired* file was safe to delete — never for files the incoming
version overwrites. It now names them: `WARNING: 2 upstream file(s) were
modified locally since they were installed`, in both the dry run and the applied
update, so a local fix is either re-applied deliberately or upstreamed.

`update` also had no notion of version order and would write an older bundle over
a newer installation. A published index is not always ahead of what is installed
— a release can be mid-flight, or half-published when post-publish verification
fails — so `@latest` legitimately resolves to the previous version, and
installing it reverted whatever the newer one fixed. Downgrades are now refused
unless `--allow-downgrade` says otherwise.

Finally, `bin/update-installed-skill.sh` already refuses release-managed
installations because it cannot carry their bundle provenance, but the mirror
image was open: the release CLI would convert a source-managed installation
without comment, which is how the previous two problems combined into a silent
revert. `update` now refuses it and names the updater that preserves source
provenance.

## What's new in 0.1.22

Two defects could stop a board permanently, and the contract behind one of them
was documented nowhere.

A published artifact carries a `delivery-id:` trailer appended after the role
signature, so resolving the signing role from the end of the body returned the
delivery id instead of a role. Every gate then looked foreign to the planner: on
a [task] with a declared supporting review gate the core-approval branch was
never entered, the merge queue was unreachable, and the same reviewer was
relaunched every pass while the board reported itself idle. Signature resolution
now skips that trailer.

The integration authorizer also accepted only a `Files:` line split on commas,
while reviewers publish the same evidence under prose labels. Both authorizer
sites now share one fail-closed parser: it accepts the prose labels and a single
consistent comma, middot, or bullet separator, while rejecting duplicate
declarations or paths, mixed separators, empty declarations, and unquoted
whitespace-only lists. Set-equality against the reviewed Git diff is unchanged.
That contract is now specified in
[`reference/orchestration.md`](reference/orchestration.md) and in every role brief
that publishes a file list, and a set mismatch names which paths differ in each
direction.

## What's new in 0.1.21

This release documents what the README rewrite would otherwise have dropped.
Troubleshooting and tracker access were reachable only from the old README, so
replacing it would have removed them from the project entirely. They now live in
[`reference/troubleshooting.md`](reference/troubleshooting.md) and
[`reference/tracker-access.md`](reference/tracker-access.md), and the README
links to both.

## What's new in 0.1.20

This release makes an idle dispatch pass affordable and a stalled board visible,
and stops a relaunch destroying verdicts the previous boot had enqueued.

A pass now asks the adapter for a cheap change token and reuses the cached
[feature] export when nothing moved, so an idle pass costs a couple of requests
instead of hundreds — a watch loop at the default cadence could otherwise
exhaust an hourly hosted-tracker budget with no work having changed. Reuse is
bounded on every side: a full export runs at least every
`EXPORT_MAX_REUSE_SECONDS`, the token is recorded only after a successful
export, and an adapter that cannot promise the token moves whenever the export
would simply omits it.

`launch-team.sh health` adds a board-level line per team, because every role
reaching `exited` is the normal end of a pass and per-role output cannot
separate a board that finished from one nobody is driving.

Workers no longer receive an outbox signing secret. For sandbox-enforced launches,
the launcher keeps each secret in a generation-bound publication supervisor and
gives the worker only a non-secret Unix-socket locator; unenforced/manual launches
receive no authenticated publication transport. Task relaunches share one logical task lane and
gate relaunches one role lane, so a successor immediately fences its predecessor
from signing anything new. Signing also creates a protected, durable receipt for
that exact entry and body under the same authority lock used by mint, revoke,
holds, and tracker effects. This lets a final package already admitted before a
normal worker exit drain safely after the supervisor's exact-id revocation,
without letting a stale generation publish a different package.

## What's new in 0.1.19

This release rewrites the README as a landing page. It leads with what Startup
Factory is, who it is for, and a short local quick start, then hands off to
[`SKILL.md`](SKILL.md) and [`reference/`](reference/) for operational detail.

Navigation is new: a table of contents, section anchors, and cross-links between
related sections. The role-to-command mapping from
[`config/team.config.md`](config/team.config.md) is documented alongside the
unattended-execution safety note, and `### Safe updates` keeps the update,
verify, and preserved-configuration contract in the README.

No runtime, adapter, or packaging behavior changes in this release.

## What's new in 0.1.18

This release fixes the public installation check that gates a release. The step
retries while a freshly published version propagates, but the version comparison
ran inside the `if` body, so the first not-yet-propagated answer aborted the step
instead of retrying — and because the GitHub release job depends on that check,
a transient lag could leave a version published to PyPI while the tag and GitHub
release were skipped entirely.

The comparison is now part of the retry condition, so propagation lag is retried
as intended while a genuinely wrong published version still fails the release
after the retry budget is exhausted.

## What's new in 0.1.17

This release keeps an exhaustive tracker read inside a hosted tracker's request
budget, so a dispatch pass can complete on a `[feature]` with hundreds of
`[task]` items.

Previously the Linear project export hydrated comments, labels, and relations
with one request per connection per issue, and the Jira export and board scan
read comments once per `[task]`. On a large `[feature]`, a single pass could
exceed an hourly request budget before finishing, so it never persisted its
projection and the next pass repeated the same work. Both adapters now hydrate
from the paginated read they already perform, and any connection reporting a
further page still falls back to the exhaustive per-item read — a truncated or
malformed response is never treated as complete.

Two projection defects are fixed alongside it. Managed `[feature]` projections
are now tracker comments rather than project fields, because a short description
is length-capped and a content document is reformatted by the tracker, so
neither could hold a projection verifiable as stored; a block left in either
field by an earlier version is retired on the next upsert. The `[task]`
projection also no longer back-fills completed history it never tracked, and it
skips archived items instead of failing the pass that encounters one.

## What's new in 0.1.16

This release adds project-scoped agent health monitoring. Teams can use
`launch-team.sh health [--json] [--watch]` to see typed agent status across the
current Git project, including linked worktrees, without exposing agents from
other projects. Fresh, self-reported implementation percentages are shown when
available; otherwise the view reports trusted elapsed time.

Watch mode observes immediately and then every five minutes without waking an
LLM. For unattended operation, `pm-agent.py --healthcheck` atomically publishes
the same presentation-only snapshot, while its health clock remains independent
of portfolio scanning. Health data never controls lifecycle, scheduling,
reviews, integration, or releases.

## Documentation

| Start here | What it covers |
|---|---|
| [`reference/quickstart.md`](reference/quickstart.md) | External-runner prerequisites and the unproven benchmark path for a governed, non-production team delivery |
| [`SKILL.md`](SKILL.md) | The operational front door and supported user requests |
| [`reference/lifecycle.md`](reference/lifecycle.md) | Planning, starting, reviewing, finalizing, blocking, automation, and release scenarios |
| [`reference/planning.md`](reference/planning.md) | Native, Superpowers, and EGM intake, committed planning handoffs, and compatibility |
| [`reference/egm-planning.md`](reference/egm-planning.md) | Complete EGM bundle setup, portable requirements/specification flow, and fresh reviewer limits |
| [`reference/orchestration.md`](reference/orchestration.md) | Task packets, worktrees, mailboxes, dispatch, gates, attempts, and integration |
| [`reference/delivery-profiles.md`](reference/delivery-profiles.md) | Monotonic micro, standard, and high-risk routing and invariant authority boundaries |
| [`extensions/integration-packs/README.md`](extensions/integration-packs/README.md) | Pack schema, two-root setup model, preview/apply/doctor flow, and extension contract |
| [`teams/README.md`](teams/README.md) | Team presets, roles, launch modes, and extension rules |
| [`reference/vocabulary.md`](reference/vocabulary.md) | Tool-neutral entities, statuses, mappings, and naming rules |
| [`reference/automation.md`](reference/automation.md) | Deterministic board monitoring and bounded task dispatch |
| [`reference/guardrails.md`](reference/guardrails.md) | Denied actions, exact human approvals, and allowed operations |
| [`reference/docker-sandboxes.md`](reference/docker-sandboxes.md) | Per-agent Docker execution, external broker isolation, and live qualification gates |
| [`reference/docker-sandboxes-deployment.md`](reference/docker-sandboxes-deployment.md) | Dedicated account, protected installation, independent watchdog, and enrollment |
| [`reference/deployment.md`](reference/deployment.md) | Provider-neutral, recoverable production delivery |
| [`reference/evidence-providers.md`](reference/evidence-providers.md) | Commit-bound external evidence and provider contracts |
| [`reference/compatibility.md`](reference/compatibility.md) | Tested, declared, untested, and unsupported platform/runtime positions |
| [`reference/governed-delivery-example.md`](reference/governed-delivery-example.md) | Reproducible first-delivery and exact package-build walkthrough |
| [`reference/benchmarks.md`](reference/benchmarks.md) | Honest latency, usage, and cost measurement methodology |
| [`reference/beta-readiness.md`](reference/beta-readiness.md) | Objective beta criteria and exact evidence schema |
| [`SECURITY.md`](SECURITY.md) | Private vulnerability reporting and coordinated disclosure process |
| [`reference/tracker-access.md`](reference/tracker-access.md) | Wiring a tracker: access mechanisms, scopes, and credential env vars |
| [`reference/troubleshooting.md`](reference/troubleshooting.md) | Symptoms an operator hits, and what each fail-closed stop means |
| [`config/`](config/) | Tracker, planning, team, automation, guardrail, and deployment configuration |
| [`adapters/`](adapters/) | Shipped project-management adapters and the custom adapter template |
| [GitHub Releases](https://github.com/alexrolls/startup-factory/releases) | Version history and release notes |

Choose optional [Superpowers](reference/superpowers-planning.md) or
[EGM-assisted](reference/egm-planning.md) planning through the shared
[planning provider contract](reference/planning.md). Startup Factory owns task
execution, worktrees, dispatch, mandatory review, integration, and release.

## Project status

Startup Factory is early-stage open-source software under active development. Start with Markdown and `solo` or `team` mode. Pin a reviewed package version in controlled environments and upgrade through [Safe updates](#safe-updates). Native Windows is unsupported and WSL is currently untested; see the [compatibility matrix](reference/compatibility.md). Do not enable autonomous or production operation until the documented readiness checks pass.

The framework is deliberately explicit. It would rather stop visibly than invent state, skip a gate, or pretend that work shipped.

## Contributing

Startup Factory is designed to be extended:

- Add a project-management adapter.
- Add a coding-agent runtime.
- Add a specialist role or team preset.
- Improve a lifecycle, security, or release control.
- Share a reproducible delivery case study.

Issues and pull requests are welcome. Please keep changes compatible with the tool-neutral workflow and the fail-closed authority model.

## License

[MIT](LICENSE). Use it, fork it, improve it, and make it yours.

Built for builders who want AI speed without giving up engineering discipline.
