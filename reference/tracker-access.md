# Tracker access

Wiring one project-management tool to Startup Factory. The workflow itself is
tool-neutral — no prompt or role brief names a tracker — so this is the only
place a project declares which board it uses and how to reach it.

Pick one tracker in [`config/project-management.config.md`](../config/project-management.config.md):

```
PRODUCT_MANAGEMENT_TOOL=Markdown      # or Linear, Jira, GitHubIssues, GitLabIssues
```

Then wire its access (skip entirely for `Markdown`):

| Tracker | Access options | What to set |
|---|---|---|
| **Markdown** | none — local files | `MARKDOWN_ROOT` (default `.workspace/task-manager`) |
| **Linear** | MCP **or** REST API key | `LINEAR_ACCESS=mcp\|rest`; for `rest`, export `LINEAR_API_KEY` |
| **Jira** | MCP **or** REST API token | `JIRA_ACCESS=mcp\|rest`, exact `JIRA_PROJECT_KEY` and child `JIRA_TASK_ISSUE_TYPE`; for `rest`, export `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN` |
| **GitHub Issues** | `gh` CLI **or** GitHub MCP | `GITHUB_REPO` (explicitly required for automation; interactive use may infer from git remote), `GITHUB_USE_MCP` |
| **GitLab Issues** | REST access token | `GITLAB_PROJECT` (project ID or full namespace/path), optional `GITLAB_BASE_URL` for Self-Managed, and `GITLAB_TOKEN` in the environment. [Setup](../adapters/GitLabIssues.md) |

The **REST/API-key** paths mean harnesses without an MCP client (Codex, Aider,
plain scripts) are first-class. Each [`adapters/<Tool>.md`](../adapters/) has an *Access
mechanisms* section with the exact setup (MCP, REST/`curl`, `gh`, or local-file
instructions as appropriate).

## Server config access

Run the reader as the service account that invokes `tracker-ops.sh`. The
service needs read access to the selected config files and search permission
on every parent directory. Each external policy file and its parent chain
must be root- or executor-owned and protected against group and world writes.

| File | Readers | Example mode |
|---|---|---|
| `project-management.config.md` and the selected status profile | Tracker clients, including the board service, and the automation executor | `0640` owned by `root` with a dedicated reader group, or `0644` for non-secret settings readable by all local users |
| `automation.config.json` | Automation executor and any tracker client using that policy for label filtering | `0600` if only the file owner reads it, or `0640` with a dedicated reader group |
| External `team.config.md` | Dispatcher, launcher, and protected team helpers | `0600` owned by their account by default. Use `0640` with a dedicated reader group when several service identities must read it |
| Tracker credential source | The service manager or account authorized to call the tracker | Use the scheduler's secret facility or a separate `0600` environment file |

For example, `root:<board-reader-group>` ownership and mode `0640` let members
of that group read the project-management config, provided the parent paths
are traversable. The package ships the default project-management config with
mode `0644` and preserves the mode of an existing project config on update.
If the service uses an external file, set
`STARTUP_FACTORY_PM_CONFIG` to its canonical absolute path. Keep tracker keys
such as `LINEAR_API_KEY`, `JIRA_API_TOKEN`, and `GITLAB_TOKEN` in the service environment. Move
any credentials out of an existing config before changing its permissions.
Give a board poller its own read-only tracker credentials where the provider
supports them. GitHub Issues uses the `gh` credential available to the service.
Release credentials follow the separate [`credentialEnvFile` contract](deployment.md#protected-external-configuration).

## Machine-readable snapshots

| Command | Version 1 JSON fields |
|---|---|
| `tracker-ops.sh export <featureId> <outfile>` | `schemaVersion`, `adapter`, `featureId`, `exportedAt`, `tasks` |
| `tracker-ops.sh scan <outfile> [--status <Status>...]` | `schemaVersion`, `adapter`, `scannedAt`, `statuses`, `items`, `orphans` |
| `tracker-ops.sh comments <taskId> [outfile]` | `schemaVersion`, `adapter`, `taskId`, `comments` |

`scan -` and `comments` with an omitted output path or `-` write JSON to
standard output. Named snapshots use atomic regular-file replacement, which
preserves the existing owner, group, and access mode. Concurrent readers see
a complete old or new snapshot. Consumers upgrading from older builds may encounter an `export`
without `schemaVersion` during the rollout. All bundled scriptable adapters
support `comments`, which refuses tasks excluded by the configured ignored-label
policy. A custom adapter can opt in to the command or continue to
expose comments through feature export.

Comment records expose `id`, `body`, `author`, `createdAt`, `updatedAt`, and
`revision`. Remote adapters use the provider's author and sort by modification
time, then stable ID. Markdown uses `markdown-offset:N` for file order, with
`createdAt` as an advisory UTC posting time when an adapter marker is present.
Unmarked comments have a null `createdAt`, and Markdown sets `updatedAt` to
null. An attributable agent write carries `agent:<role>` as display metadata.
Approval and resume gates use their separate verified evidence.

## Snapshot latency

| Adapter | Feature export work | Single-task comments work |
|---|---|---|
| Markdown | Local file read and parse | Local file read and parse for the selected task |
| Linear | Project issue pages, with extra requests for overflowing comment, label, and dependency pages | Comment and label pages for one issue, plus scope checks if a team is configured |
| Jira | Project check and issue search pages, with extra requests for overflowing comment pages | Project and task lookup, with extra comment pages when the inline response is incomplete |
| GitHub Issues | Milestone and issue pages, plus comment and blocker lookups per issue | Issue lookup and paginated comments |
| GitLab Issues | Project milestone and issue pages, plus note and issue-link pages per issue | Issue lookup and paginated notes |

Remote requests and `gh` subprocesses default to a 60-second transport timeout.
Set `TRACKER_OPERATION_TIMEOUT_SECONDS` to an integer from 1 through 300 to
tune that bound. Full wall-clock time depends on file size, pagination, and
provider latency. The standalone CLI has no end-to-end deadline. Portfolio
automation uses `operationTimeoutSeconds` as an outer process-group deadline.
For a web integration, give the background poller its own wall-clock budget
and serve the newest complete snapshot from the cache.
