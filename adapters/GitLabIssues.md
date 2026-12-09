# GitLab Issues

Startup Factory uses the GitLab REST API v4 for GitLab.com and GitLab Self-Managed.
It posts agent updates to GitLab issues as notes and uses project milestones to
group related issues. [GitLab Issues API](https://docs.gitlab.com/api/issues/)

## MCP / CLI Setup

Set these values in the installed Startup Factory
[`project-management.config.md`](../config/project-management.config.md).

```text
PRODUCT_MANAGEMENT_TOOL=GitLabIssues
GITLAB_PROJECT=engineering/platform/checkout
GITLAB_BASE_URL=null
```

`GITLAB_PROJECT` accepts a numeric project ID or the full namespace and project
path as displayed in GitLab. Use the same project scope for interactive and
automated runs. For GitLab.com, the default instance URL is
`https://gitlab.com`. For Self-Managed, set `GITLAB_BASE_URL` to the HTTPS
instance URL, for example `https://gitlab.example.com` or
`https://gitlab.example.com/gitlab` for an installation under a subpath. The
adapter appends `/api/v4`. A configured URL takes precedence over the same
environment variable. When the instance uses an internal CA, trust that CA
through the local trust store or the service's `SSL_CERT_FILE`.

Supply a GitLab project or personal access token with `api` scope as
`GITLAB_TOKEN` in the operator or scheduler environment. The token's identity
needs permission to read and update the project's issues and milestones and
to create and update its issue notes. Use project access tokens where available.
With broker or lead tracker custody, keep the token out of the agent environment.
[GitLab project access tokens](https://docs.gitlab.com/user/project/settings/project_access_tokens/)

Create the mapped board labels in GitLab before using status transitions.
To select the adapter through the CLI, use the `tracker-gitlab-issues`
integration pack, then set the project and any instance override in the
installed config. [Integration pack workflow](../reference/quickstart.md#next-integrations)

## Terminology and IDs

| Generic term | GitLab | Identifier |
|---|---|---|
| `[feature]` | Project milestone | Project-local milestone IID, for example `3` |
| `[task]` | Issue in the configured project | Project-local issue IID, for example `142` for issue `#142` |
| `[subtask]` | Checklist item in the issue description | Markdown task list item |

Use the numeric IIDs in Startup Factory commands. GitLab's project milestone
API also uses a global milestone ID for individual API calls.
[GitLab project milestones API](https://docs.gitlab.com/api/milestones/)

## Status Mapping

Task statuses use the issue state and its `status:*` label. The default
mapping is defined under `GitLabIssues` in
[`statuses.config.json`](../config/statuses.config.json).
Upgrades preserve the installed status profile. If yours predates this
adapter, add the GitLab mappings from the current default to your selected
profile before switching trackers.

| Task status | `tool.GitLabIssues` value |
|---|---|
| `[Planned]` | `open + label status:todo` |
| `[Active]` | `open + label status:in-progress` |
| `[Review]` | `open + label status:in-review` |
| `[Blocked]` | `open + label status:blocked` |
| `[Ready to deploy]` | `closed + label status:ready-for-production` |

Open issues managed by Startup Factory need exactly one configured status
label. Replace the previous status label when changing status in GitLab.
`[Blocked]` exits through a human action in GitLab. Configure the external
human-only transition control required for unattended automation.
[Blocked transition rules](../reference/lifecycle.md)

| Feature status | `tool.GitLabIssues` value |
|---|---|
| `[Planned]` | `milestone open` |
| `[Active]` | `milestone open, >=1 task active (derived)` |
| `[Resolved]` | `milestone closed` |

For an open milestone, Startup Factory records explicit feature state in a
managed description block. If the milestone has no such block, the adapter
derives `[Active]` when a linked task has moved from `[Planned]`.

## Operations

Create a project milestone in GitLab for a new `[feature]`. Create issues in
the same project, assign them to that milestone and add `status:todo` to
create the feature's planned `[tasks]`. Use `is blocked by` issue links for
dependencies. GitLab filters those links by the token identity's permissions,
so grant read access to every issue used as an automation prerequisite. A
visible blocker in another project stays unresolved for automatic dispatch.
[GitLab issue links API](https://docs.gitlab.com/api/issue_links/)

Run the installed Startup Factory scripts from the managed repository with
its normal tracker configuration and credentials.

| Operation | Command or projection |
|---|---|
| Create a feature | GitLab UI or `POST /projects/:id/milestones` with `title` and `description`. Record the returned milestone IID. |
| Create a task | GitLab UI or `POST /projects/:id/issues` with `title`, `description`, `milestone_id` (the milestone's global ID), and `labels` set to `status:todo`. Record the returned issue IID. |
| Verify access to a milestone | `bin/tracker-ops.sh probe <featureId>` |
| Read a task and its feature board | `bin/tracker-ops.sh export <featureId> <outfile>` |
| Discover labeled tasks assigned to project milestones | `bin/tracker-ops.sh scan <outfile> --status Planned --status Blocked` |
| Read a task's note history | `bin/tracker-ops.sh comments <taskId>` |
| Add a Markdown issue note | `bin/tracker-ops.sh comment <taskId> <bodyfile>` |
| Deliver an update once by delivery ID | `bin/tracker-ops.sh comment-once <taskId> <deliveryId> <bodyfile>` |
| Edit an existing issue note | `bin/tracker-ops.sh update-comment <taskId> <noteId> <bodyfile>` |
| Update the managed task progress note | `bin/tracker-ops.sh upsert-progress <taskId> <bodyfile>` |
| Update the managed milestone digest | `bin/tracker-ops.sh upsert-digest <featureId> <bodyfile>` |
| Update the managed milestone deployment block | `bin/tracker-ops.sh upsert-deployment <featureId> <bodyfile>` |
| Claim, change state or integrate a task | `bin/tracker-ops.sh claim`, `state` or `integrate` |
| Change milestone state | `bin/tracker-ops.sh feature-state <featureId> <Status>` |

Task notes carry status updates and coordination artifacts. The feature state,
digest, and deployment record live in managed blocks in the milestone description.
Agent and broker writes follow the same authority and review rules as other
trackers. [GitLab Notes API](https://docs.gitlab.com/api/notes/)

## Initialization

Run `bin/tracker-ops.sh probe <featureId>` using a known project milestone IID
before launching a team. Then export that milestone and verify it contains the
expected issues and mapped statuses.
