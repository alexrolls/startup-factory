#!/usr/bin/env python3
"""Offline contract tests for the remote tracker adapters' pagination paths."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from unittest import mock
from urllib.parse import parse_qs, urlparse


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_STATUS_FIXTURE = ROOT / "tests" / "fixtures" / "statuses.default-profile.json"


def load_definitions(adapter, extra_config=""):
    source = (ROOT / "bin" / "tracker-ops.sh").read_text()
    embedded = source.split("<<'PYEOF'\n", 1)[1].rsplit("\nPYEOF", 1)[0]
    definitions = embedded.split("\nBACKENDS =", 1)[0]
    temp = tempfile.TemporaryDirectory()
    skill = Path(temp.name).resolve()
    (skill / "config").mkdir()
    (skill / "bin").mkdir()
    shutil.copytree(ROOT / "src", skill / "src")
    shutil.copy(DEFAULT_STATUS_FIXTURE,
                skill / "config" / "statuses.config.json")
    shutil.copy(ROOT / "bin" / "ticket_content_security.py",
                skill / "bin" / "ticket_content_security.py")
    for helper in ("authority_config.py", "delivery_profile.py", "task_metadata.py"):
        shutil.copy(ROOT / "bin" / helper, skill / "bin" / helper)
    shutil.copy(ROOT / "config" / "automation.config.json",
                skill / "config" / "automation.config.json")
    (skill / "config" / "project-management.config.md").write_text(
        "PRODUCT_MANAGEMENT_TOOL=%s\nSTATUS_CONFIG=config/statuses.config.json\n%s"
        % (adapter, extra_config))
    old_argv = sys.argv
    sys.argv = ["tracker-ops-test", str(skill)]
    namespace = {"__name__": "tracker_ops_definitions"}
    try:
        exec(compile(definitions, "tracker-ops embedded", "exec"), namespace)
    finally:
        sys.argv = old_argv
    namespace["_tempdir"] = temp
    return namespace


def connection(nodes, has_next=False, cursor=None):
    return {"nodes": nodes,
            "pageInfo": {"hasNextPage": has_next, "endCursor": cursor}}


class TrackerTransportTest(unittest.TestCase):
    def setUp(self):
        os.environ["LINEAR_API_KEY"] = "offline-test-key"
        self.ns = load_definitions("Linear")

    def test_rate_limit_error_is_typed_and_preserves_provider_guidance(self):
        body = json.dumps({"userPresentableMessage": "Quota exhausted"}).encode()
        error = urllib.error.HTTPError(
            "https://tracker.example.test/api",
            429,
            "rate limited",
            {"X-RateLimit-Requests-Reset": "2026-08-24T19:00:00Z"},
            io.BytesIO(body),
        )
        stderr = io.StringIO()
        with mock.patch("urllib.request.urlopen", side_effect=error):
            with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                self.ns["http_json"]("https://tracker.example.test/api")
        message = stderr.getvalue()
        self.assertIn("RATELIMITED: HTTP 429", message)
        self.assertIn("Quota exhausted", message)
        self.assertIn("retry after rate-limit reset 2026-08-24T19:00:00Z", message)

    def test_non_json_success_is_a_typed_contract_failure(self):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self):
                return b"not json"

        stderr = io.StringIO()
        with mock.patch("urllib.request.urlopen", return_value=Response()):
            with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                self.ns["http_json"]("https://tracker.example.test/api")
        self.assertIn("MALFORMED_RESPONSE", stderr.getvalue())

    def test_graphql_rate_limit_error_uses_presentable_message(self):
        self.ns["http_json"] = lambda *_args, **_kwargs: {
            "errors": [{
                "message": "opaque provider message",
                "extensions": {
                    "code": "RATELIMITED",
                    "userPresentableMessage": "Please retry when the quota resets",
                },
            }]
        }
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            self.ns["Linear"]().gql("query { viewer { id } }")
        self.assertIn(
            "RATELIMITED: Linear API error: Please retry when the quota resets",
            stderr.getvalue(),
        )


class LinearPaginationTest(unittest.TestCase):
    def setUp(self):
        os.environ["LINEAR_API_KEY"] = "offline-test-key"
        self.ns = load_definitions("Linear", "LINEAR_DEFAULT_TEAM=ENG\n")
        self.linear = self.ns["Linear"]()

    def test_task_comments_use_the_issue_in_the_configured_team(self):
        self.linear.resolve_team = mock.Mock(return_value={"id": "team-id"})
        self.linear.issue = mock.Mock(return_value={"id": "issue-id", "team": {"id": "team-id"}})
        self.linear.issue_connection = mock.Mock(side_effect=[
            [{"id": "comment-id", "body": "note", "user": {"name": "Tracker bot"},
              "createdAt": "2026-07-01T12:00:00Z", "updatedAt": "2026-07-01T12:10:00Z"}],
            [{"name": "needs-review"}],
        ])
        result = self.linear.read_task_comments("ENG-1")
        self.assertEqual("Tracker bot", result["comments"][0]["author"])
        self.assertEqual(["needs-review"], result["labels"])
        self.assertEqual([mock.call("issue-id", "comments"), mock.call("issue-id", "labels")],
                         self.linear.issue_connection.call_args_list)
        self.linear.issue.return_value["team"]["id"] = "other-team"
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.linear.read_task_comments("OTHER-1")

    def test_receipt_governed_comment_round_trips_exact_body(self):
        body = (
            "[review-request]\n"
            "Files: app.py\n\n"
            "— backend\n\n"
            "delivery-id: delivery-0123456789abcdef0123456789abcdef"
        )
        self.linear.issue = lambda _task: {"id": "issue-id"}

        def gql(_query, variables=None):
            self.assertEqual(body, variables["body"])
            return {
                "commentCreate": {
                    "success": True,
                    "comment": {"id": "comment-id", "body": variables["body"]},
                }
            }

        self.linear.gql = gql
        self.assertEqual("comment-id", self.linear.comment("ENG-1", body))

    def test_export_hydrates_every_connection_and_orders_comments(self):
        project_id = "00000000-0000-0000-0000-000000000001"
        top_queries = []
        updates = []

        comments = {
            None: connection([
                {"id": "c2", "body": "later", "createdAt": "2026-02-02T00:00:00Z",
                 "updatedAt": "2026-02-02T00:00:00Z",
                 "user": {"name": "Later", "email": None}},
            ], True, "comments-2"),
            "comments-2": connection([
                {"id": "c1", "body": "late needle", "createdAt": "2026-01-01T00:00:00Z",
                 "updatedAt": "2026-04-04T00:00:00Z",
                 "user": {"name": "Early", "email": "early@example.test"}},
                {"id": "progress", "body": "[progress]\nold", "createdAt": "2026-03-03T00:00:00Z",
                 "updatedAt": "2026-03-03T00:00:00Z",
                 "user": {"name": "Bot", "email": None}},
            ]),
        }
        labels = {
            None: connection([{"name": "automation"}], True, "labels-2"),
            "labels-2": connection([{"name": "team-preset:deep"}]),
        }
        relations = {
            None: connection([], True, "relations-2"),
            "relations-2": connection([
                {"type": "blocks", "issue": {"identifier": "ENG-9"}},
            ]),
        }

        def gql(query, variables=None):
            variables = variables or {}
            if "teams(first:" in query:
                return {"teams": connection([
                    {"id": "team-id", "key": "ENG", "name": "Engineering"},
                ])}
            if "project(id:" in query and "issues(first:" in query:
                top_queries.append(query)
                self.assertIn("includeArchived: true", query)
                # The export hydrates connections inline to stay inside a
                # tracker's request budget on a large [feature].
                self.assertIn("comments(first:", query)
                self.assertIn("labels(first:", query)
                self.assertIn("inverseRelations(first:", query)
                if variables.get("after") is None:
                    return {"project": {"issues": connection([{
                        "id": "issue-id", "identifier": "ENG-1", "title": "Ship it",
                        "description": "body", "updatedAt": "2026-04-01T00:00:00Z",
                        "state": {"name": "ToDo"}, "assignee": {"name": "Ada"},
                        "team": {"id": "team-id", "key": "ENG", "name": "Engineering"},
                        # Every inline connection reports more pages, so the
                        # exhaustive per-issue fallback must run for all three.
                        # Truncating to these first pages would drop "c1",
                        # "team-preset:deep" and the ENG-9 blocker below.
                        "comments": connection([
                            {"id": "c2", "body": "later",
                             "createdAt": "2026-02-02T00:00:00Z",
                             "updatedAt": "2026-02-02T00:00:00Z",
                             "user": {"name": "Later", "email": None}},
                        ], True, "comments-2"),
                        "labels": connection([{"name": "automation"}], True, "labels-2"),
                        "inverseRelations": connection([], True, "relations-2"),
                    }], True, "issues-2")}}
                return {"project": {"issues": connection([])}}
            if "comments(first:" in query:
                self.assertIn("updatedAt", query)
                return {"issue": {"comments": comments[variables.get("after")]}}
            if "labels(first:" in query:
                return {"issue": {"labels": labels[variables.get("after")]}}
            if "inverseRelations(first:" in query:
                return {"issue": {"inverseRelations": relations[variables.get("after")]}}
            if "issue(id:" in query and "team { id }" in query:
                return {"issue": {"id": "issue-id", "identifier": "ENG-1",
                                  "team": {"id": "team-id"}}}
            if "commentUpdate" in query:
                updates.append(variables)
                return {"commentUpdate": {"success": True,
                                           "comment": {"id": variables["cid"],
                                                       "body": variables["body"]}}}
            self.fail("unexpected Linear query: %s" % query)

        self.linear.gql = gql
        tasks = self.linear.export(project_id)
        self.ns["normalize_task_record"](tasks[0], "Linear export fixture")
        self.assertEqual(2, len(top_queries))
        self.assertEqual(["c2", "progress", "c1"],
                         [comment["id"] for comment in tasks[0]["comments"]])
        self.assertEqual("2026-04-04T00:00:00Z", tasks[0]["comments"][-1]["updatedAt"])
        self.assertEqual(tasks[0]["comments"][-1]["updatedAt"],
                         tasks[0]["comments"][-1]["revision"])
        self.assertEqual(["automation", "team-preset:deep"], tasks[0]["labels"])
        self.assertEqual(["ENG-9"], tasks[0]["blockedBy"])
        self.assertTrue(self.linear.comment_exists("ENG-1", "late needle"))
        self.assertEqual("progress", self.linear.upsert_progress("ENG-1", "[progress]\nnew"))
        self.assertEqual("progress", updates[0]["cid"])

    def test_scan_resolves_and_server_filters_team_and_status(self):
        issue_queries = []

        def gql(query, variables=None):
            variables = variables or {}
            if "teams(first:" in query:
                return {"teams": connection([
                    {"id": "team-id", "key": "ENG", "name": "Engineering"},
                ])}
            if "team(id:" in query and "states(first:" in query:
                return {"team": {"states": connection([
                    {"id": "todo-id", "name": "ToDo"},
                    {"id": "blocked-id", "name": "Blocked"},
                ])}}
            if "issues(first:" in query:
                issue_queries.append((query, variables))
                self.assertIn("filter: {team:", query)
                self.assertNotIn("comments(first:", query)
                return {"issues": connection([{
                    "id": "issue-id", "identifier": "ENG-2", "title": "Queued",
                    "description": None, "updatedAt": "2026-04-02T00:00:00Z",
                    "state": {"name": "ToDo"}, "assignee": None,
                    "team": {"id": "team-id", "key": "ENG", "name": "Engineering"},
                    "project": {"id": "project-id", "name": "Delivery"},
                }])}
            if "comments(first:" in query:
                return {"issue": {"comments": connection([])}}
            if "labels(first:" in query:
                return {"issue": {"labels": connection([])}}
            if "inverseRelations(first:" in query:
                return {"issue": {"inverseRelations": connection([])}}
            self.fail("unexpected Linear query: %s" % query)

        self.linear.gql = gql
        rows = self.linear.scan(["Planned", "Blocked"])
        self.ns["normalize_task_record"](rows[0], "Linear scan fixture",
                                         feature_field=True)
        self.assertEqual("ENG-2", rows[0]["taskId"])
        self.assertEqual("team-id", issue_queries[0][1]["teamId"])
        self.assertEqual(["Blocked", "ToDo"], issue_queries[0][1]["statuses"])

    def test_export_rejects_multi_team_project_instead_of_omitting_tasks(self):
        project_id = "00000000-0000-0000-0000-000000000001"

        def gql(query, variables=None):
            variables = variables or {}
            if "teams(first:" in query:
                return {"teams": connection([
                    {"id": "team-id", "key": "ENG", "name": "Engineering"},
                ])}
            if "project(id:" in query and "issues(first:" in query:
                self.assertNotIn("filter: {team:", query)
                self.assertIn("includeArchived: true", query)
                self.assertNotIn("teamId", variables)
                return {"project": {"issues": connection([{
                    "id": "other-issue", "identifier": "OPS-1", "title": "Other team",
                    "description": None, "updatedAt": "2026-04-02T00:00:00Z",
                    "state": {"name": "ToDo"}, "assignee": None,
                    "team": {"id": "other-team", "key": "OPS", "name": "Operations"},
                }])}}
            self.fail("unexpected Linear query: %s" % query)

        self.linear.gql = gql
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.linear.export(project_id)

    def test_misspelled_team_and_failed_mutation_fail_closed(self):
        self.linear.gql = lambda query, variables=None: {"teams": connection([])}
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.linear.scan(["Planned"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.linear.mutation_payload({"issueUpdate": {"success": False}},
                                         "issueUpdate", "test mutation")

    def test_feature_state_resolution_exhausts_project_status_pages(self):
        cursors = []
        project_id = "00000000-0000-0000-0000-000000000001"

        def gql(query, variables=None):
            variables = variables or {}
            if "projectStatuses(first:" in query:
                cursors.append(variables.get("after"))
                if variables.get("after") is None:
                    return {"projectStatuses": connection(
                        [{"id": "planned", "name": "ToDo"}], True, "page-2")}
                return {"projectStatuses": connection(
                    [{"id": "completed", "name": "Live"}])}
            if "projectUpdate" in query:
                self.assertEqual("completed", variables["sid"])
                return {"projectUpdate": {"success": True,
                                           "project": {"status": {"name": "Live"}}}}
            self.fail("unexpected Linear query: %s" % query)

        self.linear.gql = gql
        self.linear.set_feature_state(
            project_id, self.ns["feature_status_by_name"]("Resolved"))
        self.assertEqual([None, "page-2"], cursors)

    def _upsert_digest(self, body, description="Summary.", content="",
                       existing_comments=()):
        """Run a digest upsert against a project in the given state."""
        project_id = "00000000-0000-0000-0000-000000000001"
        state = {"description": description, "content": content}
        comments = [dict(c) for c in existing_comments]
        created, updated, field_writes = [], [], []

        def gql(query, variables=None):
            variables = variables or {}
            if "comments(first:" in query and "filter: {project:" in query:
                return {"comments": connection([dict(c) for c in comments])}
            if "project(id:" in query and "comments(first:" in query:
                # Linear's nested Project.comments connection returns nothing
                # even when project comments exist. The adapter must not read
                # it: doing so appends a duplicate projection every pass.
                self.fail("read project comments through the nested connection")
            if "project(id:" in query and "projectUpdate" not in query:
                return {"project": dict(state)}
            if "commentCreate" in query:
                created.append(dict(variables))
                comments.append({"id": "generated", "body": variables["body"]})
                return {"commentCreate": {"success": True,
                                          "comment": {"id": "generated",
                                                      "body": variables["body"]}}}
            if "commentUpdate" in query:
                updated.append(dict(variables))
                for c in comments:
                    if c["id"] == variables["cid"]:
                        c["body"] = variables["body"]
                return {"commentUpdate": {"success": True,
                                          "comment": {"id": variables["cid"],
                                                      "body": variables["body"]}}}
            if "projectUpdate" in query:
                field_writes.append(dict(variables))
                # A real tracker refuses an over-long short description; the
                # adapter must never send one.
                if "description" in variables and len(variables["description"]) > 255:
                    self.fail("description exceeded the 255-character limit")
                state.update({k: v for k, v in variables.items() if k != "id"})
                return {"projectUpdate": {"success": True}}
            self.fail("unexpected Linear query: %s" % query)

        self.linear.gql = gql
        self.linear.upsert_digest(project_id, body)
        return {"state": state, "comments": comments, "created": created,
                "updated": updated, "field_writes": field_writes}

    def test_digest_is_a_project_comment_and_never_touches_project_fields(self):
        # A real digest is far longer than a short description may be, and the
        # content document is reformatted by the tracker, so the projection is a
        # comment: stored as sent, and no operator-authored field is touched.
        body = "[digest]\n" + "\n".join("task ENG-%d: integrated" % n for n in range(40))
        self.assertGreater(len(body), 255)
        out = self._upsert_digest(body, description="Operator-authored summary.")
        self.assertEqual(1, len(out["created"]))
        self.assertEqual(body, out["created"][0]["body"])
        self.assertEqual([], out["updated"])
        self.assertEqual([], out["field_writes"])
        self.assertEqual("Operator-authored summary.", out["state"]["description"])

    def test_digest_updates_its_own_comment_and_leaves_others_alone(self):
        out = self._upsert_digest(
            "[digest]\nfresh",
            existing_comments=[
                {"id": "human", "body": "A teammate's note."},
                {"id": "managed", "body": "[digest]\nstale"},
            ])
        self.assertEqual([], out["created"])
        self.assertEqual(1, len(out["updated"]))
        self.assertEqual("managed", out["updated"][0]["cid"])
        self.assertEqual("A teammate's note.",
                         next(c["body"] for c in out["comments"] if c["id"] == "human"))

    def test_digest_retires_a_block_left_in_the_short_description(self):
        # A project written by an older version carries the block in
        # `description`; one upsert must retire it and keep the operator's text.
        out = self._upsert_digest(
            "[digest]\nfresh",
            description=("Operator-authored summary.\n\n"
                         "<!-- agent-squad:digest:start -->\n[digest]\nstale\n"
                         "<!-- agent-squad:digest:end -->\n"))
        self.assertEqual(1, len(out["created"]))
        self.assertEqual(1, len(out["field_writes"]))
        self.assertEqual("Operator-authored summary.", out["state"]["description"])
        self.assertNotIn("agent-squad:digest", out["state"]["description"])

    def test_digest_never_writes_the_project_content_document(self):
        # `content` is not a location any released version wrote a block to, and
        # Linear silently ignores an empty-string content write — so the adapter
        # must leave that document entirely alone rather than depend on a quirk.
        content = ("# Notes\n\nKeep me.\n\n"
                   "<!-- agent-squad:digest:start -->\n[digest]\nstale\n"
                   "<!-- agent-squad:digest:end -->\n\nKeep me too.")
        out = self._upsert_digest("[digest]\nfresh", content=content)
        self.assertEqual([], out["field_writes"])
        self.assertEqual(content, out["state"]["content"])

    def test_digest_does_not_write_project_fields_when_nothing_to_retire(self):
        out = self._upsert_digest("[digest]\nfresh",
                                  description="Summary.", content="# Notes\n\nKeep me.")
        self.assertEqual([], out["field_writes"])

    def test_probe_reads_only_the_feature_container(self):
        project_id = "00000000-0000-0000-0000-000000000001"
        calls = []

        def gql(query, variables=None):
            calls.append((query, variables))
            self.assertNotIn("issues(", query)
            self.assertNotIn("comments(", query)
            return {"project": {"id": project_id}}

        self.linear.gql = gql
        self.linear.probe(project_id)
        self.assertEqual(1, len(calls))


class JiraPaginationTest(unittest.TestCase):
    def setUp(self):
        os.environ.update({"JIRA_BASE_URL": "https://jira.example.test",
                           "JIRA_EMAIL": "bot@example.test",
                           "JIRA_API_TOKEN": "offline-test-token"})
        self.ns = load_definitions(
            "Jira", "JIRA_PROJECT_KEY=PROJ\nJIRA_TASK_ISSUE_TYPE=Story\n")
        self.jira = self.ns["Jira"]()

    def test_task_comments_reuse_complete_inline_comments_and_require_scope(self):
        issue = self.issue("PROJ-1")
        issue["fields"]["comment"] = {"startAt": 0, "total": 1, "comments": [
            {"id": "1", "body": self.jira.adf("note"), "author": {"accountId": "bot-1"},
             "created": "2026-07-01T12:00:00Z", "updated": "2026-07-01T12:10:00Z"},
        ]}
        self.jira.api = mock.Mock(side_effect=[{"key": "PROJ"}, issue])
        result = self.jira.read_task_comments("PROJ-1")
        self.assertEqual("bot-1", result["comments"][0]["author"])
        self.assertEqual("note", result["comments"][0]["body"])
        self.assertEqual(2, self.jira.api.call_count)
        issue["fields"]["project"]["key"] = "OTHER"
        self.jira.api.side_effect = [{"key": "PROJ"}, issue]
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.jira.read_task_comments("OTHER-1")

    def test_receipt_governed_comment_round_trips_exact_adf_text(self):
        body = (
            "[review-request]\n"
            "Files: app.py\n\n"
            "— backend\n\n"
            "delivery-id: delivery-0123456789abcdef0123456789abcdef"
        )
        encoded = self.jira.adf(body)
        self.assertEqual(body, self.ns["adf_text"](encoded))

        def api(path, payload=None, method=None):
            self.assertEqual("/rest/api/3/issue/PROJ-1/comment", path)
            self.assertIsNone(method)
            self.assertEqual(body, self.ns["adf_text"](payload["body"]))
            return {"id": "comment-1", "body": payload["body"]}

        self.jira.api = api
        self.assertEqual("comment-1", self.jira.comment("PROJ-1", body))

    @staticmethod
    def issue(key, issue_type="Story", project_key="PROJ", parent=None):
        fields = {
            "summary": "Task %s" % key, "description": "description",
            "status": {"name": "ToDo"}, "assignee": None,
            "issuelinks": [], "labels": [], "updated": "2026-05-01T00:00:00Z",
            "project": {"key": project_key}, "issuetype": {"name": issue_type},
        }
        if parent is not None:
            fields["parent"] = {"key": parent, "fields": {"summary": "Parent %s" % parent}}
        return {"key": key, "fields": fields}

    def test_export_exhausts_issue_and_comment_pages(self):
        search_payloads, comment_starts = [], []

        def api(path, payload=None, method=None):
            parsed = urlparse(path)
            query = parse_qs(parsed.query)
            start = int(query.get("startAt", [0])[0])
            if parsed.path == "/rest/api/3/project/PROJ":
                self.assertIsNone(payload)
                self.assertIsNone(method)
                return {"id": "10000", "key": "PROJ", "name": "Project"}
            if parsed.path.endswith("/search/jql"):
                self.assertEqual("POST", method)
                self.assertEqual(
                    'project = "PROJ" AND issuetype = "Story" AND parent = "EPIC-1"',
                    payload["jql"])
                self.assertEqual(100, payload["maxResults"])
                self.assertEqual(
                    ["summary", "description", "status", "assignee",
                     "issuelinks", "labels", "updated", "project", "issuetype",
                     "comment"],
                    payload["fields"])
                search_payloads.append(dict(payload))
                if payload.get("nextPageToken") is None:
                    return {"issues": [self.issue("PROJ-1")], "isLast": False,
                            "nextPageToken": "page-2"}
                self.assertEqual("page-2", payload["nextPageToken"])
                return {"issues": [self.issue("PROJ-2")], "isLast": True}
            if parsed.path.endswith("/comment"):
                comment_starts.append(start)
                rows = ([{"id": "%s-c%d" % (parsed.path.split("/")[-2], start + 1),
                          "body": "comment %d" % (start + 1),
                          "created": "2026-05-0%dT00:00:00Z" % (start + 1),
                          "updated": ("2026-05-03T00:00:00Z" if start == 0
                                      else "2026-05-02T00:00:00Z"),
                          "author": {"accountId": "bot"}}]
                        if start < 2 else [])
                return {"comments": rows, "total": 2}
            self.fail("unexpected Jira path: %s" % path)

        self.jira.api = api
        tasks = self.jira.export("EPIC-1")
        self.ns["normalize_task_record"](tasks[0], "Jira export fixture")
        self.assertEqual([None, "page-2"],
                         [page.get("nextPageToken") for page in search_payloads])
        self.assertEqual(2, len(tasks))
        self.assertEqual(4, len(comment_starts))
        self.assertEqual(2, len(tasks[0]["comments"]))
        self.assertTrue(tasks[0]["comments"][0]["updatedAt"].endswith("02T00:00:00Z"))
        self.assertEqual(tasks[0]["comments"][0]["updatedAt"],
                         tasks[0]["comments"][0]["revision"])

    def _export_with_inline_comment(self, block):
        """Export one issue whose search result carries the given comment block."""
        comment_paths = []

        def api(path, payload=None, method=None):
            parsed = urlparse(path)
            if parsed.path == "/rest/api/3/project/PROJ":
                return {"id": "10000", "key": "PROJ", "name": "Project"}
            if parsed.path.endswith("/search/jql"):
                issue = self.issue("PROJ-1")
                if block is not None:
                    issue["fields"]["comment"] = block
                return {"issues": [issue], "isLast": True}
            if parsed.path.endswith("/comment"):
                comment_paths.append(parsed.path)
                return {"comments": [
                    {"id": "paged", "body": "from the paginated read",
                     "created": "2026-05-01T00:00:00Z",
                     "updated": "2026-05-01T00:00:00Z",
                     "author": {"accountId": "bot"}}], "total": 1}
            self.fail("unexpected Jira path: %s" % path)

        self.jira.api = api
        return self.jira.export("EPIC-1"), comment_paths

    def test_export_uses_a_complete_inline_comment_block(self):
        # A complete inline block must remove the per-[task] comment request:
        # that saving is the whole point of asking search for the field.
        tasks, comment_paths = self._export_with_inline_comment({
            "total": 2,
            "comments": [
                {"id": "c2", "body": "second", "created": "2026-05-02T00:00:00Z",
                 "updated": "2026-05-02T00:00:00Z", "author": {"accountId": "bot"}},
                {"id": "c1", "body": "first", "created": "2026-05-01T00:00:00Z",
                 "updated": "2026-05-01T00:00:00Z", "author": {"accountId": "bot"}},
            ],
        })
        self.assertEqual([], comment_paths)
        self.assertEqual(["c1", "c2"], [c["id"] for c in tasks[0]["comments"]])

    def test_export_falls_back_when_the_inline_comment_block_is_unusable(self):
        # Truncated, malformed, unbounded or absent blocks must all fall back to
        # the exhaustive paginated read. Trusting a truncated block would drop
        # comments silently, which is the evidence gate decisions rest on.
        for label, block in [
            ("truncated", {"total": 5, "comments": [
                {"id": "only", "body": "one of five",
                 "created": "2026-05-01T00:00:00Z",
                 "updated": "2026-05-01T00:00:00Z",
                 "author": {"accountId": "bot"}}]}),
            ("no total", {"comments": []}),
            ("malformed comments", {"total": 0, "comments": "not-a-list"}),
            ("not a dict", "not-a-block"),
            ("absent", None),
        ]:
            with self.subTest(block=label):
                tasks, comment_paths = self._export_with_inline_comment(block)
                self.assertEqual(1, len(comment_paths), label)
                self.assertEqual(["paged"],
                                 [c["id"] for c in tasks[0]["comments"]], label)

    def test_scan_resolves_exact_scope_and_filters_child_issue_type(self):
        calls = []

        def api(path, payload=None, method=None):
            calls.append((path, payload, method))
            parsed = urlparse(path)
            if parsed.path == "/rest/api/3/project/PROJ":
                return {"key": "PROJ"}
            if parsed.path.endswith("/search/jql"):
                self.assertEqual(
                    'project = "PROJ" AND issuetype = "Story" AND status in ("ToDo","Blocked")',
                    payload["jql"])
                self.assertEqual(
                    ["summary", "description", "status", "assignee", "issuelinks",
                     "parent", "labels", "updated", "project", "issuetype",
                     "comment"],
                    payload["fields"])
                return {"issues": [self.issue("PROJ-1", parent="PROJ-EPIC")],
                        "isLast": True}
            if parsed.path.endswith("/comment"):
                return {"comments": [], "total": 0}
            self.fail("unexpected Jira path: %s" % path)

        self.jira.api = api
        items = self.jira.scan(["Planned", "Blocked"])
        self.assertEqual("PROJ-1", items[0]["taskId"])
        self.assertEqual("PROJ-EPIC", items[0]["featureId"])
        self.assertEqual("/rest/api/3/project/PROJ", calls[0][0])

    def test_scan_rejects_epic_even_if_search_returns_it(self):
        def api(path, payload=None, method=None):
            parsed = urlparse(path)
            if parsed.path == "/rest/api/3/project/PROJ":
                return {"key": "PROJ"}
            if parsed.path.endswith("/search/jql"):
                self.assertIn('issuetype = "Story"', payload["jql"])
                return {"issues": [self.issue("PROJ-EPIC", issue_type="Epic")],
                        "isLast": True}
            self.fail("Epic must be rejected before comments are fetched")

        self.jira.api = api
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.jira.scan(["Planned"])

    def test_scan_rejects_project_alias_and_cross_project_results(self):
        self.jira.api = lambda *_args, **_kwargs: {"key": "proj"}
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.jira.scan(["Planned"])

        def cross_project(path, payload=None, method=None):
            parsed = urlparse(path)
            if parsed.path == "/rest/api/3/project/PROJ":
                return {"key": "PROJ"}
            if parsed.path.endswith("/search/jql"):
                return {"issues": [self.issue("OTHER-1", project_key="OTHER")],
                        "isLast": True}
            self.fail("cross-project issue must be rejected before comments are fetched")

        self.jira.api = cross_project
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.jira.scan(["Planned"])

    def test_scan_requires_explicit_child_issue_type(self):
        namespace = load_definitions("Jira", "JIRA_PROJECT_KEY=PROJ\n")
        jira = namespace["Jira"]()
        jira.api = lambda *_args, **_kwargs: self.fail(
            "missing JIRA_TASK_ISSUE_TYPE must fail before network access")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            jira.scan(["Planned"])

    def test_epic_cannot_be_configured_as_child_issue_type(self):
        namespace = load_definitions(
            "Jira", "JIRA_PROJECT_KEY=PROJ\nJIRA_TASK_ISSUE_TYPE=Epic\n")
        jira = namespace["Jira"]()
        jira.api = lambda *_args, **_kwargs: self.fail(
            "Epic configuration must fail before network access")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            jira.scan(["Planned"])

    def test_enhanced_search_rejects_stalled_or_repeated_tokens(self):
        self.jira.api = lambda *_args, **_kwargs: {
            "issues": [self.issue("PROJ-1")], "isLast": False,
            "nextPageToken": "same-token",
        }
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.jira.search_all("project=PROJ", "summary,status")

    def test_probe_reads_only_project_and_feature_identity(self):
        calls = []

        def api(path, payload=None, method=None):
            calls.append((path, payload, method))
            if path == "/rest/api/3/project/PROJ":
                return {"key": "PROJ"}
            if path == "/rest/api/3/issue/EPIC-1?fields=project":
                return {
                    "key": "EPIC-1",
                    "fields": {"project": {"key": "PROJ"}},
                }
            self.fail("probe must not search or hydrate child tasks")

        self.jira.api = api
        self.jira.probe("EPIC-1")
        self.assertEqual(2, len(calls))


class GitHubPaginationTest(unittest.TestCase):
    @staticmethod
    def mapped_status(name, mapping):
        return {"name": name, "tool": {"GitHubIssues": mapping}}

    @staticmethod
    def issue(number, status="status:todo", milestone=None, state="open"):
        return {
            "number": number,
            "title": "Issue %d" % number,
            "body": "body %d" % number,
            "state": state,
            "labels": [{"name": status}],
            "assignees": [{"login": "owner%d" % number}],
            "milestone": milestone,
            "updated_at": "2026-07-%02dT12:00:00Z" % number,
        }

    @staticmethod
    def comment(comment_id, created_at, body="note", updated_at=None):
        return {"id": comment_id, "body": body, "created_at": created_at,
                "updated_at": updated_at or created_at,
                "user": {"login": "octobot"}}

    def setUp(self):
        self.ns = load_definitions("GitHubIssues", "GITHUB_REPO=owner/repo\n")
        self.github = self.ns["GitHubIssues"]()

    def test_task_comments_exhaust_pages_and_refuse_pull_requests(self):
        issue = self.issue(2)
        self.github.raw_gh = mock.Mock(side_effect=[
            json.dumps(issue),
            json.dumps([[self.comment(20, "2026-07-02T12:10:00Z")],
                        [self.comment(10, "2026-07-02T12:00:00Z")]]),
        ])
        result = self.github.read_task_comments("2")
        self.assertEqual([10, 20], [row["id"] for row in result["comments"]])
        self.assertEqual("octobot", result["comments"][0]["author"])
        self.assertEqual(["status:todo"], result["labels"])
        issue["pull_request"] = {}
        self.github.raw_gh.side_effect = [json.dumps(issue)]
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.github.read_task_comments("2")

    def test_receipt_governed_comment_round_trips_exact_body(self):
        body = (
            "[review-request]\n"
            "Files: app.py\n\n"
            "— backend\n\n"
            "delivery-id: delivery-0123456789abcdef0123456789abcdef"
        )

        def gh(*args, **kwargs):
            self.assertEqual(
                ("issue", "comment", "7", "--body-file", "-"), args
            )
            self.assertEqual(body, kwargs["stdin"])
            return "https://github.test/owner/repo/issues/7#issuecomment-12345\n"

        def raw_gh(*args, **_kwargs):
            self.assertEqual(
                ("api", "repos/owner/repo/issues/comments/12345"), args
            )
            return json.dumps({"id": 12345, "body": body})

        self.github.gh = gh
        self.github.raw_gh = raw_gh
        self.assertEqual("12345", self.github.comment(7, body))

    def endpoint(self, args):
        self.assertEqual(("api", "--paginate", "--slurp"), args[:3])
        return urlparse(args[3])

    def test_export_exhausts_milestones_issues_and_comments_in_chronology(self):
        target = {"number": 42, "title": "delivery", "state": "open",
                  "description": "feature"}
        calls = []

        def raw_gh(*args, **_kwargs):
            calls.append(args)
            endpoint = self.endpoint(args)
            query = parse_qs(endpoint.query)
            if endpoint.path == "repos/owner/repo/milestones":
                self.assertEqual({"state": ["all"], "per_page": ["100"]}, query)
                return json.dumps([
                    [{"number": 1, "title": "other", "state": "closed"}],
                    [target],
                ])
            if endpoint.path == "repos/owner/repo/issues":
                self.assertEqual(["42"], query.get("milestone"))
                self.assertEqual(["all"], query.get("state"))
                self.assertEqual(["100"], query.get("per_page"))
                return json.dumps([
                    [self.issue(1, milestone=target),
                     {"number": 99, "pull_request": {"url": "pull/99"}}],
                    [self.issue(2, status="status:ready-for-production",
                                milestone=target, state="closed")],
                ])
            if endpoint.path == "repos/owner/repo/issues/1/comments":
                return json.dumps([
                    [self.comment(102, "2026-07-03T00:00:00Z", "later")],
                    [self.comment(101, "2026-07-01T00:00:00Z", "edited later",
                                  updated_at="2026-07-04T00:00:00Z")],
                ])
            if endpoint.path == "repos/owner/repo/issues/2/comments":
                return json.dumps([[]])
            if endpoint.path == "repos/owner/repo/issues/1/dependencies/blocked_by":
                self.assertEqual(["100"], parse_qs(endpoint.query).get("per_page"))
                return json.dumps([[{"number": 8}], [{"number": 9}]])
            if endpoint.path == "repos/owner/repo/issues/2/dependencies/blocked_by":
                return json.dumps([[]])
            self.fail("unexpected GitHub endpoint: %s" % endpoint.geturl())

        self.github.raw_gh = raw_gh
        tasks = self.github.export("delivery")
        self.ns["normalize_task_record"](tasks[0], "GitHub export fixture")

        self.assertEqual([1, 2], [task["taskId"] for task in tasks])
        self.assertEqual([102, 101],
                         [comment["id"] for comment in tasks[0]["comments"]])
        self.assertEqual("Planned", tasks[0]["status"])
        self.assertEqual("Ready to deploy", tasks[1]["status"])
        self.assertEqual("2026-07-03T00:00:00Z",
                         tasks[0]["comments"][0]["createdAt"])
        self.assertEqual("2026-07-04T00:00:00Z",
                         tasks[0]["comments"][-1]["updatedAt"])
        self.assertEqual(tasks[0]["comments"][-1]["updatedAt"],
                         tasks[0]["comments"][-1]["revision"])
        self.assertEqual(["8", "9"], tasks[0]["blockedBy"])
        self.assertEqual([], tasks[1]["blockedBy"])
        self.assertEqual(6, len(calls))

    def test_probe_resolves_only_the_feature_container(self):
        self.github.milestone = mock.Mock(return_value=("owner/repo", {"number": 42}))
        self.github.probe("delivery")
        self.github.milestone.assert_called_once_with("delivery")

    def test_scan_exhausts_repository_issues_and_excludes_pull_requests(self):
        milestone = {"number": 7, "title": "portfolio", "state": "open"}

        def raw_gh(*args, **_kwargs):
            endpoint = self.endpoint(args)
            if endpoint.path == "repos/owner/repo/issues":
                self.assertNotIn("milestone", parse_qs(endpoint.query))
                return json.dumps([
                    [{"number": 88, "pull_request": {"url": "pull/88"}},
                     self.issue(3, status="status:blocked", milestone=milestone)],
                    [self.issue(4, status="status:todo", milestone=milestone)],
                ])
            if endpoint.path == "repos/owner/repo/issues/3/comments":
                return json.dumps([
                    [self.comment(302, "2026-07-04T00:00:00Z", "second")],
                    [self.comment(301, "2026-07-02T00:00:00Z", "first")],
                ])
            if endpoint.path == "repos/owner/repo/issues/3/dependencies/blocked_by":
                return json.dumps([[{"number": 2}]])
            self.fail("unexpected GitHub endpoint: %s" % endpoint.geturl())

        self.github.raw_gh = raw_gh
        items = self.github.scan(["Blocked"])
        self.ns["normalize_task_record"](items[0], "GitHub scan fixture",
                                         feature_field=True)

        self.assertEqual([3], [item["taskId"] for item in items])
        self.assertEqual(7, items[0]["featureId"])
        self.assertEqual([301, 302],
                         [comment["id"] for comment in items[0]["comments"]])
        self.assertEqual(["2"], items[0]["blockedBy"])

    def test_closed_task_status_uses_label_then_single_unlabeled_fallback(self):
        self.ns["TASK_STATUSES"] = [
            self.mapped_status("Queued", "open + label status:queued"),
            self.mapped_status("Delivered", "closed + label status:delivered"),
            self.mapped_status("Withdrawn", "closed"),
        ]
        labeled = {"number": 21, "state": "closed"}
        self.assertEqual(
            ("Delivered", "closed + label status:delivered"),
            self.github.generic_issue_status(labeled, ["status:delivered"]))
        self.assertEqual(
            ("Withdrawn", "closed"),
            self.github.generic_issue_status(labeled, []))

        self.github.gh = lambda *_args, **_kwargs: json.dumps({
            "state": "CLOSED",
            "labels": [{"name": "status:delivered"}],
        })
        self.assertEqual("Delivered", self.github.current_status(21))

        self.ns["TASK_STATUSES"] = [
            self.mapped_status("Delivered", "closed + label status:delivered"),
            self.mapped_status("Withdrawn", "closed + label status:withdrawn"),
        ]
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit):
                self.github.generic_issue_status(labeled, [])
        self.assertIn("no unique generic mapping", stderr.getvalue())

    def test_closed_task_status_writes_discriminating_label(self):
        statuses = [
            self.mapped_status("Delivered", "closed + label status:delivered"),
            self.mapped_status("Withdrawn", "closed + label status:withdrawn"),
        ]
        self.ns["TASK_STATUSES"] = statuses
        calls = []

        def gh(*args, **_kwargs):
            calls.append(args)
            if args[:4] == ("issue", "view", "21", "--json"):
                return json.dumps({"labels": [{"name": "status:review"}]})
            return ""

        self.github.gh = gh
        self.github.set_state(21, statuses[0])
        self.assertEqual(
            [
                ("issue", "view", "21", "--json", "labels"),
                ("issue", "edit", "21", "--add-label", "status:delivered",
                 "--remove-label", "status:review"),
                ("issue", "close", "21"),
            ],
            calls)

    def test_reopened_feature_preserves_integrated_history_and_retries(self):
        milestone = {"number": 7, "state": "closed", "description": "Original plan"}
        self.github.milestone = lambda _feature_id: ("owner/repo", milestone)
        self.github.export = lambda _feature_id: [{"status": "Ready to deploy"}]

        def update(*args):
            self.assertEqual(args[:4], ("api", "-X", "PATCH", "repos/owner/repo/milestones/7"))
            for field in args[5::2]:
                key, value = field.split("=", 1)
                milestone[key] = value

        self.github.raw_gh = mock.Mock(side_effect=update)
        queued = next(s for s in self.ns["FEATURE_STATUSES"] if s.get("initial"))
        working = next(s for s in self.ns["FEATURE_STATUSES"] if s.get("kind") == "working")
        self.github.set_feature_state(7, queued)
        self.assertEqual(self.github.current_feature_status(7), queued["name"])
        self.github.set_feature_state(7, queued)
        self.github.raw_gh.assert_called_once()
        self.github.set_feature_state(7, working)
        self.assertEqual(self.github.current_feature_status(7), working["name"])
        self.assertIn("Original plan", milestone["description"])
        self.assertEqual(milestone["description"].count("feature-state:start"), 1)

    def test_closed_feature_status_uses_only_unambiguous_fallback(self):
        self.github.milestone = lambda _feature_id: (
            "owner/repo", {"number": 7, "state": "closed"})

        self.ns["FEATURE_STATUSES"] = [
            self.mapped_status("Released", "milestone closed + label status:released"),
        ]
        self.assertEqual("Released", self.github.current_feature_status(7))

        self.ns["FEATURE_STATUSES"] = [
            self.mapped_status("Released", "milestone closed + label status:released"),
            self.mapped_status("Stopped", "milestone closed"),
        ]
        self.assertEqual("Stopped", self.github.current_feature_status(7))

        self.ns["FEATURE_STATUSES"] = [
            self.mapped_status("Released", "milestone closed + label status:released"),
            self.mapped_status("Stopped", "milestone closed + label status:stopped"),
        ]
        self.assertIsNone(self.github.current_feature_status(7))

    def test_progress_upsert_finds_marker_on_later_page(self):
        calls = []

        def raw_gh(*args, **_kwargs):
            endpoint = self.endpoint(args)
            self.assertEqual("repos/owner/repo/issues/9/comments", endpoint.path)
            return json.dumps([
                [self.comment(901, "2026-07-01T00:00:00Z", "human note")],
                [self.comment(902, "2026-07-02T00:00:00Z", "[progress]\nold")],
            ])

        self.github.raw_gh = raw_gh
        self.github.update_comment = lambda task, comment, body: calls.append(
            (task, comment, body))
        self.github.comment = lambda *_args, **_kwargs: self.fail(
            "upsert created a duplicate progress comment")

        self.assertEqual("902", self.github.upsert_progress(9, "[progress]\nnew"))
        self.assertEqual([(9, "902", "[progress]\nnew")], calls)

    def test_malformed_paginated_page_fails_closed(self):
        self.github.raw_gh = lambda *_args, **_kwargs: json.dumps(
            [{"not": "a page array"}])

        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit):
                self.github.repository_issues()
        self.assertIn("malformed page 1", stderr.getvalue())

    def test_unavailable_dependency_endpoint_fails_closed(self):
        def unavailable(*_args, **_kwargs):
            raise SystemExit(1)

        self.github.raw_gh = unavailable
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit):
                self.github.issue_blocked_by(7)
        self.assertIn("unavailable, unsupported, unauthorized, or incomplete",
                      stderr.getvalue())


class GitLabTrackerContractTest(unittest.TestCase):
    TOKEN = "offline-gitlab-test"
    PREFIX = "/gitlab/api/v4"
    PROJECT = "/projects/42"
    STAMP = "2026-07-14T12:00:00Z"
    AUTHOR = {"id": 17, "name": "Factory Bot", "username": "factory-bot"}

    def setUp(self):
        # The real CLI requires policy files in a protected parent chain.
        directory = tempfile.TemporaryDirectory(dir=Path.home().resolve())
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.config = self.directory / "project-management.config.md"
        self.requests = []
        self.redirect_project = False
        self.bad_pagination = False
        self.link_only_pagination = False
        self.project_path = "group/subgroup/factory"
        self.project_id = 42
        self.milestone = {"id": 503, "iid": 3, "project_id": 42, "title": "First release",
                          "description": "Operator notes", "state": "active",
                          "created_at": self.STAMP, "updated_at": self.STAMP}
        self.issue = {"id": 823, "iid": 7, "project_id": 42, "title": "Prepare release",
                      "issue_type": "issue", "description": "Finalize docs", "state": "opened",
                      "labels": ["status:todo", "docs"], "assignees": [],
                      "milestone": self.milestone, "created_at": self.STAMP, "updated_at": self.STAMP}
        self.other_issues = []
        self.notes = []
        self.links = []
        test = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                url = urlparse(self.path)
                size = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(size)) if size else None
                status, result, headers = test.reply(
                    self.command, url.path, parse_qs(url.query), body,
                    self.headers.get("PRIVATE-TOKEN"))
                data = json.dumps(result).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            do_POST = do_PUT = do_GET

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.address = "http://127.0.0.1:%s" % server.server_port
        server_thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        server_thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server_thread.join)
        self.addCleanup(server.shutdown)

    def note(self, number, body, *, updated=None, system=False):
        # The issue notes endpoint does not expose project_id on all versions.
        return {"id": number, "body": body, "author": self.AUTHOR, "system": system,
                "noteable_type": "Issue", "noteable_id": self.issue["id"],
                "noteable_iid": self.issue["iid"], "created_at": self.STAMP,
                "updated_at": updated or self.STAMP}

    def reply(self, method, path, query, body, token):
        self.requests.append((method, path, query, body, token))
        missing = 404, {"message": "Fixture path not found"}, {}
        if token != self.TOKEN:
            return 401, {"message": "Fixture token required"}, {}
        if not path.startswith(self.PREFIX + "/"):
            return missing
        endpoint = path[len(self.PREFIX):]
        if method == "GET" and endpoint.casefold() in {
                self.PROJECT, "/projects/group%2fsubgroup%2ffactory"}:
            if self.redirect_project:
                return 302, {}, {"Location": self.address.replace("127.0.0.1", "localhost")
                                  + self.PREFIX + "/redirect"}
            return 200, {"id": self.project_id, "path_with_namespace": self.project_path}, {}
        if method == "GET" and endpoint == "/user":
            return 200, self.AUTHOR, {}
        if endpoint == self.PROJECT + "/milestones" and method == "GET":
            return 200, [self.milestone], {}
        if endpoint == self.PROJECT + "/milestones/503":
            if method == "PUT":
                if "description" in body:
                    self.milestone["description"] = body["description"]
                if "state_event" in body:
                    self.milestone["state"] = "closed" if body["state_event"] == "close" else "active"
            return 200, self.milestone, {}
        if endpoint in {self.PROJECT + "/issues", self.PROJECT + "/milestones/503/issues"}:
            return 200, [self.issue, *self.other_issues], {}
        if endpoint == self.PROJECT + "/issues/7":
            if method == "PUT":
                if "labels" in body:
                    self.issue["labels"] = body["labels"].split(",")
                if "remove_labels" in body:
                    for label in body["remove_labels"].split(","):
                        if label in self.issue["labels"]:
                            self.issue["labels"].remove(label)
                if "add_labels" in body:
                    self.issue["labels"].extend(body["add_labels"].split(","))
                if "state_event" in body:
                    self.issue["state"] = "closed" if body["state_event"] == "close" else "opened"
            return 200, self.issue, {}
        if endpoint == self.PROJECT + "/issues/7/links":
            return 200, self.links, {}
        notes_path = self.PROJECT + "/issues/7/notes"
        if endpoint == notes_path and method == "GET":
            page = int(query.get("page", ["1"])[0])
            if self.bad_pagination:
                return 200, self.notes[:1], {"X-Next-Page": str(page)}
            if self.link_only_pagination:
                if page == 1:
                    link = self.address + "/never-forward-token?page=2"
                    return 200, [], {"Link": '<%s>; rel="next"' % link}
                return 200, self.notes, {}
            if page == 1 and len(self.notes) > 1:
                return 200, self.notes[:1], {"X-Next-Page": "2"}
            return 200, self.notes if page == 1 else self.notes[1:], {"X-Next-Page": ""}
        if endpoint == notes_path and method == "POST":
            created = self.note(100 + len(self.notes), body["body"].replace("\r", "").rstrip())
            self.notes.append(created)
            return 201, created, {}
        for note in self.notes:
            if endpoint == notes_path + "/" + str(note["id"]):
                if method == "PUT":
                    note["body"] = body["body"].replace("\r", "").rstrip()
                return 200, note, {}
        return missing

    def run_tracker(self, *args, body=None, success=True, project=None, instance=None, **extra_env):
        project = project or self.project_path
        instance = instance or self.address + "/gitlab/"
        self.config.write_text("PRODUCT_MANAGEMENT_TOOL=GitLabIssues\n"
                               f"GITLAB_PROJECT={project}\nGITLAB_BASE_URL={instance}\n")
        env = dict(os.environ, TRACKER_PROJECT_ROOT=str(ROOT),
                   STARTUP_FACTORY_PM_CONFIG=str(self.config),
                   GITLAB_TOKEN=self.TOKEN, TRACKER_OPERATION_TIMEOUT_SECONDS="5",
                   NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
        for key in ("TRACKER_ADAPTER", "GITLAB_BASE_URL", "GITLAB_PROJECT",
                    "STARTUP_FACTORY_AUTOMATION_CONFIG", "STARTUP_FACTORY_IGNORED_TASK_LABELS_JSON"):
            env.pop(key, None)
        env.update(extra_env)
        result = subprocess.run([str(ROOT / "bin/tracker-ops.sh"), *args], cwd=ROOT, env=env,
                                input=body, capture_output=True, text=True, timeout=15)
        self.assertEqual(success, result.returncode == 0, (args, result.stderr, self.requests))
        return result

    def mutations(self):
        return [(method, path, body) for method, path, _, body, _ in self.requests if method != "GET"]

    def test_cloud_default_and_self_managed_environment_override(self):
        with mock.patch.dict(os.environ, {"GITLAB_TOKEN": self.TOKEN}):
            os.environ.pop("GITLAB_BASE_URL", None)
            namespace = load_definitions("GitLabIssues", "GITLAB_PROJECT=42\n")
            self.addCleanup(namespace["_tempdir"].cleanup)
            self.assertEqual("https://gitlab.com/api/v4", namespace["GitLabIssues"]().api_root)
        self.run_tracker("comments", "7", instance="null", GITLAB_BASE_URL=self.address + "/gitlab")
        self.run_tracker("comments", "7", instance="http://gitlab.example.test", success=False)

    def test_issue_notes_round_trip_with_scoped_project_and_subpath(self):
        body = "[review-request]\nImplementation complete ☃\n\n— backend"
        result = self.run_tracker("comment", "7", "-", body=body)
        self.assertIn("id: 100", result.stdout)
        self.assertEqual([("POST", self.PREFIX + self.PROJECT + "/issues/7/notes", {"body": body})],
                         self.mutations())
        self.assertIn(("GET", self.PREFIX + "/projects/group%2fsubgroup%2ffactory"),
                      [(method, path.casefold()) for method, path, _, _, _ in self.requests])
        self.run_tracker("update-comment", "7", "100", "-", body="Revised update", project="42")
        snapshot = json.loads(self.run_tracker("comments", "7").stdout)
        self.assertEqual((1, "GitLabIssues", "7"), (snapshot["schemaVersion"], snapshot["adapter"],
                                                   snapshot["taskId"]))
        row, = snapshot["comments"]
        self.assertEqual(("100", "Revised update"), (row["id"], row["body"]))
        self.assertTrue(row["author"])

    def test_progress_upsert_uses_existing_note_and_neutralizes_slash_actions(self):
        self.notes = [self.note(1, "Unrelated"), self.note(2, "[progress]\nInitial update")]
        self.run_tracker("upsert-progress", "7", "-", body="[progress]\n/close\nDone  \n")
        self.assertEqual(["PUT"], [method for method, _, _ in self.mutations()])
        sent = self.mutations()[0][2]["body"]
        self.assertTrue(sent.startswith("[progress]\n"))
        self.assertIn("/close", sent.replace("\\/", "/"))
        self.assertNotRegex(sent, r"(?m)^\s*/close\b")
        snapshot = json.loads(self.run_tracker("comments", "7").stdout)
        self.assertEqual("[progress]\n/close\nDone", snapshot["comments"][1]["body"].rstrip())

    def test_delivery_idempotency_reads_older_notes_and_ignores_system_notes(self):
        marker = "delivery-id: fixture-agent-update"
        self.notes = [self.note(2, "System event", system=True),
                      self.note(11, "Newly edited note", updated="2026-07-14T14:00:00Z"),
                      self.note(3, "Existing delivery\n" + marker)]
        path = self.directory / "update.md"
        path.write_text("Another agent update")
        self.run_tracker("comment-once", "7", "fixture-agent-update", str(path))
        self.assertEqual([], self.mutations())
        self.assertTrue(any(query.get("page") == ["2"] for _, _, query, _, _ in self.requests))
        snapshot = json.loads(self.run_tracker("comments", "7").stdout)
        self.assertEqual(["3", "11"], [row["id"] for row in snapshot["comments"]])

    def test_inline_delivery_id_does_not_prevent_a_standalone_receipt(self):
        path = self.directory / "update.md"
        path.write_text("An inline delivery-id: fixture-agent-update reference")
        self.run_tracker("comment-once", "7", "fixture-agent-update", str(path))
        self.run_tracker("comment-once", "7", "fixture-agent-update", str(path))
        self.assertEqual(1, len(self.mutations()))
        self.assertIn("delivery-id: fixture-agent-update", self.notes[0]["body"].splitlines())

    def test_foreign_dependencies_cannot_match_project_local_iids(self):
        self.links = [
            {"id": 944, "iid": 7, "project_id": 43, "link_type": "is_blocked_by"},
            {"id": 945, "iid": 2, "project_id": 42, "link_type": "is_blocked_by"},
            {"id": 946, "iid": 3, "project_id": 42, "link_type": "relates_to"},
        ]
        snapshot = json.loads(self.run_tracker("scan", "-", "--status", "Planned").stdout)
        self.assertEqual(["gitlab:43#7", "2"], snapshot["items"][0]["blockedBy"])

    def test_closed_issue_with_nonterminal_label_is_not_integrated(self):
        self.issue.update(state="closed", labels=["status:blocked"])
        result = self.run_tracker("scan", "-", "--status", "Ready to deploy", success=False)
        self.assertIn("no unique status mapping", result.stderr)
        self.assertEqual([], self.mutations())

    def test_malformed_pagination_stops_before_writing(self):
        self.notes = [self.note(1, "first page")]
        self.bad_pagination = True
        path = self.directory / "update.md"
        path.write_text("Agent update")
        self.run_tracker("comment-once", "7", "fixture-agent-update", str(path), success=False)
        self.assertEqual([], self.mutations())

    def test_pagination_link_does_not_control_authenticated_request_destination(self):
        self.notes = [self.note(1, "Continued on the next page")]
        self.link_only_pagination = True
        snapshot = json.loads(self.run_tracker("comments", "7").stdout)
        self.assertEqual(["1"], [row["id"] for row in snapshot["comments"]])
        self.assertFalse(any(path == "/never-forward-token" for _, path, _, _, _ in self.requests))

    def test_out_of_scope_issue_or_redirect_cannot_receive_writes(self):
        self.issue["project_id"] = 43
        self.run_tracker("comment", "7", "-", body="Agent update", success=False)
        self.assertEqual([], self.mutations())
        self.requests.clear()
        self.redirect_project = True
        self.run_tracker("comment", "7", "-", body="Agent update", success=False)
        self.assertFalse(any(path.endswith("/redirect") for _, path, _, _, _ in self.requests))
        self.assertEqual([], self.mutations())

    def test_milestone_export_and_state_transition_use_normalized_ids(self):
        self.notes = [self.note(1, "Existing note")]
        path = self.directory / "export.json"
        self.run_tracker("probe", "3")
        self.run_tracker("export", "3", str(path))
        snapshot = json.loads(path.read_text())
        self.assertEqual((1, "GitLabIssues", "3"), (snapshot["schemaVersion"], snapshot["adapter"],
                                                   snapshot["featureId"]))
        task, = snapshot["tasks"]
        self.assertEqual(("7", "Planned", ["1"]),
                         (task["taskId"], task["status"], [row["id"] for row in task["comments"]]))
        self.run_tracker("state", "7", "Active")
        self.assertEqual({"status:in-progress", "docs"}, set(self.issue["labels"]))
        snapshot = json.loads(self.run_tracker("scan", "-", "--status", "Active").stdout)
        self.assertEqual([("7", "3")], [(row["taskId"], row["featureId"]) for row in snapshot["items"]])

    def test_feature_updates_preserve_the_operator_description(self):
        self.run_tracker("upsert-digest", "3", "-", body="[digest]\nPrevious digest")
        self.run_tracker("upsert-deployment", "3", "-", body="[deployment]\nDeployment queued")
        self.run_tracker("upsert-digest", "3", "-", body="[digest]\nLatest digest")
        description = self.milestone["description"]
        self.assertTrue(description.startswith("Operator notes"))
        self.assertIn("Latest digest", description)
        self.assertIn("Deployment queued", description)
        self.assertNotIn("Previous digest", description)
        self.assertEqual(1, description.count("[digest]"))
        self.assertEqual(1, description.count("[deployment]"))
        self.assertTrue(all(path == self.PREFIX + self.PROJECT + "/milestones/503"
                            for _, path, _ in self.mutations()))

    def test_claim_integration_and_release_lifecycle(self):
        commit = "0123456789abcdef0123456789abcdef01234567"
        self.notes = [self.note(1, "Review the changes in commit " + commit + ".")]
        self.run_tracker("claim", "7", "backend", "--claim-id", "fixture-claim")
        self.run_tracker("claim", "7", "backend", "--claim-id", "fixture-claim")
        self.run_tracker("feature-state", "3", "Active")
        self.run_tracker("state", "7", "Review")
        self.run_tracker("integrate", "7", commit)
        self.run_tracker("integrate", "7", commit)
        self.assertEqual("closed", self.issue["state"])
        self.assertEqual({"status:ready-for-production", "docs"}, set(self.issue["labels"]))
        self.assertEqual(1, sum("claim-id: fixture-claim" in note["body"] for note in self.notes))
        self.assertEqual(1, sum(note["body"].startswith("Integrated: commit %s." % commit)
                                for note in self.notes))

        self.run_tracker("feature-state", "3", "Resolved", success=False)
        self.assertEqual("active", self.milestone["state"])
        self.run_tracker("feature-state", "3", "Resolved", STARTUP_FACTORY_RELEASE_EXECUTOR="1")
        self.assertEqual("closed", self.milestone["state"])

        # A new generation can open the same milestone while retaining prior results.
        self.other_issues = [dict(self.issue, id=824, iid=8, state="opened",
                                  title="New release work", labels=["status:todo"])]
        self.run_tracker("feature-reopen", "3", "Planned", STARTUP_FACTORY_PM_SUPERVISOR="1")
        self.assertEqual("active", self.milestone["state"])
        self.assertEqual("closed", self.issue["state"])
        self.run_tracker("feature-reopen", "3", "Planned", STARTUP_FACTORY_PM_SUPERVISOR="1")

    def test_project_scan_skips_unmanaged_open_issues(self):
        ordinary = dict(self.issue, id=824, iid=8, labels=["docs"])
        self.other_issues = [ordinary]
        snapshot = json.loads(self.run_tracker("scan", "-", "--status", "Planned").stdout)
        self.assertEqual(["7"], [row["taskId"] for row in snapshot["items"]])


class NormalizationContractTest(unittest.TestCase):
    def setUp(self):
        self.ns = load_definitions("Markdown")

    @staticmethod
    def record():
        return {
            "taskId": "feature.md#1", "title": "Task", "status": "Planned",
            "statusRaw": "[Planned]", "assignee": None, "description": None,
            "comments": [
                {"id": "c1", "body": "first", "createdAt": None,
                 "updatedAt": None, "revision": "markdown-offset:1",
                 "author": None},
                {"id": "c2", "body": "second", "createdAt": None,
                 "updatedAt": None, "revision": "markdown-offset:2",
                 "author": None},
            ],
            "blockedBy": [], "labels": [],
            "updatedAt": "2026-07-14T00:00:00+00:00", "revision": "3",
        }

    def refuses(self, record):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.ns["normalize_task_record"](record, "fixture")

    def test_normalization_accepts_documented_markdown_null_timestamps(self):
        normalized = self.ns["normalize_task_record"](self.record(), "fixture")
        self.assertEqual(["c1", "c2"],
                         [comment["id"] for comment in normalized["comments"]])

    def test_normalization_rejects_unknown_status_and_missing_shape(self):
        unknown = self.record()
        unknown["status"] = None
        self.refuses(unknown)
        missing = self.record()
        del missing["blockedBy"]
        self.refuses(missing)

    def test_normalization_rejects_duplicate_ids_and_nonchronological_comments(self):
        duplicate = self.record()
        duplicate["comments"][1]["id"] = "c1"
        self.refuses(duplicate)
        missing_id = self.record()
        del missing_id["comments"][0]["id"]
        self.refuses(missing_id)
        reversed_comments = self.record()
        reversed_comments["comments"].reverse()
        self.refuses(reversed_comments)


if __name__ == "__main__":
    unittest.main()
