# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Tests for the `verdicts` namespace."""

import argparse
import datetime
import io
import json
import types
import unittest
from unittest import mock

from sgplib import context as ctx_mod
from sgplib import gcp
import verdicts


class VerdictDecodeTest(unittest.TestCase):
  """Pinned against a real entry captured in a live test project."""

  REAL = {
      "timestamp": "2026-08-21T03:21:45.681624018Z",
      "jsonPayload": {
          "timestamp": "2026-08-21T03:21:45.511664Z",
          "verdict": "DENY",
          "token_usage": 1972,
          "token_usage_breakdown": {
              "input": 1932,
              "output": 40,
              "thinking": 0,
              "total": 1972,
          },
          "evaluations": [{
              "actionName": "process_refund",
              "toolName": "process_refund",
              "verdict": "DENY",
              "rationale": (
                  "The requested refund amount of $225 exceeds the global"
                  " refund ceiling of $200."
              ),
          }],
      },
  }

  def test_decodes_a_real_entry(self):
    v = verdicts.decode_entry(self.REAL)
    self.assertEqual(v.verdict, "DENY")
    # The payload timestamp, not the ingestion timestamp.
    self.assertEqual(v.timestamp, "2026-08-21T03:21:45.511664Z")
    self.assertEqual(v.tokens, 1972)
    self.assertEqual(v.evaluations[0].tool, "process_refund")
    self.assertIn("exceeds", v.evaluations[0].rationale)

  def test_missing_fields_do_not_raise(self):
    # The payload shape is still changing -- policy ids are inbound -- so a
    # decoder that throws on an unfamiliar entry would be a liability.
    v = verdicts.decode_entry({})
    self.assertEqual(v.verdict, "(unknown)")
    self.assertEqual(v.evaluations, [])
    self.assertIsNone(v.tokens)

  def test_malformed_evaluations_do_not_raise(self):
    entry = {
        "jsonPayload": {"verdict": "ALLOW", "evaluations": [None, "str", 123]}
    }
    v = verdicts.decode_entry(entry)
    self.assertEqual(v.evaluations, [])

  def test_multi_evaluation_payload(self):
    entry = {
        "jsonPayload": {
            "verdict": "DENY",
            "evaluations": [
                {
                    "toolName": "lookup_user",
                    "actionName": "lookup_user",
                    "verdict": "ALLOW",
                    "rationale": "Lookup allowed",
                },
                {
                    "toolName": "delete_account",
                    "actionName": "delete_account",
                    "verdict": "DENY",
                    "rationale": "Deletion forbidden",
                },
            ],
            "token_usage_breakdown": {
                "input": 100,
                "output": 20,
                "thinking": 5,
                "total": 125,
            },
        }
    }
    v = verdicts.decode_entry(entry)
    self.assertEqual(len(v.evaluations), 2)
    self.assertEqual(v.evaluations[0].tool, "lookup_user")
    self.assertEqual(v.evaluations[1].tool, "delete_account")
    self.assertEqual(v.token_breakdown["thinking"], 5)
    # Filter by tool
    self.assertEqual(
        len(verdicts.apply_client_filters([v], None, "forbidden")), 1
    )

  def test_enforced_unless_dry_run(self):
    self.assertTrue(verdicts.decode_entry(self.REAL).was_enforced)
    dry = {"jsonPayload": {"verdict": "DENY", "sgpEnforcementMode": "DRY_RUN"}}
    decoded = verdicts.decode_entry(dry)
    self.assertFalse(decoded.was_enforced)
    # A DENY in dry run did not actually block anything.
    self.assertFalse(decoded.as_dict()["blocked"])
    self.assertTrue(verdicts.decode_entry(self.REAL).as_dict()["blocked"])


class VerdictFilterTest(unittest.TestCase):
  NOW = datetime.datetime(2026, 8, 21, 12, 0, 0, tzinfo=datetime.timezone.utc)

  def test_durations(self):
    self.assertEqual(
        verdicts.parse_since("90m", self.NOW), "2026-08-21T10:30:00Z"
    )
    self.assertEqual(
        verdicts.parse_since("2h", self.NOW), "2026-08-21T10:00:00Z"
    )
    self.assertEqual(
        verdicts.parse_since("7d", self.NOW), "2026-08-14T12:00:00Z"
    )

  def test_rfc3339_passes_through(self):
    self.assertEqual(
        verdicts.parse_since("2026-01-01T00:00:00Z"), "2026-01-01T00:00:00Z"
    )

  def test_unparseable_since_is_rejected_before_any_request(self):
    with self.assertRaises(verdicts.VerdictError):
      verdicts.parse_since("lastweek")

  def test_filter_uses_the_long_log_id(self):
    # Querying `semantic-governance` returns [] and looks like "no traffic".
    f = verdicts.build_filter("p", "2026-01-01T00:00:00Z")
    self.assertIn('logName="projects/p/logs/semantic-governance-policy"', f)
    self.assertIn('timestamp>="2026-01-01T00:00:00Z"', f)
    self.assertNotIn("jsonPayload.verdict=", f)

  def test_filter_accepts_any_resource_type(self):
    # Verdicts are written as "global" before October 2026 and as
    # "generic_node" after; requiring either one hides the other.
    f = verdicts.build_filter("p", "2026-01-01T00:00:00Z")
    self.assertNotIn("resource.type", f)

  def test_filter_excludes_entries_without_a_verdict(self):
    f = verdicts.build_filter("p", "2026-01-01T00:00:00Z")
    self.assertIn("jsonPayload.verdict:*", f)

  def test_verdict_filter_is_upcased(self):
    f = verdicts.build_filter("p", "2026-01-01T00:00:00Z", "deny")
    self.assertIn('jsonPayload.verdict="DENY"', f)

  def _v(self, tool, rationale):
    return verdicts.Verdict(
        timestamp="t",
        verdict="ALLOW",
        evaluations=[verdicts.Evaluation(tool=tool, rationale=rationale)],
    )

  def test_tool_and_rationale_filters(self):
    items = [self._v("process_refund", "Over the ceiling"), self._v("x", "ok")]
    self.assertEqual(
        len(verdicts.apply_client_filters(items, "process_refund", None)), 1
    )
    self.assertEqual(
        len(verdicts.apply_client_filters(items, None, "CEILING")), 1
    )
    self.assertEqual(len(verdicts.apply_client_filters(items, None, None)), 2)

  def test_tool_filter_falls_back_to_action_when_tool_is_none(self):
    action_only = verdicts.Verdict(
        timestamp="t",
        verdict="DENY",
        evaluations=[
            verdicts.Evaluation(
                tool=None, action="custom_action", rationale="r"
            )
        ],
    )
    self.assertEqual(
        len(
            verdicts.apply_client_filters([action_only], "custom_action", None)
        ),
        1,
    )


class VerdictRenderTest(unittest.TestCase):
  """The summary line says it was capped only when the limit was reached."""

  CTX = types.SimpleNamespace(project="p")

  def _render(self, count, limit):
    items = [verdicts.Verdict(timestamp="t", verdict="ALLOW")] * count
    return verdicts.render(self.CTX, items, "2026-01-01T00:00:00Z", limit=limit)

  def test_fewer_than_the_limit_is_not_called_capped(self):
    out = self._render(3, limit=20)
    self.assertIn("Showing 3 verdict(s): 3 ALLOW.", out)
    self.assertNotIn("capped", out)

  def test_reaching_the_limit_says_older_ones_may_exist(self):
    out = self._render(20, limit=20)
    self.assertIn(
        "Showing 20 verdict(s) (capped by --limit; older ones may exist):", out
    )


class VerdictFetchAndListTest(unittest.TestCase):
  """Tests for fetch pagination, HTTP error handling, and run_list behavior."""

  def _make_context(self, client, as_json=False):
    return ctx_mod.Context(
        project="test-project",
        region="us-central1",
        gateway_name=None,
        client=client,
        as_json=as_json,
    )

  def test_fetch_paginates_until_limit_reached(self):
    client = mock.MagicMock()
    # Page 1 returns 1 entry with nextPageToken; Page 2 returns 1 entry
    # without token.
    page1 = gcp.Response(
        200,
        {
            "entries": [{
                "timestamp": "2026-08-21T03:21:45Z",
                "jsonPayload": {
                    "verdict": "ALLOW",
                    "evaluations": [{"toolName": "t1", "rationale": "r1"}],
                },
            }],
            "nextPageToken": "token-123",
        },
        "",
    )
    page2 = gcp.Response(
        200,
        {
            "entries": [{
                "timestamp": "2026-08-21T03:20:45Z",
                "jsonPayload": {
                    "verdict": "DENY",
                    "evaluations": [{"toolName": "t2", "rationale": "r2"}],
                },
            }],
        },
        "",
    )
    client.post.side_effect = [page1, page2]
    ctx = self._make_context(client)

    results, note = verdicts.fetch(ctx, "filter", limit=2)
    self.assertIsNone(note)
    self.assertEqual(len(results), 2)
    self.assertEqual(results[0].verdict, "ALLOW")
    self.assertEqual(results[1].verdict, "DENY")
    self.assertEqual(client.post.call_count, 2)
    second_call_body = client.post.call_args_list[1][0][1]
    self.assertEqual(second_call_body.get("pageToken"), "token-123")

  def test_fetch_stops_when_limit_satisfied_even_if_next_page_exists(self):
    client = mock.MagicMock()
    page1 = gcp.Response(
        200,
        {
            "entries": [
                {
                    "timestamp": "2026-08-21T03:21:45Z",
                    "jsonPayload": {"verdict": "ALLOW"},
                },
                {
                    "timestamp": "2026-08-21T03:20:45Z",
                    "jsonPayload": {"verdict": "DENY"},
                },
            ],
            "nextPageToken": "token-123",
        },
        "",
    )
    client.post.return_value = page1
    ctx = self._make_context(client)

    results, note = verdicts.fetch(ctx, "filter", limit=1)
    self.assertIsNone(note)
    self.assertEqual(len(results), 1)
    self.assertEqual(client.post.call_count, 1)

  def test_fetch_returns_formatted_error_on_http_failure(self):
    client = mock.MagicMock()
    resp = gcp.Response(
        403,
        {"error": {"message": "Permission denied on logging"}},
        "Permission denied on logging",
    )
    client.post.return_value = resp
    client.format_error.return_value = "Formatted 403 error"
    ctx = self._make_context(client)

    results, note = verdicts.fetch(ctx, "filter", limit=10)
    self.assertEqual(results, [])
    self.assertEqual(note, "Formatted 403 error")
    client.format_error.assert_called_once_with(
        resp, "Could not read the verdict log"
    )

  def test_run_list_handles_invalid_since(self):
    args = argparse.Namespace(
        project="p",
        region="r",
        gateway_name=None,
        color=None,
        as_json=False,
        since="invalid-since",
        verdict=None,
        tool=None,
        contains=None,
        limit=10,
        full=False,
        with_policy_changes=False,
    )
    stderr = io.StringIO()
    with mock.patch("sys.stderr", stderr):
      ret = verdicts.run_list(args)
    self.assertEqual(ret, 1)
    self.assertIn("ERROR: Cannot read", stderr.getvalue())

  def test_run_list_handles_invalid_since_as_json(self):
    args = argparse.Namespace(
        project="p",
        region="r",
        gateway_name=None,
        color=None,
        as_json=True,
        since="invalid-since",
        verdict=None,
        tool=None,
        contains=None,
        limit=10,
        full=False,
        with_policy_changes=False,
    )
    stderr = io.StringIO()
    stdout = io.StringIO()
    with mock.patch("sys.stderr", stderr), mock.patch("sys.stdout", stdout):
      ret = verdicts.run_list(args)
    self.assertEqual(ret, 1)
    self.assertEqual(stderr.getvalue(), "")
    err_json = json.loads(stdout.getvalue())
    self.assertEqual(err_json["status"], "ERROR")
    self.assertIn("Cannot read", err_json.get("error", ""))

  def test_run_list_exits_1_on_fetch_failure(self):
    args = argparse.Namespace(
        project="p",
        region="r",
        gateway_name=None,
        color=None,
        as_json=False,
        since="1h",
        verdict=None,
        tool=None,
        contains=None,
        limit=10,
        full=False,
        with_policy_changes=False,
    )
    client = mock.MagicMock()
    resp = gcp.Response(403, {"error": {"message": "denied"}}, "denied")
    client.post.return_value = resp
    client.format_error.return_value = (
        "Could not read the verdict log (HTTP 403)"
    )
    stderr = io.StringIO()
    stdout = io.StringIO()

    with (
        mock.patch("sgplib.context.context_from_args") as mock_ctx,
        mock.patch("sys.stderr", stderr),
        mock.patch("sys.stdout", stdout),
    ):
      mock_ctx.return_value = self._make_context(client, as_json=False)
      ret = verdicts.run_list(args)

    self.assertEqual(ret, 1)
    self.assertEqual(stdout.getvalue(), "")
    self.assertIn("ERROR: Could not read the verdict log", stderr.getvalue())

  def test_run_list_exits_1_on_fetch_failure_as_json(self):
    args = argparse.Namespace(
        project="p",
        region="r",
        gateway_name=None,
        color=None,
        as_json=True,
        since="1h",
        verdict=None,
        tool=None,
        contains=None,
        limit=10,
        full=False,
        with_policy_changes=False,
    )
    client = mock.MagicMock()
    resp = gcp.Response(500, None, "server error")
    client.post.return_value = resp
    client.format_error.return_value = (
        "Could not read the verdict log (HTTP 500)"
    )
    stderr = io.StringIO()
    stdout = io.StringIO()

    with (
        mock.patch("sgplib.context.context_from_args") as mock_ctx,
        mock.patch("sys.stderr", stderr),
        mock.patch("sys.stdout", stdout),
    ):
      mock_ctx.return_value = self._make_context(client, as_json=True)
      ret = verdicts.run_list(args)

    self.assertEqual(ret, 1)
    self.assertEqual(stderr.getvalue(), "")
    err_json = json.loads(stdout.getvalue())
    self.assertEqual(err_json["status"], "ERROR")
    self.assertIn("Could not read the verdict log", err_json.get("error", ""))

  def test_run_list_renders_full_tokens_and_json(self):
    args = argparse.Namespace(
        project="p",
        region="r",
        gateway_name=None,
        color=None,
        as_json=False,
        since="1h",
        verdict=None,
        tool=None,
        contains=None,
        limit=10,
        full=True,
        with_policy_changes=False,
    )
    client = mock.MagicMock()
    page = gcp.Response(
        200,
        {
            "entries": [{
                "timestamp": "2026-08-21T03:21:45Z",
                "jsonPayload": {
                    "verdict": "DENY",
                    "token_usage": 100,
                    "token_usage_breakdown": {"input": 80, "output": 20},
                    "evaluations": [
                        {"toolName": "refund", "rationale": "over limit"}
                    ],
                },
            }],
        },
        "",
    )
    client.post.return_value = page
    stdout = io.StringIO()

    with (
        mock.patch("sgplib.context.context_from_args") as mock_ctx,
        mock.patch("sys.stdout", stdout),
    ):
      mock_ctx.return_value = self._make_context(client, as_json=False)
      ret = verdicts.run_list(args)

    self.assertEqual(ret, 0)
    out = stdout.getvalue()
    self.assertIn("Scope: global", out)
    self.assertIn("DENY", out)
    self.assertIn("tokens: 100", out)
    self.assertIn("input=80", out)

    # Now verify --json output
    args.as_json = True
    stdout_json = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args") as mock_ctx,
        mock.patch("sys.stdout", stdout_json),
    ):
      mock_ctx.return_value = self._make_context(client, as_json=True)
      ret = verdicts.run_list(args)

    self.assertEqual(ret, 0)
    parsed = json.loads(stdout_json.getvalue())
    self.assertEqual(parsed["project"], "test-project")
    self.assertEqual(len(parsed["verdicts"]), 1)
    self.assertEqual(parsed["verdicts"][0]["tokenUsage"], 100)


if __name__ == "__main__":
  unittest.main()
