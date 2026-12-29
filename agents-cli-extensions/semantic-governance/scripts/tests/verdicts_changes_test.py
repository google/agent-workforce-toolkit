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

"""Tests for `verdicts timeline` and `verdicts list --with-policy-changes`."""

import argparse
import contextlib
import io
import json
import unittest
from unittest import mock

import policy_changes_test as pct
from sgplib import context as ctx_mod
from sgplib import discovery
from sgplib import gcp
import timeline_test as tt
import verdicts

ENGINES = [{
    "name": "projects/p/locations/r/reasoningEngines/111",
    "displayName": "shop",
}]

VERDICTS = [  # newest first, as the log returns them
    tt.verdict_entry("2026-10-09T05:21:15Z", "DENY", rationale="$200 over"),
    tt.verdict_entry("2026-10-09T05:19:48Z", "ALLOW", rationale="$200 ok"),
    tt.verdict_entry("2026-10-09T03:12:19Z", "DENY", rationale="$249 over"),
    tt.verdict_entry("2026-10-09T03:07:24Z", "ALLOW", rationale="$249 ok"),
]

CHANGES = [  # newest first
    pct.create_entry("2026-10-10T22:04:14Z", "pii"),
    pct.create_entry("2026-10-09T05:20:52Z", "cap"),
    pct.delete_entry("2026-10-09T05:06:17Z", "cap"),
    pct.create_entry("2026-10-09T03:10:24Z", "cap"),
    pct.update_entry("2026-10-09T03:09:00Z", "cap", "x", pct.ETAG_MISMATCH),
    pct.delete_entry("2026-10-09T02:39:49Z", "cap"),
]


class _Client:
  """Answers entries:list by log: audit entries or verdict entries."""

  def __init__(self, verdict_entries, audit_entries, audit_status=200):
    self._verdicts = verdict_entries
    self._audit = audit_entries
    self._audit_status = audit_status
    self.filters = []

  def post(self, url, body, user_project=False):
    del url, user_project
    self.filters.append(body["filter"])
    if "cloudaudit" not in body["filter"]:
      return gcp.Response(200, {"entries": self._verdicts}, "{}")
    if self._audit_status != 200:
      return gcp.Response(self._audit_status, None, "denied")
    return gcp.Response(200, {"entries": self._audit}, "{}")

  def format_error(self, resp, prefix):
    return f"{prefix}: HTTP {resp.status}"

  def audit_filters(self):
    return [f for f in self.filters if "cloudaudit" in f]


def _run(func, client, **overrides):
  """Runs a verdicts command against `client`; returns (rc, out, err)."""
  values = {
      "project": "p",
      "region": "us-central1",
      "gateway_name": None,
      "color": None,
      "as_json": False,
      "since": "2026-10-09T02:00:00Z",
      "tool": None,
      "verdict": None,
      "contains": None,
      "limit": 20,
      "full": False,
      "with_policy_changes": False,
  }
  values.update(overrides)
  args = argparse.Namespace(**values)
  ctx = ctx_mod.Context(
      project="p",
      region="us-central1",
      gateway_name=None,
      client=client,
      as_json=args.as_json,
  )
  out, err = io.StringIO(), io.StringIO()
  with (
      mock.patch("sgplib.context.context_from_args", return_value=ctx),
      mock.patch.object(
          discovery,
          "list_reasoning_engines",
          return_value=discovery.Listing(ENGINES),
      ),
      mock.patch.object(discovery, "list_agents", return_value=([], None)),
      mock.patch.object(discovery, "list_mcp_servers", return_value=([], None)),
      contextlib.redirect_stdout(out),
      contextlib.redirect_stderr(err),
  ):
    rc = func(args)
  return rc, out.getvalue(), err.getvalue()


class TimelineCommandTest(unittest.TestCase):

  def test_registered(self):
    parser = argparse.ArgumentParser()
    verdicts.register(parser.add_subparsers())
    args = parser.parse_args(
        ["verdicts", "timeline", "--project=p", "--region=r", "--tool=t"]
    )
    self.assertEqual(args.since, "7d")
    self.assertEqual(args.tool, "t")
    self.assertIs(args.func, verdicts.run_timeline)

  def test_each_allow_sits_between_a_delete_and_the_next_create(self):
    rc, out, _ = _run(verdicts.run_timeline, _Client(VERDICTS, CHANGES))
    self.assertEqual(rc, 0)
    lines = out.splitlines()

    def at(text):
      return next(i for i, line in enumerate(lines) if text in line)

    self.assertLess(at("DELETED policy cap"), at("$249 ok"))
    self.assertLess(at("$249 ok"), at("03:10:24Z  CREATED policy cap"))
    self.assertLess(at("05:06:17Z  DELETED"), at("$200 ok"))
    self.assertLess(at("$200 ok"), at("05:20:52Z  CREATED"))
    self.assertIn("  shop / process_refund: 1 ALLOW", lines)
    self.assertIn("Verdicts read: 4, oldest 2026-10-09T03:07:24Z.", lines)
    self.assertIn("Tool evaluations: 2 ALLOW, 2 DENY.", lines)
    self.assertIn("1 failed policy call(s) changed nothing", out)
    self.assertNotIn("FAILED UPDATE", out)
    self.assertNotIn("Read limit", out)

  def test_json_periods(self):
    rc, out, _ = _run(
        verdicts.run_timeline, _Client(VERDICTS, CHANGES), as_json=True
    )
    self.assertEqual(rc, 0)
    data = json.loads(out)
    self.assertEqual(len(data["periods"]), 6)
    self.assertIsNone(data["periods"][0]["change"])
    self.assertEqual(data["periods"][1]["change"]["action"], "DELETED")
    self.assertEqual(data["periods"][1]["rows"][0]["agent"], "shop")
    self.assertEqual(data["verdictsRead"]["read"], 4)
    self.assertEqual(data["failedPolicyCalls"], 1)
    self.assertEqual(data["evaluationTotals"], {"ALLOW": 2, "DENY": 2})

  def test_read_limit_moves_the_window_start_and_is_reported(self):
    client = _Client(VERDICTS, CHANGES)
    with mock.patch.object(verdicts, "MAX_VERDICTS_READ", 2):
      _, out, _ = _run(verdicts.run_timeline, client)
    self.assertIn(
        "Read limit of 2 verdicts reached; nothing older than"
        " 2026-10-09T05:19:48Z was read. The window starts at the oldest"
        " verdict read.",
        out,
    )
    self.assertIn(
        'timestamp>="2026-10-09T05:19:48Z"', client.audit_filters()[0]
    )

  def test_audit_read_error_exits_1(self):
    rc, _, err = _run(
        verdicts.run_timeline, _Client(VERDICTS, [], audit_status=403)
    )
    self.assertEqual(rc, 1)
    self.assertIn("HTTP 403", err)


class ListWithPolicyChangesTest(unittest.TestCase):

  def test_default_reads_no_audit_log(self):
    client = _Client(VERDICTS, CHANGES)
    rc, out, _ = _run(verdicts.run_list, client)
    self.assertEqual(rc, 0)
    self.assertEqual(client.audit_filters(), [])
    self.assertNotIn("Interleaved", out)
    self.assertNotIn("CREATED", out)

  def test_span_is_bounded_by_the_verdicts_shown(self):
    client = _Client(VERDICTS, CHANGES)
    _run(verdicts.run_list, client, limit=2, with_policy_changes=True)
    (audit_filter,) = client.audit_filters()
    self.assertIn('timestamp>="2026-10-09T05:19:48Z"', audit_filter)
    self.assertIn('timestamp<="2026-10-09T05:21:15Z"', audit_filter)

  def test_changes_interleave_newest_first(self):
    in_span = [CHANGES[1], CHANGES[2], CHANGES[3], CHANGES[4], CHANGES[5]]
    rc, out, _ = _run(
        verdicts.run_list,
        _Client(VERDICTS, in_span),
        with_policy_changes=True,
    )
    self.assertEqual(rc, 0)
    lines = out.splitlines()
    heads = [
        line
        for line in lines
        if line[:4] == "2026" and "verdict(s)" not in line
    ]
    self.assertEqual(
        [h.split("  ", 1)[1].split(" by ")[0] for h in heads],
        [
            "DENY",
            "CREATED policy cap",
            "ALLOW",
            "DELETED policy cap",
            "DENY",
            "CREATED policy cap",
            "FAILED UPDATE policy cap",
            "ALLOW",
            "DELETED policy cap",
        ],
    )
    self.assertIn(
        "Interleaved 4 policy change(s) and 1 failed call(s) in us-central1",
        out,
    )

  def test_json_has_a_separate_list(self):
    rc, out, _ = _run(
        verdicts.run_list,
        _Client(VERDICTS, CHANGES[1:2]),
        as_json=True,
        with_policy_changes=True,
    )
    self.assertEqual(rc, 0)
    data = json.loads(out)
    self.assertEqual(len(data["verdicts"]), 4)
    self.assertEqual(data["policyChanges"][0]["policyId"], "cap")

  def test_json_default_has_no_policy_changes_key(self):
    _, out, _ = _run(verdicts.run_list, _Client(VERDICTS, []), as_json=True)
    self.assertNotIn("policyChanges", json.loads(out))

  def test_no_verdicts_means_no_audit_read(self):
    client = _Client([], CHANGES)
    rc, _, _ = _run(verdicts.run_list, client, with_policy_changes=True)
    self.assertEqual(rc, 0)
    self.assertEqual(client.audit_filters(), [])


if __name__ == "__main__":
  unittest.main()
