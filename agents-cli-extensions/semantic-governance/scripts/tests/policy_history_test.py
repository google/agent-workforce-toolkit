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

"""Tests for policy_history.py."""

import argparse
import contextlib
import io
import json
import unittest
from unittest import mock

import policy
import policy_changes_test as pct
import policy_history
from sgplib import context as ctx_mod
from sgplib import discovery


def _args(**overrides):
  values = {
      "project": "p",
      "region": "us-central1",
      "gateway_name": None,
      "color": None,
      "as_json": False,
      "since": "2026-10-09T02:00:00Z",
      "policy": None,
  }
  values.update(overrides)
  return argparse.Namespace(**values)


def _run(client, **overrides):
  """Runs `policy history` against `client`; returns (rc, stdout, stderr)."""
  args = _args(**overrides)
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
      mock.patch.object(discovery, "list_agents", return_value=([], None)),
      mock.patch.object(discovery, "list_mcp_servers", return_value=([], None)),
      contextlib.redirect_stdout(out),
      contextlib.redirect_stderr(err),
  ):
    rc = policy_history.run_history(args)
  return rc, out.getvalue(), err.getvalue()


ENTRIES = [  # newest first, as the log returns them
    pct.update_entry(
        "2026-10-10T22:17:16Z", "cap", "y", status=pct.ETAG_MISMATCH
    ),
    pct.create_entry("2026-10-09T03:10:24Z", "cap", account="b@example.com"),
    pct.delete_entry("2026-10-09T02:26:06Z", "cap"),
]


class PolicyHistoryTest(unittest.TestCase):

  def test_registered_under_policy(self):
    parser = argparse.ArgumentParser()
    policy.register(parser.add_subparsers())
    args = parser.parse_args(
        ["policy", "history", "--project=p", "--region=r", "--policy=cap"]
    )
    self.assertEqual(args.since, "7d")
    self.assertEqual(args.policy, "cap")
    self.assertIs(args.func, policy_history.run_history)

  def test_text_is_oldest_first_and_marks_the_failed_call(self):
    rc, out, _ = _run(pct.LogClient(ENTRIES))
    self.assertEqual(rc, 0)
    lines = out.splitlines()
    deleted = lines.index(
        "2026-10-09T02:26:06Z  DELETED policy cap by a@example.com"
    )
    created = lines.index(
        "2026-10-09T03:10:24Z  CREATED policy cap by b@example.com"
    )
    failed = next(i for i, l in enumerate(lines) if "FAILED UPDATE" in l)
    self.assertLess(deleted, created)
    self.assertLess(created, failed)
    self.assertIn("2 change(s) and 1 failed call(s)", out)
    self.assertNotIn("Read limit", out)

  def test_json(self):
    rc, out, _ = _run(pct.LogClient(ENTRIES), as_json=True)
    self.assertEqual(rc, 0)
    data = json.loads(out)
    self.assertEqual(
        [c["action"] for c in data["changes"]],
        ["DELETED", "CREATED", "UPDATED"],
    )
    self.assertTrue(data["changes"][2]["failed"])
    self.assertIsNone(data["changes"][0]["naturalLanguageConstraint"])
    self.assertEqual(data["read"], 3)
    self.assertFalse(data["read_limit_reached"])

  def test_policy_flag_narrows_the_request(self):
    client = pct.LogClient(ENTRIES)
    _run(client, policy="cap")
    self.assertIn(
        'semanticGovernancePolicyId="cap"', client.bodies[0]["filter"]
    )

  def test_no_changes(self):
    rc, out, _ = _run(pct.LogClient([]))
    self.assertEqual(rc, 0)
    self.assertIn("No policy changes in this window.", out)

  def test_read_error_exits_1(self):
    rc, out, err = _run(pct.LogClient([], status=403))
    self.assertEqual(rc, 1)
    self.assertEqual(out, "")
    self.assertIn("ERROR: Could not read the log: HTTP 403", err)

  def test_bad_since_exits_1_before_any_request(self):
    client = pct.LogClient([])
    rc, _, err = _run(client, since="lastweek")
    self.assertEqual(rc, 1)
    self.assertIn("Cannot read --since", err)
    self.assertEqual(client.bodies, [])

  def test_read_limit_is_reported(self):
    with mock.patch("sgplib.policy_changes.MAX_CHANGES_READ", 3):
      _, out, _ = _run(pct.LogClient(ENTRIES))
    self.assertIn(
        "Read limit of 3 audit entries reached; nothing older than"
        " 2026-10-09T02:26:06Z was read.",
        out,
    )


if __name__ == "__main__":
  unittest.main()
