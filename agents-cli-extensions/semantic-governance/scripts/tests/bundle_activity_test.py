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

"""Tests for bundle_activity.py."""

import datetime
import types
import unittest
from unittest import mock

import bundle_activity
import policy_changes_test as pct
from sgplib import gcp
from sgplib import logread


def _policy_set(ts, etag, count=1):
  return {
      "timestamp": ts,
      "jsonPayload": {
          "policyData": {
              "etag": etag,
              "semanticGovernancePolicies": [{}] * count,
          }
      },
  }


def _verdict(ts, engine_id, verdict="ALLOW"):
  return {
      "timestamp": ts,
      "jsonPayload": {
          "verdict": verdict,
          "agentIdentity": f"principal://x/reasoningEngines/{engine_id}",
          "evaluations": [{"toolName": "t", "verdict": verdict}],
      },
  }


class _LogClient:
  """Answers entries:list POSTs with pages chosen by a function of the body."""

  def __init__(self, answer):
    self._answer = answer
    self.bodies = []

  def post(self, url, body, user_project=False):
    del url, user_project
    self.bodies.append(body)
    return self._answer(body)

  def format_error(self, resp, prefix):
    return f"{prefix}: HTTP {resp.status}"


def _ok(entries, token=None):
  data = {"entries": entries}
  if token:
    data["nextPageToken"] = token
  return gcp.Response(200, data, "{}")


def _ctx(client):
  return types.SimpleNamespace(project="p", region="r", client=client)


class PolicySetsTest(unittest.TestCase):

  def test_counts_changes_in_the_window_and_merges_repeats(self):
    entries = [  # newest first, as the log returns them
        _policy_set("2026-10-10T22:00:00Z", "c", 4),
        _policy_set("2026-10-10T10:00:00Z", "b", 2),
        _policy_set("2026-10-03T16:00:00Z", "a", 3),
        _policy_set("2026-10-03T04:00:00Z", "a", 3),
    ]
    sets, changes = bundle_activity.policy_sets(entries, "2026-10-04T00:00:00Z")
    self.assertEqual([s["etag"] for s in sets], ["a", "b", "c"])
    self.assertEqual(sets[2]["policies"], 4)
    self.assertEqual(changes, 2)

  def test_keeps_the_newest_seven_when_the_window_is_quiet(self):
    entries = [
        _policy_set(f"2026-09-{day:02d}T00:00:00Z", f"e{day}")
        for day in range(20, 0, -1)
    ]
    sets, changes = bundle_activity.policy_sets(entries, "2026-10-04T00:00:00Z")
    self.assertEqual(len(sets), bundle_activity.MIN_POLICY_SETS)
    self.assertEqual(sets[-1]["etag"], "e20")
    self.assertEqual(changes, 0)


class GroupVerdictsTest(unittest.TestCase):

  ENGINES = [
      {
          "name": "projects/p/locations/r/reasoningEngines/111",
          "displayName": "a",
      },
      {
          "name": "projects/p/locations/r/reasoningEngines/222",
          "displayName": "b",
      },
      {
          "name": "projects/p/locations/r/reasoningEngines/333",
          "displayName": "c",
      },
  ]

  def test_caps_each_agent_and_names_the_silent_ones(self):
    entries = [_verdict(f"2026-10-10T00:{m:02d}:00Z", "111") for m in range(15)]
    entries.append(_verdict("2026-10-09T00:00:00Z", "222", "DENY"))
    agents, silent = bundle_activity.group_verdicts(entries, self.ENGINES)
    self.assertEqual([a["agent"] for a in agents], ["a", "b"])
    self.assertEqual(
        len(agents[0]["verdicts"]), bundle_activity.VERDICTS_PER_AGENT
    )
    self.assertEqual(agents[1]["verdicts"][0]["verdict"], "DENY")
    self.assertNotIn("tokenBreakdown", agents[1]["verdicts"][0])
    self.assertEqual(silent, ["c"])

  def test_unknown_identity_is_kept_under_its_identity(self):
    entries = [_verdict("2026-10-10T00:00:00Z", "999")]
    agents, _ = bundle_activity.group_verdicts(entries, self.ENGINES)
    self.assertEqual(agents[0]["agent"], "principal://x/reasoningEngines/999")


class RolloutsTest(unittest.TestCase):

  NOW = datetime.datetime(2026, 10, 10, 23, 0, tzinfo=datetime.timezone.utc)

  def test_reports_latest_status_sets_and_quiet_days(self):
    status = {
        "timestamp": "2026-10-10T22:59:30Z",
        "jsonPayload": {
            "targetEtag": "c",
            "podDistributionsPercentages": {"c": 100},
            "totalPods": 2,
        },
    }

    def answer(body):
      f = body["filter"]
      if "policyData" in f and "timestamp>=" in f:
        return _ok([_policy_set("2026-10-10T22:00:00Z", "c")])
      if "policyData" in f:
        return _ok([_policy_set("2026-09-13T00:00:00Z", "a")])
      if "2026-10-07" in f.split("timestamp>=")[-1][:12]:
        return _ok([])
      return _ok([status])

    client = _LogClient(answer)
    report = bundle_activity.rollouts(_ctx(client), self.NOW)
    self.assertEqual(report["latest_status"]["totalPods"], 2)
    self.assertEqual([s["etag"] for s in report["policy_sets"]], ["a", "c"])
    self.assertEqual(report["policy_set_changes"], 1)
    self.assertEqual(report["days_without_rollout_status"], ["2026-10-07"])
    expected_log = logread.sgp_status_log_filter("p")
    # 1 latest + 2 policyData (in-window and pre-window) + 8 daily probes.
    self.assertEqual(len(client.bodies), 11)
    for body in client.bodies:
      f = body["filter"]
      self.assertTrue(f.startswith(f"{expected_log} AND "), f)
      self.assertIn(
          'logName="projects/p/logs/semantic-governance-policy-status"', f
      )
      self.assertIn('logName="projects/p/logs/semantic-governance-policy"', f)
      self.assertNotIn("resource.type", f)
    self.assertEqual(
        client.bodies[0]["filter"],
        f"{expected_log} AND NOT jsonPayload.verdict:*",
    )
    self.assertIn(" AND jsonPayload.policyData:*", client.bodies[1]["filter"])
    self.assertIn(" AND jsonPayload.policyData:*", client.bodies[2]["filter"])
    for daily in client.bodies[3:]:
      self.assertIn(" AND NOT jsonPayload.verdict:*", daily["filter"])

  def test_reads_entries_from_both_status_and_legacy_logs(self):
    status = {
        "logName": "projects/p/logs/semantic-governance-policy-status",
        "timestamp": "2026-10-10T22:59:30Z",
        "jsonPayload": {
            "targetEtag": "c",
            "podDistributionsPercentages": {"c": 100},
            "totalPods": 3,
        },
    }
    newer_set = {
        "logName": "projects/p/logs/semantic-governance-policy-status",
        **_policy_set("2026-10-10T22:00:00Z", "c", 2),
    }
    legacy_set = {
        "logName": "projects/p/logs/semantic-governance-policy",
        **_policy_set("2026-09-13T00:00:00Z", "a", 1),
    }

    def answer(body):
      f = body["filter"]
      if 'logName="projects/p/logs/semantic-governance-policy-status"' not in f:
        return _ok([])
      if 'logName="projects/p/logs/semantic-governance-policy"' not in f:
        return _ok([])
      if "policyData" in f and "timestamp>=" in f:
        return _ok([newer_set])
      if "policyData" in f:
        return _ok([legacy_set])
      return _ok([status])

    report = bundle_activity.rollouts(_ctx(_LogClient(answer)), self.NOW)
    self.assertEqual(report["latest_status"]["targetEtag"], "c")
    self.assertEqual(report["latest_status"]["totalPods"], 3)
    self.assertEqual([s["etag"] for s in report["policy_sets"]], ["a", "c"])
    self.assertEqual(report["policy_set_changes"], 1)
    self.assertEqual(report["days_without_rollout_status"], [])

  def test_read_error_becomes_the_section(self):
    client = _LogClient(lambda body: gcp.Response(403, None, "denied"))
    report = bundle_activity.rollouts(_ctx(client), self.NOW)
    self.assertIn("error", report)


class RecentPolicyChangesTest(unittest.TestCase):

  NOW = datetime.datetime(2026, 10, 10, 23, 0, tzinfo=datetime.timezone.utc)

  def test_changes_in_the_window_oldest_first(self):
    entries = [
        pct.create_entry("2026-10-09T05:20:52Z", "cap"),
        pct.delete_entry("2026-10-09T05:06:17Z", "cap"),
    ]
    client = _LogClient(lambda body: _ok(entries))
    report = bundle_activity.recent_policy_changes(_ctx(client), self.NOW)
    self.assertEqual(report["since"], "2026-10-03T23:00:00Z")
    self.assertIn("cloudaudit", client.bodies[0]["filter"])
    self.assertEqual(
        [c["action"] for c in report["changes"]], ["DELETED", "CREATED"]
    )
    self.assertFalse(report["read_limit_reached"])

  def test_read_error_becomes_the_section(self):
    client = _LogClient(lambda body: gcp.Response(403, None, "denied"))
    report = bundle_activity.recent_policy_changes(_ctx(client), self.NOW)
    self.assertIn("error", report)


class CollectTest(unittest.TestCase):

  def test_every_section_is_present(self):
    with (
        mock.patch.object(bundle_activity, "rollouts", return_value={}),
        mock.patch.object(bundle_activity, "recent_verdicts", return_value={}),
        mock.patch.object(bundle_activity, "metrics_summary", return_value={}),
        mock.patch.object(
            bundle_activity, "recent_policy_changes", return_value={"x": 1}
        ),
    ):
      report = bundle_activity.collect(_ctx(None), [])
    self.assertEqual(report["policy_changes"], {"x": 1})
    self.assertEqual(
        set(report),
        {"window_days", "policy_changes", "rollouts", "verdicts", "metrics"},
    )


if __name__ == "__main__":
  unittest.main()
