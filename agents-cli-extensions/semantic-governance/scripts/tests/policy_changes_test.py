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

"""Tests for sgplib/policy_changes.py."""

import types
import unittest
from unittest import mock

from sgplib import discovery
from sgplib import gcp
from sgplib import policy_changes

_V1 = "google.cloud.aiplatform.v1.SemanticGovernancePolicyService."
_UI = "google.cloud.aiplatform.ui.SemanticGovernancePolicyService."
_LOC = "projects/p/locations/us-central1"
_AGENT = f"{_LOC}/agents/agentregistry-00000000-0000-0000-8e84-638a630ccb7b"
_SERVER = (
    f"{_LOC}/mcpServers/agentregistry-00000000-0000-0000-9018-47ece0d8e08c"
)


def audit_entry(
    ts, method, request, resource, account="a@example.com", status=None
):
  """Builds one Admin Activity entry, shaped like those in a live project."""
  return {
      "timestamp": ts,
      "protoPayload": {
          "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
          "authenticationInfo": {"principalEmail": account},
          "methodName": method,
          "request": request,
          "resourceName": resource,
          "serviceName": "aiplatform.googleapis.com",
          "status": status or {},
      },
  }


def create_entry(
    ts,
    policy_id,
    constraint="Deny refund requests over $100",
    account="a@example.com",
):
  return audit_entry(
      ts,
      _UI + "CreateSemanticGovernancePolicy",
      {
          "parent": _LOC,
          "semanticGovernancePolicyId": policy_id,
          "semanticGovernancePolicy": {
              "agent": _AGENT,
              "mcpTools": [{"mcpServer": _SERVER, "tools": ["process_refund"]}],
              "naturalLanguageConstraint": constraint,
          },
      },
      _LOC,
      account,
  )


def delete_entry(ts, policy_id, account="a@example.com"):
  # Console deletes name the project by number.
  name = (
      "projects/123/locations/us-central1/semanticGovernancePolicies/"
      + policy_id
  )
  return audit_entry(
      ts, _UI + "DeleteSemanticGovernancePolicy", {"name": name}, name, account
  )


def update_entry(ts, policy_id, constraint, status=None):
  name = f"{_LOC}/semanticGovernancePolicies/{policy_id}"
  return audit_entry(
      ts,
      _V1 + "UpdateSemanticGovernancePolicy",
      {
          "semanticGovernancePolicy": {
              "name": name,
              "naturalLanguageConstraint": constraint,
          }
      },
      name,
      status=status,
  )


ETAG_MISMATCH = {
    "code": 10,
    "message": "The etag does not match the resource's current etag.",
}


class LogClient:
  """Answers entries:list POSTs with one canned page."""

  def __init__(self, entries, status=200):
    self._entries = entries
    self._status = status
    self.bodies = []

  def post(self, url, body, user_project=False):
    del url, user_project
    self.bodies.append(body)
    if self._status != 200:
      return gcp.Response(self._status, None, "denied")
    return gcp.Response(200, {"entries": self._entries}, "{}")

  def format_error(self, resp, prefix):
    return f"{prefix}: HTTP {resp.status}"


def _ctx(client):
  return types.SimpleNamespace(project="p", region="us-central1", client=client)


class DecodeTest(unittest.TestCase):

  def test_create_takes_the_id_from_the_request(self):
    change = policy_changes.decode_entry(
        create_entry("2026-10-09T03:10:24.370990120Z", "refund-cap-100")
    )
    self.assertEqual(change.action, "CREATED")
    self.assertEqual(change.policy_id, "refund-cap-100")
    self.assertEqual(change.account, "a@example.com")
    self.assertEqual(change.constraint, "Deny refund requests over $100")
    self.assertFalse(change.failed)
    self.assertEqual(
        change.agent, "agentregistry-00000000-0000-0000-8e84-638a630ccb7b"
    )
    self.assertEqual(
        change.scope,
        ["agentregistry-00000000-0000-0000-9018-47ece0d8e08c/process_refund"],
    )

  def test_delete_carries_the_id_only(self):
    change = policy_changes.decode_entry(
        delete_entry("2026-10-09T05:06:17Z", "refund-cap-100")
    )
    self.assertEqual(change.action, "DELETED")
    self.assertEqual(change.policy_id, "refund-cap-100")
    self.assertIsNone(change.constraint)
    self.assertIsNone(change.agent)
    self.assertEqual(change.scope, [])

  def test_update_takes_the_id_from_the_body(self):
    change = policy_changes.decode_entry(
        update_entry("2026-10-10T22:24:19Z", "no-order-inquiries", "New text")
    )
    self.assertEqual(change.action, "UPDATED")
    self.assertEqual(change.policy_id, "no-order-inquiries")
    self.assertEqual(change.constraint, "New text")

  def test_failed_call_is_marked_with_its_status(self):
    change = policy_changes.decode_entry(
        update_entry("2026-10-10T22:17:16Z", "x", "y", status=ETAG_MISMATCH)
    )
    self.assertTrue(change.failed)
    self.assertEqual(
        change.status,
        "ABORTED: The etag does not match the resource's current etag.",
    )

  def test_tools_omitted_means_every_tool(self):
    entry = create_entry("2026-10-09T03:10:24Z", "p1")
    request = entry["protoPayload"]["request"]
    request["semanticGovernancePolicy"]["mcpTools"][0]["tools"] = []
    change = policy_changes.decode_entry(entry)
    self.assertTrue(change.scope[0].endswith("/(all tools)"))

  def test_create_without_tools_covers_every_tool(self):
    entry = create_entry("2026-10-09T03:10:24Z", "p1")
    request = entry["protoPayload"]["request"]
    del request["semanticGovernancePolicy"]["mcpTools"]
    self.assertEqual(policy_changes.decode_entry(entry).scope, ["all tools"])

  def test_other_methods_are_ignored(self):
    entry = audit_entry(
        "t", _V1 + "GetSemanticGovernancePolicy", {}, f"{_LOC}/x"
    )
    self.assertIsNone(policy_changes.decode_entry(entry))


class FilterTest(unittest.TestCase):

  def test_reads_the_admin_activity_log_for_the_region(self):
    f = policy_changes.build_filter("p", "us-central1", "2026-10-09T00:00:00Z")
    self.assertIn(
        'logName="projects/p/logs/cloudaudit.googleapis.com%2Factivity"', f
    )
    self.assertIn(
        'protoPayload.methodName:"SemanticGovernancePolicyService."', f
    )
    self.assertIn('protoPayload.resourceName:"/locations/us-central1"', f)
    self.assertIn('timestamp>="2026-10-09T00:00:00Z"', f)
    self.assertNotIn("timestamp<=", f)
    self.assertNotIn("semanticGovernancePolicyId", f)

  def test_until_and_policy_id(self):
    f = policy_changes.build_filter(
        "p", "r", "s", until="2026-10-10T00:00:00Z", policy_id="cap"
    )
    self.assertIn('timestamp<="2026-10-10T00:00:00Z"', f)
    self.assertIn('protoPayload.request.semanticGovernancePolicyId="cap"', f)
    self.assertIn(
        'protoPayload.resourceName:"/semanticGovernancePolicies/cap"', f
    )


class ReadChangesTest(unittest.TestCase):

  def test_oldest_first_by_time_not_by_string(self):
    entries = [  # newest first, as the log returns them
        delete_entry("2026-10-09T02:15:24.4Z", "b"),
        create_entry("2026-10-09T02:15:24Z", "a"),
    ]
    changes, report, err = policy_changes.read_changes(
        _ctx(LogClient(entries)), "2026-10-09T00:00:00Z"
    )
    self.assertIsNone(err)
    self.assertEqual([c.policy_id for c in changes], ["a", "b"])
    self.assertEqual(report["read"], 2)
    self.assertFalse(report["read_limit_reached"])

  def test_entry_without_a_timestamp_sorts_first(self):
    untimed = delete_entry("2026-10-09T02:00:00Z", "untimed")
    del untimed["timestamp"]
    entries = [delete_entry("2026-10-09T03:00:00Z", "timed"), untimed]
    changes, _, err = policy_changes.read_changes(
        _ctx(LogClient(entries)), "2026-10-09T00:00:00Z"
    )
    self.assertIsNone(err)
    self.assertEqual([c.policy_id for c in changes], ["untimed", "timed"])

  def test_policy_id_is_matched_exactly(self):
    entries = [
        delete_entry("2026-10-09T03:00:00Z", "cap-2"),
        delete_entry("2026-10-09T02:00:00Z", "cap"),
    ]
    changes, _, _ = policy_changes.read_changes(
        _ctx(LogClient(entries)), "s", policy_id="cap"
    )
    self.assertEqual([c.timestamp for c in changes], ["2026-10-09T02:00:00Z"])

  def test_read_error(self):
    changes, _, err = policy_changes.read_changes(
        _ctx(LogClient([], status=403)), "s"
    )
    self.assertEqual(changes, [])
    self.assertIn("HTTP 403", err)


class ResolveNamesTest(unittest.TestCase):

  def test_ids_become_display_names(self):
    change = policy_changes.decode_entry(create_entry("t", "p1"))
    server = discovery.McpServer(display_name="novamart", resource=_SERVER)
    with (
        mock.patch.object(
            discovery,
            "list_agents",
            return_value=([{"name": _AGENT, "displayName": "shop"}], None),
        ),
        mock.patch.object(
            discovery, "list_mcp_servers", return_value=([server], None)
        ),
    ):
      policy_changes.resolve_names(_ctx(None), [change])
    self.assertEqual(change.agent, "shop")
    self.assertEqual(change.scope, ["novamart/process_refund"])

  def test_unreadable_lists_keep_the_ids(self):
    change = policy_changes.decode_entry(create_entry("t", "p1"))
    with (
        mock.patch.object(
            discovery, "list_agents", return_value=(None, "denied")
        ),
        mock.patch.object(
            discovery, "list_mcp_servers", return_value=([], "denied")
        ),
    ):
      policy_changes.resolve_names(_ctx(None), [change])
    self.assertTrue(change.agent.startswith("agentregistry-"))

  def test_deletes_alone_need_no_lookup(self):
    change = policy_changes.decode_entry(delete_entry("t", "p1"))
    with mock.patch.object(discovery, "list_agents") as list_agents:
      policy_changes.resolve_names(_ctx(None), [change])
    list_agents.assert_not_called()


class RenderTest(unittest.TestCase):

  def test_create_shows_what_the_entry_carries(self):
    change = policy_changes.decode_entry(
        create_entry("2026-10-09T03:10:24.370990120Z", "cap")
    )
    lines = policy_changes.render_change(change)
    self.assertEqual(
        lines[0], "2026-10-09T03:10:24Z  CREATED policy cap by a@example.com"
    )
    self.assertIn("    constraint: Deny refund requests over $100", lines)

  def test_delete_is_one_line(self):
    change = policy_changes.decode_entry(
        delete_entry("2026-10-09T05:06:17Z", "cap")
    )
    self.assertEqual(
        policy_changes.render_change(change, indent="  "),
        ["  2026-10-09T05:06:17Z  DELETED policy cap by a@example.com"],
    )

  def test_failed_call_says_nothing_changed(self):
    change = policy_changes.decode_entry(
        update_entry("2026-10-10T22:17:16Z", "x", "y", status=ETAG_MISMATCH)
    )
    (line,) = policy_changes.render_change(change)
    self.assertIn("FAILED UPDATE policy x", line)
    self.assertIn("ABORTED", line)
    self.assertTrue(line.endswith("nothing changed"))


if __name__ == "__main__":
  unittest.main()
