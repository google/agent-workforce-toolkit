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

"""Tests for the `agents` namespace: the three-way governance join."""

import io
import json
import types
import unittest
from unittest import mock

import agents
import fakes


class BuildRowsTest(unittest.TestCase):
  """The three-way join behind `agents list` -- the tool's headline command."""

  def test_governed_needs_both_a_gateway_and_a_policy(self):
    proj = fakes.topology(
        [fakes.agent("cicd", "555")],
        [fakes.engine("555")],
        [{
            "name": "projects/p/locations/r/semanticGovernancePolicies/pol",
            "displayName": "No Friday deploys",
            "agent": "projects/p/locations/r/agents/agentregistry-cicd",
        }],
    )
    row = agents.build_rows(proj)[0]
    self.assertTrue(row.governed)
    self.assertEqual(row.policies, ["No Friday deploys"])
    self.assertEqual(row.notes, [])

  def test_a_policy_without_a_gateway_is_still_not_governed(self):
    # The conjunction is the point: a policy on an agent that egresses through
    # no gateway can never fire, so the count must not include it.
    proj = fakes.topology(
        [fakes.agent("cicd", "555")],
        [fakes.engine("555", gateway=None)],
        [{
            "name": "projects/p/locations/r/semanticGovernancePolicies/pol",
            "displayName": "Some rule",
            "agent": "projects/p/locations/r/agents/agentregistry-cicd",
        }],
    )
    row = agents.build_rows(proj)[0]
    self.assertEqual(row.policies, ["Some rule"])
    self.assertIsNone(row.gateway)
    self.assertFalse(row.governed)

  def test_on_a_gateway_with_no_policy_is_ungoverned(self):
    proj = fakes.topology([fakes.agent("cicd", "555")], [fakes.engine("555")])
    row = agents.build_rows(proj)[0]
    self.assertFalse(row.governed)
    self.assertIn("ungoverned", row.notes)

  def test_not_engine_backed_is_distinct_from_ungoverned(self):
    # The live Workspace Agent: a registry entry with no reasoning engine.
    # SGP cannot govern it at all, which is not the same as having no policy.
    proj = fakes.topology(
        [fakes.agent("Workspace Agent", agent_id=fakes.WORKSPACE_URN)]
    )
    row = agents.build_rows(proj)[0]
    self.assertIsNone(row.engine_id)
    self.assertIn("not engine-backed", row.notes)
    self.assertNotIn("ungoverned", row.notes)

  def test_engine_off_gateway_cannot_be_governed(self):
    # A policy on this agent would never fire, so it must not read as merely
    # ungoverned.
    proj = fakes.topology(
        [fakes.agent("cicd", "555")], [fakes.engine("555", gateway=None)]
    )
    row = agents.build_rows(proj)[0]
    self.assertIsNone(row.gateway)
    self.assertIn("not on a gateway", row.notes)

  def test_registry_entry_whose_engine_is_gone(self):
    proj = fakes.topology([fakes.agent("cicd", "555")], [])
    row = agents.build_rows(proj)[0]
    self.assertEqual(row.engine_id, "555")
    self.assertIn("engine missing", row.notes)

  def test_deployed_but_unregistered_engine_gets_its_own_row(self):
    # An engine nobody registered is invisible to the Agent Registry but is
    # still live traffic, so it must appear.
    proj = fakes.topology(
        [fakes.agent("cicd", "555")],
        [fakes.engine("555"), fakes.engine("999")],
    )
    rows = agents.build_rows(proj)
    self.assertEqual(len(rows), 2)
    extra = [r for r in rows if r.engine_id == "999"][0]
    self.assertIsNone(extra.registry_id)
    self.assertIn("deployed but not registered", extra.notes)

  def test_registry_agents_come_before_unregistered_engines(self):
    proj = fakes.topology(
        [fakes.agent("zeta", "555")],
        [fakes.engine("555"), fakes.engine("111")],
    )
    self.assertEqual(
        [r.display for r in agents.build_rows(proj)], ["zeta", "111"]
    )

  def test_policy_targeting_a_missing_agent_is_reported(self):
    proj = fakes.topology(
        [fakes.agent("cicd", "555")],
        [fakes.engine("555")],
        [{
            "name": "projects/p/locations/r/semanticGovernancePolicies/orphan",
            "displayName": "Orphan",
            "agent": "projects/p/locations/r/agents/agentregistry-gone",
        }],
    )
    self.assertEqual(
        agents.orphan_policies(proj), ["Orphan -> agentregistry-gone"]
    )
    self.assertEqual(agents.build_rows(proj)[0].policies, [])

  def test_empty_project_yields_no_rows(self):
    self.assertEqual(agents.build_rows(fakes.topology()), [])


class UnreadableListsTest(unittest.TestCase):
  """An unreadable list must not be reported as resources that don't exist."""

  def test_unreadable_engines_are_not_reported_as_missing(self):
    proj = fakes.topology([fakes.agent("cicd", "555")])
    proj.unreadable.add("reasoning_engines")
    row = agents.build_rows(proj)[0]
    self.assertIn("engine list unavailable", row.notes)
    self.assertNotIn("engine missing", row.notes)

  def test_unreadable_agents_produce_no_orphan_policies(self):
    proj = fakes.topology(
        policies=[{
            "name": "projects/p/locations/r/semanticGovernancePolicies/pol",
            "agent": "projects/p/locations/r/agents/agentregistry-cicd",
        }]
    )
    proj.unreadable.add("agents")
    self.assertEqual(agents.orphan_policies(proj), [])

  def test_unreadable_policies_are_not_reported_as_ungoverned(self):
    proj = fakes.topology([fakes.agent("cicd", "555")], [fakes.engine("555")])
    proj.unreadable.add("sgp_policies")
    proj.notes.append("Could not list SGP policies (HTTP 403): denied")
    row = agents.build_rows(proj)[0]
    self.assertNotIn("ungoverned", row.notes)
    ctx = types.SimpleNamespace(project="p", region="r")
    text = agents.render_text(ctx, proj, [row])
    self.assertIn("policies: unavailable", text)
    self.assertIn("Governance unknown", text)
    self.assertIn("Note: Could not list SGP policies", text)


class DescribeDuplicateAgentsTest(unittest.TestCase):
  """Tests for `agents describe` handling multiple matching agents."""

  def test_describe_json_not_found_is_an_error_document(self):
    proj = fakes.topology([fakes.agent("cicd", "555")])
    args = types.SimpleNamespace(
        agent="nope",
        project="p",
        region="r",
        as_json=True,
        gateway_name=None,
        token=None,
        quota_project=None,
        verbose=False,
        color=None,
    )
    out, err = io.StringIO(), io.StringIO()
    with (
        mock.patch("sgplib.gcp.GcpClient"),
        mock.patch("sgplib.discovery.discover_project", return_value=proj),
        mock.patch("sys.stdout", out),
        mock.patch("sys.stderr", err),
    ):
      ret = agents.run_describe(args)
    self.assertEqual(ret, 1)
    self.assertEqual(err.getvalue(), "")
    doc = json.loads(out.getvalue())
    self.assertEqual(doc["status"], "ERROR")
    self.assertIn("No agent matching 'nope'", doc["error"])

  def test_describe_multiple_matches_warns_and_delimits(self):
    proj = fakes.topology([
        {
            "name": "projects/p/locations/r/agents/agent-1",
            "displayName": "my-agent",
        },
        {
            "name": "projects/p/locations/r/agents/agent-2",
            "displayName": "my-agent",
        },
    ])
    args = types.SimpleNamespace(
        agent="my-agent",
        project="p",
        region="r",
        as_json=False,
        gateway_name=None,
        token=None,
        quota_project=None,
        verbose=False,
        color=None,
    )
    stdout_buf = io.StringIO()
    with mock.patch("sgplib.gcp.GcpClient"):
      with mock.patch("sgplib.discovery.discover_project", return_value=proj):
        with mock.patch("sys.stdout", stdout_buf):
          ret = agents.run_describe(args)
    self.assertEqual(ret, 0)
    out = stdout_buf.getvalue()
    self.assertIn("Warning: Multiple agents match 'my-agent'", out)
    self.assertIn("--- Agent 1 of 2: my-agent ---", out)
    self.assertIn("--- Agent 2 of 2: my-agent ---", out)
    self.assertIn("Registry:   agent-1", out)
    self.assertIn("Registry:   agent-2", out)

  def test_engine_scoping_prevents_duplicate_unregistered_row(self):
    engine_obj = fakes.engine("555")
    proj = fakes.topology(
        [fakes.agent("cicd", "555")],
        [engine_obj],
    )
    rows = agents.build_rows(proj)
    self.assertEqual(len(rows), 1)
    self.assertEqual(rows[0].display, "cicd")
    self.assertEqual(rows[0].engine_id, "555")


if __name__ == "__main__":
  unittest.main()
