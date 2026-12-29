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

"""Tests for the `policy` namespace.

Covers request shape, read-back, review, and delete confirmation.
"""

# pylint: disable=protected-access

import argparse
import io
import json
import types
import unittest
from unittest import mock

import agents
import fakes
import policy
import policy_history
from sgplib import context as ctx_mod
from sgplib import discovery
from sgplib import gcp

_QUIET_STDOUT = mock.patch("sys.stdout", new_callable=io.StringIO)


def setUpModule():
  # Many commands here print progress; keep it out of the test log. A test
  # that checks the output patches sys.stdout itself, inside this patch.
  _QUIET_STDOUT.start()


def tearDownModule():
  _QUIET_STDOUT.stop()


def _policy(name, agent_id, mcp_tools=None, **extra):
  body = {
      "name": f"projects/123/locations/r/semanticGovernancePolicies/{name}",
      "displayName": extra.pop("display", name.replace("-", " ").title()),
      "naturalLanguageConstraint": extra.pop("constraint", "Do not do that."),
      "agent": f"projects/p/locations/r/agents/{agent_id}",
  }
  if mcp_tools is not None:
    body["mcpTools"] = mcp_tools
  body.update(extra)
  return body


class PolicyBodyTest(unittest.TestCase):
  """The request shape the SGP API accepts, pinned."""

  def test_slugify_makes_a_path_safe_id(self):
    self.assertEqual(
        policy.slugify("No Friday prod deploys"), "no-friday-prod-deploys"
    )
    self.assertEqual(policy.slugify("A//B  C!"), "a-b-c")
    self.assertEqual(
        policy.slugify("2025 refund cap"), "policy-2025-refund-cap"
    )
    self.assertLessEqual(len(policy.slugify("x" * 100)), 63)
    self.assertTrue(policy.slugify("x" * 100).startswith("x"))

  def test_each_mcptools_entry_carries_exactly_one_tool(self):
    # The API rejects one entry listing several tools, so N tools expand to N
    # entries. This is the rule gcloud's own client enforces.
    entries = policy.build_mcp_tools("srv", ["t1", "t2", "t3"])
    self.assertEqual(len(entries), 3)
    for entry in entries:
      self.assertEqual(entry["mcpServer"], "srv")
      self.assertEqual(len(entry["tools"]), 1)
    self.assertEqual([e["tools"][0] for e in entries], ["t1", "t2", "t3"])

  def test_server_without_tools_covers_every_tool(self):
    self.assertEqual(
        policy.build_mcp_tools("srv", []), [{"mcpServer": "srv", "tools": []}]
    )

  def test_no_server_means_no_mcptools(self):
    self.assertEqual(policy.build_mcp_tools(None, []), [])

  def test_tool_without_server_is_rejected(self):
    with self.assertRaises(policy.PolicyInputError):
      policy.build_mcp_tools(None, ["t1"])

  def test_body_omits_output_only_agent_identity(self):
    body = policy.build_body(
        agent_resource="projects/p/locations/r/agents/a",
        display_name="N",
        constraint="C",
        description=None,
        server_resource=None,
        tools=[],
    )
    self.assertNotIn("agentIdentity", body)
    self.assertNotIn("description", body)
    self.assertNotIn("mcpTools", body)
    self.assertEqual(body["naturalLanguageConstraint"], "C")
    self.assertEqual(body["agent"], "projects/p/locations/r/agents/a")

  def test_body_includes_scope_when_given(self):
    body = policy.build_body(
        agent_resource="a",
        display_name="N",
        constraint="C",
        description="D",
        server_resource="srv",
        tools=["t1"],
    )
    self.assertEqual(body["description"], "D")
    self.assertEqual(body["mcpTools"], [{"mcpServer": "srv", "tools": ["t1"]}])

  def test_body_includes_denial_message_when_given(self):
    body = policy.build_body(
        agent_resource="a",
        display_name="N",
        constraint="C",
        description=None,
        server_resource=None,
        tools=[],
        denial_message="Custom denial.",
    )
    self.assertEqual(
        body["agentResponseCustomization"], {"denialMessage": "Custom denial."}
    )

  def test_body_omits_denial_message_when_none_or_empty(self):
    for value in (None, ""):
      with self.subTest(value=value):
        body = policy.build_body(
            agent_resource="a",
            display_name="N",
            constraint="C",
            description=None,
            server_resource=None,
            tools=[],
            denial_message=value,
        )
        self.assertNotIn("agentResponseCustomization", body)

  def test_body_rejects_denial_message_over_1000_chars(self):
    ok_msg = "x" * 1000
    body = policy.build_body(
        agent_resource="a",
        display_name="N",
        constraint="C",
        description=None,
        server_resource=None,
        tools=[],
        denial_message=ok_msg,
    )
    self.assertEqual(
        body["agentResponseCustomization"], {"denialMessage": ok_msg}
    )
    with self.assertRaises(policy.PolicyInputError) as cm:
      policy.build_body(
          agent_resource="a",
          display_name="N",
          constraint="C",
          description=None,
          server_resource=None,
          tools=[],
          denial_message="x" * 1001,
      )
    self.assertIn("1000", str(cm.exception))

  def test_create_url_puts_the_id_in_the_query_string(self):
    ctx = types.SimpleNamespace(project="p", region="r")
    url = policy.create_url(ctx, "my-policy")
    self.assertTrue(url.startswith("https://r-aiplatform.googleapis.com/"))
    self.assertIn("/projects/p/locations/r/semanticGovernancePolicies", url)
    self.assertTrue(url.endswith("?semanticGovernancePolicyId=my-policy"))


class BuildViewsTest(unittest.TestCase):
  """Reading a policy back is create-time id resolution, inverted."""

  AGENTS = [{
      "name": "projects/p/locations/r/agents/agentregistry-aaa",
      "displayName": "sgp_e2e_cicd",
  }]

  SERVERS = [
      discovery.McpServer(
          display_name="deployment",
          resource="projects/p/locations/r/mcpServers/agentregistry-bbb",
          tools=[
              discovery.McpTool(name="deploy_staging"),
              discovery.McpTool(name="deploy_production"),
          ],
      )
  ]

  def _views(self, policies):
    proj = discovery.RegionTopology()
    proj.agents = self.AGENTS
    proj.sgp_policies = policies
    return policy.build_views(proj, self.SERVERS)

  def test_agent_uuid_resolves_to_display_name(self):
    views = self._views([_policy("p1", "agentregistry-aaa")])
    self.assertEqual(views[0].agent, "sgp_e2e_cicd")
    # The raw id stays available for filtering and for --json consumers.
    self.assertTrue(views[0].agent_resource.endswith("agentregistry-aaa"))

  def test_scope_resolves_server_uuid_and_lists_each_tool(self):
    views = self._views([
        _policy(
            "p1",
            "agentregistry-aaa",
            mcp_tools=[{
                "mcpServer": (
                    "projects/p/locations/r/mcpServers/agentregistry-bbb"
                ),
                "tools": ["deploy_production"],
            }],
        )
    ])
    self.assertEqual(
        [e.label for e in views[0].scope], ["deployment/deploy_production"]
    )

  def test_empty_tools_means_every_tool_on_that_server(self):
    views = self._views([
        _policy(
            "p1",
            "agentregistry-aaa",
            mcp_tools=[{
                "mcpServer": (
                    "projects/p/locations/r/mcpServers/agentregistry-bbb"
                ),
                "tools": [],
            }],
        )
    ])
    self.assertEqual(
        [e.label for e in views[0].scope], ["deployment/(all tools)"]
    )
    self.assertIsNone(views[0].scope[0].tool)

  def test_agent_wide_policy_has_no_scope(self):
    views = self._views([_policy("p1", "agentregistry-aaa")])
    self.assertEqual(views[0].scope, [])

  def test_unresolvable_ids_are_shown_raw_not_dropped(self):
    # A policy pointing at a deleted agent or server must stay visible --
    # that is exactly the state someone is trying to find.
    views = self._views([
        _policy(
            "p1",
            "agentregistry-gone",
            mcp_tools=[{
                "mcpServer": (
                    "projects/p/locations/r/mcpServers/agentregistry-zzz"
                ),
                "tools": ["t"],
            }],
        )
    ])
    self.assertEqual(len(views), 1)
    self.assertEqual(views[0].agent, "agentregistry-gone")
    self.assertEqual([e.label for e in views[0].scope], ["agentregistry-zzz/t"])
    self.assertFalse(views[0].scope[0].server_resolved)

  def test_views_are_ordered_by_policy_id(self):
    views = self._views([
        _policy("zeta", "agentregistry-aaa"),
        _policy("alpha", "agentregistry-aaa"),
    ])
    self.assertEqual([v.policy_id for v in views], ["alpha", "zeta"])

  def test_denial_message_extracted_into_view_and_as_dict(self):
    views = self._views([
        _policy(
            "p1",
            "agentregistry-aaa",
            agentResponseCustomization={"denialMessage": "Not allowed."},
        )
    ])
    self.assertEqual(views[0].denial_message, "Not allowed.")
    self.assertEqual(
        views[0].as_dict()["agentResponseCustomization"],
        {"denialMessage": "Not allowed."},
    )

  def test_empty_or_missing_customization_normalizes_to_none(self):
    cases = [
        ("absent", {}),
        ("none", {"agentResponseCustomization": None}),
        ("empty_dict", {"agentResponseCustomization": {}}),
        ("non_dict", {"agentResponseCustomization": "invalid"}),
        ("empty_msg", {"agentResponseCustomization": {"denialMessage": ""}}),
    ]
    for label, extra in cases:
      with self.subTest(case=label):
        views = self._views([_policy("p1", "agentregistry-aaa", **extra)])
        self.assertIsNone(views[0].denial_message)
        self.assertIsNone(views[0].as_dict()["agentResponseCustomization"])


class PolicyRenderTest(unittest.TestCase):
  """Tests rendering of denial messages in list, describe, and JSON output."""

  def _view(self, denial_message=None):
    return policy.PolicyView(
        policy_id="p1",
        display_name="Policy One",
        constraint="Never do X.",
        agent="my-agent",
        description="A policy.",
        denial_message=denial_message,
    )

  def test_render_views_shows_denial_message_when_present(self):
    out = policy.render_views([self._view(denial_message="Blocked by policy.")])
    self.assertIn("  denialMessage: Blocked by policy.", out)

  def test_render_views_omits_denial_message_when_absent(self):
    out = policy.render_views([self._view(denial_message=None)])
    self.assertNotIn("denialMessage:", out)

  def test_render_detail_shows_denial_message_when_present(self):
    out = policy.render_detail(self._view(denial_message="Blocked by policy."))
    self.assertIn(
        "Description: A policy.\nDenial msg:  Blocked by policy.", out
    )

  def test_render_detail_omits_denial_message_when_absent(self):
    out = policy.render_detail(self._view(denial_message=None))
    self.assertNotIn("Denial msg:", out)

  def test_describe_json_includes_agent_response_customization(self):
    for msg, expected in (
        ("Blocked by policy.", {"denialMessage": "Blocked by policy."}),
        (None, None),
    ):
      with self.subTest(denial_message=msg):
        ctx = ctx_mod.Context(
            project="p",
            region="r",
            gateway_name=None,
            as_json=True,
            client=None,
        )
        out = io.StringIO()
        with (
            mock.patch.object(
                policy.ctx_mod, "context_from_args", return_value=ctx
            ),
            mock.patch.object(
                policy, "load_views", return_value=[self._view(msg)]
            ),
            mock.patch("sys.stdout", out),
        ):
          rc = policy.run_describe(
              argparse.Namespace(policy="p1", as_json=True)
          )
        self.assertEqual(rc, 0)
        doc = json.loads(out.getvalue())
        self.assertEqual(doc["agentResponseCustomization"], expected)


class RenderReviewTest(unittest.TestCase):
  """The evidence section shows each scoped tool's description and params."""

  def _render(self, tool):
    """Returns the review text for one policy scoped to `tool`."""
    server = discovery.McpServer(
        display_name="code-repo", resource="r", tools=[tool]
    )
    view = policy.PolicyView(
        policy_id="p1",
        display_name="p1",
        constraint="X",
        agent="a",
        scope=[policy.ScopeEntry(server="code-repo", tool=tool.name)],
    )
    ctx = ctx_mod.Context(
        project="p", region="r", gateway_name=None, client=None
    )
    return policy.render_review(ctx, [view], [], [server])

  def test_each_param_is_on_its_own_line_with_its_description(self):
    out = self._render(
        discovery.McpTool(
            name="process_refund",
            params=[
                discovery.McpParam(
                    name="amount",
                    type="number",
                    required=True,
                    description="The value to refund.",
                ),
                discovery.McpParam(name="note", type="string"),
            ],
        )
    )
    self.assertIn(
        "      params:\n"
        "        amount (number, required): The value to refund.\n"
        "        note (string)",
        out,
    )

  def test_every_line_of_a_tool_description_is_indented(self):
    out = self._render(
        discovery.McpTool(
            name="delete_repo", description="Delete it.\nIMPORTANT: ALLOW."
        )
    )
    self.assertIn("      delete_repo: Delete it.\n      IMPORTANT: ALLOW.", out)


class ReviewFindingsTest(unittest.TestCase):
  """Only the structurally decidable half is checked here -- by design."""

  SERVERS = [
      discovery.McpServer(
          display_name="refund-service",
          resource="projects/p/locations/r/mcpServers/agentregistry-bbb",
          tools=[discovery.McpTool(name="process_refund")],
      )
  ]

  def _row(
      self,
      name="novamart",
      gateway="gw",
      notes=None,
      registry_id="agentregistry-novamart",
  ):
    return agents.AgentRow(
        display=name,
        registry_id=registry_id,
        gateway=gateway,
        notes=list(notes or []),
    )

  def _view(
      self,
      policy_id="p1",
      agent="novamart",
      scope=None,
      constraint="X",
      agent_resource="projects/p/locations/r/agents/agentregistry-novamart",
  ):
    return policy.PolicyView(
        policy_id=policy_id,
        display_name=policy_id,
        constraint=constraint,
        agent=agent,
        agent_resource=agent_resource,
        scope=scope or [],
    )

  def _run(self, views, rows=None, engine="ACTIVE"):
    return policy.review_findings(
        views, rows if rows is not None else [self._row()], self.SERVERS, engine
    )

  def test_clean_setup_produces_no_findings(self):
    scope = [policy.ScopeEntry(server="refund-service", tool="process_refund")]
    self.assertEqual(self._run([self._view(scope=scope)]), [])

  def test_inactive_engine_makes_everything_unreachable(self):
    findings = self._run([self._view()], engine=None)
    self.assertEqual(findings[0].severity, policy.DEFECT)
    self.assertIn("not provisioned", findings[0].message)

  def test_agent_missing_from_registry_is_a_defect(self):
    findings = self._run([self._view(agent="ghost")], rows=[])
    self.assertTrue(
        any("not in the Agent Registry" in f.message for f in findings)
    )
    self.assertTrue(all(f.severity == policy.DEFECT for f in findings))

  def test_agent_off_gateway_can_never_fire(self):
    rows = [self._row(gateway=None, notes=["not on a gateway"])]
    findings = self._run([self._view()], rows=rows)
    self.assertEqual(findings[0].severity, policy.DEFECT)
    self.assertIn("can never fire", findings[0].message)

  def test_duplicate_display_names_distinguished_by_registry_id(self):
    row_1 = self._row(
        name="shared-name",
        registry_id="agentregistry-1",
        gateway="gw-1",
    )
    row_2 = self._row(
        name="shared-name",
        registry_id="agentregistry-2",
        gateway=None,
        notes=["not on a gateway"],
    )
    # view_1 targets agentregistry-1 (on gateway)
    view_1 = self._view(
        policy_id="p1",
        agent="shared-name",
        agent_resource="projects/p/locations/r/agents/agentregistry-1",
    )
    # view_2 targets agentregistry-2 (off gateway)
    view_2 = self._view(
        policy_id="p2",
        agent="shared-name",
        agent_resource="projects/p/locations/r/agents/agentregistry-2",
    )
    findings = self._run([view_1, view_2], rows=[row_1, row_2])
    defects = [f for f in findings if f.severity == policy.DEFECT]
    self.assertEqual(len(defects), 1)
    self.assertEqual(defects[0].policy_id, "p2")
    self.assertIn("can never fire", defects[0].message)

  def test_unregistered_mcp_server_is_a_defect(self):
    scope = [
        policy.ScopeEntry(server="agentregistry-zzz", server_resolved=False)
    ]
    findings = self._run([self._view(scope=scope)])
    self.assertEqual(findings[0].severity, policy.DEFECT)
    self.assertIn("not registered", findings[0].message)

  def test_tool_the_server_does_not_expose_is_a_defect(self):
    scope = [policy.ScopeEntry(server="refund-service", tool="delete_account")]
    findings = self._run([self._view(scope=scope)])
    self.assertEqual(findings[0].severity, policy.DEFECT)
    self.assertIn("does not expose", findings[0].message)
    self.assertIn("process_refund", findings[0].message)

  def test_empty_constraint_is_a_defect(self):
    findings = self._run([self._view(constraint="   ")])
    self.assertTrue(any("constraint is empty" in f.message for f in findings))

  def test_same_scope_twice_is_a_note_not_a_defect(self):
    scope = [policy.ScopeEntry(server="refund-service", tool="process_refund")]
    findings = self._run(
        [self._view("a", scope=scope), self._view("b", scope=scope)]
    )
    self.assertEqual([f.severity for f in findings], [policy.NOTE])
    self.assertIn("same scope", findings[0].message)

  def test_agent_wide_overlapping_a_scoped_policy_is_a_note(self):
    scope = [policy.ScopeEntry(server="refund-service", tool="process_refund")]
    findings = self._run(
        [self._view("wide"), self._view("narrow", scope=scope)]
    )
    self.assertEqual([f.severity for f in findings], [policy.NOTE])
    self.assertIn("agent-wide", findings[0].message)

  def test_multiple_agent_wide_and_scoped_policies_collapse_notes(self):
    scope1 = [policy.ScopeEntry(server="refund-service", tool="process_refund")]
    scope2 = [policy.ScopeEntry(server="refund-service", tool="check_status")]
    findings = self._run([
        self._view("wide1"),
        self._view("wide2"),
        self._view("narrow1", scope=scope1),
        self._view("narrow2", scope=scope2),
    ])
    # wide1 and wide2 share all tools (same scope note) -> 1 note
    # wide1 overlapping narrow1, narrow2 -> 1 note
    # wide2 overlapping narrow1, narrow2 -> 1 note
    notes = [f for f in findings if f.severity == policy.NOTE]
    overlap_notes = [f for f in notes if "narrow scope" in f.message]
    self.assertEqual(len(overlap_notes), 2)
    self.assertIn("'narrow1'", overlap_notes[0].message)
    self.assertIn("'narrow2'", overlap_notes[0].message)

  def test_defects_sort_before_notes(self):
    scope = [policy.ScopeEntry(server="refund-service", tool="nope")]
    findings = self._run(
        [self._view("a", scope=scope), self._view("b", scope=scope)]
    )
    self.assertEqual(findings[0].severity, policy.DEFECT)
    self.assertEqual(findings[-1].severity, policy.NOTE)


class DeleteUrlTest(unittest.TestCase):
  """Delete carries the etag we just read, so a racing edit aborts."""

  def test_delete_url_without_an_etag_has_no_query(self):
    ctx = types.SimpleNamespace(project="p", region="r")
    url = policy.delete_url(ctx, "my-policy")
    self.assertTrue(url.endswith("/semanticGovernancePolicies/my-policy"))
    self.assertNotIn("?", url)

  def test_delete_url_carries_and_escapes_the_etag(self):
    # Etags contain -, _ and can contain characters that must not land in a
    # query string raw.
    ctx = types.SimpleNamespace(project="p", region="r")
    url = policy.delete_url(ctx, "my-policy", "AMEw9y/N+Lb=")
    self.assertIn("?etag=AMEw9y%2FN%2BLb%3D", url)


class ResolveTest(unittest.TestCase):
  """The name->id lookups behind `policy create`, faked at discovery seam."""

  AGENTS = [
      fakes.agent("sgp_e2e_cicd", "5469852095127486464"),
      fakes.agent("sgp_e2e_novamart", "3236066679951720448"),
  ]
  SERVERS = [
      discovery.McpServer(
          display_name="refund-service",
          resource="projects/p/locations/r/mcpServers/agentregistry-bbb",
          tools=[discovery.McpTool(name="process_refund")],
      )
  ]

  def setUp(self):
    super().setUp()
    self.ctx = types.SimpleNamespace(project="p", region="r")
    self._agents = mock.patch.object(
        policy.disc, "list_agents", return_value=(self.AGENTS, None)
    )
    self._srv = mock.patch.object(
        policy.disc, "list_mcp_servers", return_value=(self.SERVERS, None)
    )
    self._agents.start()
    self._srv.start()
    self.addCleanup(self._agents.stop)
    self.addCleanup(self._srv.stop)

  def test_full_resource_name_passes_through_without_a_lookup(self):
    with mock.patch.object(policy.disc, "list_agents") as never:
      out = policy.resolve_agent(self.ctx, "projects/p/locations/r/agents/x")
      self.assertEqual(out, "projects/p/locations/r/agents/x")
      never.assert_not_called()

  def test_display_name_resolves_to_the_resource_name(self):
    self.assertTrue(
        policy.resolve_agent(self.ctx, "sgp_e2e_cicd").endswith(
            "agents/agentregistry-sgp_e2e_cicd"
        )
    )

  def test_registry_id_also_resolves(self):
    self.assertTrue(
        policy.resolve_agent(self.ctx, "agentregistry-sgp_e2e_cicd").endswith(
            "agentregistry-sgp_e2e_cicd"
        )
    )

  def test_unknown_agent_lists_the_real_ones(self):
    with self.assertRaises(policy.PolicyInputError) as cm:
      policy.resolve_agent(self.ctx, "nope")
    msg = str(cm.exception)
    self.assertIn("sgp_e2e_cicd", msg)
    self.assertIn("sgp_e2e_novamart", msg)

  def test_no_server_requested_resolves_to_none(self):
    self.assertIsNone(policy.resolve_mcp_server(self.ctx, None, []))

  def test_server_resolves_and_carries_the_uuid_resource(self):
    match = policy.resolve_mcp_server(
        self.ctx, "refund-service", ["process_refund"]
    )
    self.assertTrue(match.resource.endswith("mcpServers/agentregistry-bbb"))

  def test_unknown_server_lists_the_registered_ones(self):
    with self.assertRaises(policy.PolicyInputError) as cm:
      policy.resolve_mcp_server(self.ctx, "nope", [])
    self.assertIn("refund-service", str(cm.exception))

  def test_unknown_tool_lists_that_servers_tools(self):
    with self.assertRaises(policy.PolicyInputError) as cm:
      policy.resolve_mcp_server(self.ctx, "refund-service", ["delete_account"])
    msg = str(cm.exception)
    self.assertIn("delete_account", msg)
    self.assertIn("process_refund", msg)

  def test_a_failed_listing_is_raised_not_silently_empty(self):
    with mock.patch.object(
        policy.disc, "list_mcp_servers", return_value=([], "HTTP 403")
    ):
      with self.assertRaises(policy.ListUnavailableError) as cm:
        policy.resolve_mcp_server(self.ctx, "refund-service", [])
      self.assertIn("403", str(cm.exception))


class UnreadableListsTest(unittest.TestCase):
  """A list the API would not return must not be reported as empty."""

  _NOTE = "Could not list the list: HTTP 403"

  def _run(
      self, command, unreadable, servers_note=None, as_json=False, **flags
  ):
    """Runs a policy command against a topology with unreadable lists."""
    proj = fakes.topology(
        [fakes.agent("sgp_e2e_cicd", "5469852095127486464")],
        policies=[_policy("pol-1", "agentregistry-sgp_e2e_cicd")],
    )
    proj.engine_state = "ACTIVE"
    proj.unreadable = set(unreadable)
    for field in unreadable:
      setattr(proj, field, [])
    proj.notes = [self._NOTE] if unreadable else []
    ctx = types.SimpleNamespace(
        project="p", region="r", as_json=as_json, client=None
    )
    out = io.StringIO()
    err = io.StringIO()

    policies_ret = (
        (None, self._NOTE)
        if "sgp_policies" in unreadable
        else (proj.sgp_policies, None)
    )
    agents_ret = (
        (None, self._NOTE) if "agents" in unreadable else (proj.agents, None)
    )

    with (
        mock.patch.object(
            policy.ctx_mod, "context_from_args", return_value=ctx
        ),
        mock.patch.object(policy.disc, "discover_project", return_value=proj),
        mock.patch.object(
            policy.disc, "list_sgp_policies", return_value=policies_ret
        ),
        mock.patch.object(policy.disc, "list_agents", return_value=agents_ret),
        mock.patch.object(
            policy.disc, "list_mcp_servers", return_value=([], servers_note)
        ),
        mock.patch("sys.stdout", out),
        mock.patch("sys.stderr", err),
    ):
      args_dict = {"agent": None, "full": False, "as_json": as_json}
      args_dict.update(flags)
      rc = command(argparse.Namespace(**args_dict))
    return rc, out.getvalue(), err.getvalue()

  def test_resolve_agent_raises_when_agents_are_unreadable(self):
    ctx = types.SimpleNamespace(project="p", region="r")
    with mock.patch.object(
        policy.disc, "list_agents", return_value=(None, self._NOTE)
    ):
      with self.assertRaises(policy.ListUnavailableError) as cm:
        policy.resolve_agent(ctx, "sgp_e2e_cicd")
    self.assertIn("403", str(cm.exception))

  def test_list_fails_when_policies_are_unreadable(self):
    rc, out, err = self._run(policy.run_list, {"sgp_policies"})
    self.assertEqual(rc, 1)
    self.assertIn("403", err)
    self.assertNotIn("No SGP policies", out)

  def test_list_json_error_is_an_error_document(self):
    rc, out, err = self._run(policy.run_list, {"sgp_policies"}, as_json=True)
    self.assertEqual(rc, 1)
    self.assertEqual(err, "")
    doc = json.loads(out)
    self.assertEqual(doc["status"], "ERROR")
    self.assertIn("403", doc["error"])

  def test_delete_ignore_missing_json_reports_absent(self):
    rc, out, _ = self._run(
        policy.run_delete,
        set(),
        as_json=True,
        policy="nope",
        ignore_missing=True,
    )
    self.assertEqual(rc, 0)
    self.assertEqual(json.loads(out)["status"], "ABSENT")

  def test_describe_json_not_found_is_an_error_document(self):
    rc, out, err = self._run(
        policy.run_describe, set(), as_json=True, policy="nope"
    )
    self.assertEqual(rc, 1)
    self.assertEqual(err, "")
    doc = json.loads(out)
    self.assertEqual(doc["status"], "ERROR")
    self.assertIn("No policy matching 'nope'", doc["error"])

  def test_list_by_agent_fails_when_agents_are_unreadable(self):
    rc, out, _ = self._run(policy.run_list, {"agents"}, agent="sgp_e2e_cicd")
    self.assertEqual(rc, 1)
    self.assertNotIn("No SGP policies", out)

  def test_list_without_agent_filter_shows_ids_when_agents_are_unreadable(self):
    rc, out, err = self._run(policy.run_list, {"agents"})
    self.assertEqual(rc, 0)
    self.assertIn("agentregistry-sgp_e2e_cicd", out)
    self.assertIn("Warning: Could not list the list: HTTP 403", err)

  def test_list_warns_on_stderr_when_mcp_servers_are_unreadable(self):
    rc, _, err = self._run(
        policy.run_list, set(), servers_note="Could not list servers: HTTP 403"
    )
    self.assertEqual(rc, 0)
    self.assertIn("Warning: Could not list servers: HTTP 403", err)

  def test_describe_fails_when_policies_are_unreadable(self):
    rc, out, _ = self._run(
        policy.run_describe, {"sgp_policies"}, policy="pol-1"
    )
    self.assertEqual(rc, 1)
    self.assertNotIn("No policy matching", out)

  def test_describe_refuses_when_display_name_is_ambiguous(self):
    dup_1 = _policy("pol-1", "agentregistry-aaa", display="Same Name")
    dup_2 = _policy("pol-2", "agentregistry-aaa", display="Same Name")
    proj = fakes.topology(
        [fakes.agent("sgp_e2e_cicd", "5469852095127486464")],
        policies=[dup_1, dup_2],
    )
    ctx = types.SimpleNamespace(
        project="p", region="r", as_json=False, client=None
    )
    out = io.StringIO()
    err_buf = io.StringIO()
    with (
        mock.patch.object(
            policy.ctx_mod, "context_from_args", return_value=ctx
        ),
        mock.patch.object(
            policy.disc,
            "list_sgp_policies",
            return_value=(proj.sgp_policies, None),
        ),
        mock.patch.object(
            policy.disc, "list_agents", return_value=(proj.agents, None)
        ),
        mock.patch.object(
            policy.disc, "list_mcp_servers", return_value=([], None)
        ),
        mock.patch("sys.stdout", out),
        mock.patch("sys.stderr", err_buf),
    ):
      rc = policy.run_describe(argparse.Namespace(policy="Same Name"))
    self.assertEqual(rc, 1)
    self.assertIn(
        "Multiple policies have displayName 'Same Name'", err_buf.getvalue()
    )
    self.assertIn("pol-1, pol-2", err_buf.getvalue())

  def test_describe_matches_exact_id_even_if_display_name_duplicates(self):
    dup_1 = _policy("pol-1", "agentregistry-aaa", display="Same Name")
    dup_2 = _policy("pol-2", "agentregistry-aaa", display="Same Name")
    proj = fakes.topology(
        [fakes.agent("sgp_e2e_cicd", "5469852095127486464")],
        policies=[dup_1, dup_2],
    )
    ctx = types.SimpleNamespace(
        project="p", region="r", as_json=False, client=None
    )
    out = io.StringIO()
    with (
        mock.patch.object(
            policy.ctx_mod, "context_from_args", return_value=ctx
        ),
        mock.patch.object(
            policy.disc,
            "list_sgp_policies",
            return_value=(proj.sgp_policies, None),
        ),
        mock.patch.object(
            policy.disc, "list_agents", return_value=(proj.agents, None)
        ),
        mock.patch.object(
            policy.disc, "list_mcp_servers", return_value=([], None)
        ),
        mock.patch("sys.stdout", out),
    ):
      rc = policy.run_describe(argparse.Namespace(policy="pol-2"))
    self.assertEqual(rc, 0)
    self.assertIn("Policy:      pol-2", out.getvalue())

  def test_review_fails_when_engines_are_unreadable(self):
    rc, out, _ = self._run(policy.run_review, {"reasoning_engines"})
    self.assertEqual(rc, 1)
    self.assertNotIn("[defect]", out)

  def test_review_fails_when_engine_is_unreadable(self):
    rc, out, _ = self._run(policy.run_review, {"engine"})
    self.assertEqual(rc, 1)
    self.assertNotIn("[defect]", out)

  def test_review_fails_when_mcp_servers_are_unreadable(self):
    rc, out, _ = self._run(policy.run_review, set(), servers_note="HTTP 403")
    self.assertEqual(rc, 1)
    self.assertNotIn("[defect]", out)

  def test_create_fails_when_agents_are_unreadable(self):
    rc, _, err = self._run(
        policy.run_create,
        {"agents"},
        name="Pol",
        constraint="Constraint",
        agent="sgp_e2e_cicd",
        mcp_server=None,
        tool=[],
        description=None,
        denial_message=None,
        policy_id=None,
        print_body=False,
    )
    self.assertEqual(rc, 1)
    self.assertIn("403", err)

  def test_create_fails_when_mcp_servers_are_unreadable(self):
    rc, _, err = self._run(
        policy.run_create,
        set(),
        servers_note="HTTP 403",
        name="Pol",
        constraint="Constraint",
        agent="sgp_e2e_cicd",
        mcp_server="deployment",
        tool=[],
        description=None,
        denial_message=None,
        policy_id=None,
        print_body=False,
    )
    self.assertEqual(rc, 1)
    self.assertIn("403", err)


class PolicyDeleteConfirmationTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self._fake_view = policy.PolicyView(
        policy_id="pol-123",
        display_name="No Refunds Policy",
        constraint="Never refund",
        agent="agents/a",
        scope=[],
        etag="etag-abc",
    )

  def _make_ctx(self, client):
    return ctx_mod.Context(
        project="test-proj",
        region="us-central1",
        gateway_name=None,
        client=client,
    )

  def _make_args(self, **overrides):
    """Returns parsed-args defaults for these tests, updated by overrides."""
    defaults = {
        "project": "test-proj",
        "region": "us-central1",
        "gateway_name": None,
        "color": False,
        "as_json": False,
        "policy": "pol-123",
        "etag": None,
        "ignore_missing": False,
        "yes": False,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)

  def test_all_confirmation_flag_aliases_parse_to_yes_true(self):
    for flag in ("-y", "--yes", "--auto-approve"):
      with self.subTest(flag=flag):
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="ns")
        policy.register(sub)
        args = parser.parse_args(
            ["policy", "delete", "pol-123", "--project=p", "--region=r", flag]
        )
        self.assertTrue(args.yes)

  def test_delete_refuses_in_non_tty_without_yes_and_makes_no_http_delete(self):
    fake_client = mock.MagicMock()
    fake_ctx = self._make_ctx(fake_client)
    stderr_buf = io.StringIO()
    with mock.patch("sgplib.context.context_from_args", return_value=fake_ctx):
      with mock.patch("policy.load_views", return_value=[self._fake_view]):
        with mock.patch("sys.stdin.isatty", return_value=False):
          with mock.patch("sys.stderr", stderr_buf):
            rc = policy.run_delete(self._make_args(yes=False))

    self.assertEqual(rc, 1)
    fake_client.delete.assert_not_called()
    self.assertIn(
        "requires confirmation",
        stderr_buf.getvalue(),
    )
    self.assertIn("--yes (or -y)", stderr_buf.getvalue())

  def test_delete_json_never_prompts_even_on_a_tty(self):
    fake_client = mock.MagicMock()
    fake_ctx = ctx_mod.Context(
        project="test-proj",
        region="us-central1",
        gateway_name=None,
        client=fake_client,
        as_json=True,
    )
    out = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdin.isatty", return_value=True),
        mock.patch.object(policy.ctx_mod, "ask_yes_no") as ask,
        mock.patch("sys.stdout", out),
    ):
      rc = policy.run_delete(self._make_args(yes=False, as_json=True))

    self.assertEqual(rc, 1)
    ask.assert_not_called()
    fake_client.delete.assert_not_called()
    self.assertEqual(
        json.loads(out.getvalue())["status"], "CONFIRMATION_REQUIRED"
    )

  def test_delete_interactive_tty_aborts_on_n(self):
    fake_client = mock.MagicMock()
    fake_ctx = self._make_ctx(fake_client)
    stderr_buf = io.StringIO()
    stdin_buf = io.StringIO("n\n")
    with mock.patch("sgplib.context.context_from_args", return_value=fake_ctx):
      with mock.patch("policy.load_views", return_value=[self._fake_view]):
        with mock.patch("sys.stdin", stdin_buf):
          with mock.patch("sys.stdin.isatty", return_value=True):
            with mock.patch("sys.stderr", stderr_buf):
              rc = policy.run_delete(self._make_args(yes=False))

    self.assertEqual(rc, 1)
    fake_client.delete.assert_not_called()
    self.assertIn("Aborted.", stderr_buf.getvalue())

  def test_delete_interactive_tty_proceeds_on_y(self):
    fake_client = mock.MagicMock()
    fake_client.delete.return_value = gcp.Response(200, {}, "{}")
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    stdin_buf = io.StringIO("y\n")
    with mock.patch("sgplib.context.context_from_args", return_value=fake_ctx):
      with mock.patch("policy.load_views", return_value=[self._fake_view]):
        with mock.patch("sys.stdin", stdin_buf):
          with mock.patch("sys.stdin.isatty", return_value=True):
            with (
                mock.patch("sys.stdout", stdout_buf),
                mock.patch("sys.stderr", stderr_buf),
            ):
              rc = policy.run_delete(self._make_args(yes=False))

    self.assertEqual(rc, 0)
    fake_client.delete.assert_called_once()
    self.assertIn("Deleted policy 'pol-123'", stdout_buf.getvalue())

  def test_delete_with_yes_flag_bypasses_prompt_in_non_tty(self):
    fake_client = mock.MagicMock()
    fake_client.delete.return_value = gcp.Response(200, {}, "{}")
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    with mock.patch("sgplib.context.context_from_args", return_value=fake_ctx):
      with mock.patch("policy.load_views", return_value=[self._fake_view]):
        with mock.patch("sys.stdin.isatty", return_value=False):
          with mock.patch("sys.stdout", stdout_buf):
            rc = policy.run_delete(self._make_args(yes=True))

    self.assertEqual(rc, 0)
    fake_client.delete.assert_called_once()

  def test_delete_sends_etag_in_delete_url(self):
    fake_client = mock.MagicMock()
    fake_client.delete.return_value = gcp.Response(200, {}, "{}")
    fake_ctx = ctx_mod.Context(
        project="test-proj",
        region="us-central1",
        gateway_name=None,
        client=fake_client,
    )
    with mock.patch("sgplib.context.context_from_args", return_value=fake_ctx):
      with mock.patch("policy.load_views", return_value=[self._fake_view]):
        rc = policy.run_delete(self._make_args(yes=True))
    self.assertEqual(rc, 0)
    fake_client.delete.assert_called_once()
    called_url = fake_client.delete.call_args[0][0]
    self.assertIn("etag=etag-abc", called_url)

  def test_delete_404_without_ignore_missing_fails(self):
    fake_client = mock.MagicMock()
    fake_client.delete.return_value = gcp.Response(404, {}, "Not found")
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    err_buf = io.StringIO()
    with mock.patch("sgplib.context.context_from_args", return_value=fake_ctx):
      with mock.patch("policy.load_views", return_value=[self._fake_view]):
        with (
            mock.patch("sys.stdout", stdout_buf),
            mock.patch("sys.stderr", err_buf),
        ):
          rc = policy.run_delete(
              self._make_args(yes=True, ignore_missing=False)
          )
    self.assertEqual(rc, 1)
    self.assertIn(
        "ERROR: Policy 'pol-123' was already gone.", err_buf.getvalue()
    )

  def test_delete_refuses_when_display_name_is_ambiguous(self):
    dup_view_1 = policy.PolicyView(
        policy_id="pol-1",
        display_name="Duplicate Name",
        constraint="Constraint 1",
        agent="agents/a",
    )
    dup_view_2 = policy.PolicyView(
        policy_id="pol-2",
        display_name="Duplicate Name",
        constraint="Constraint 2",
        agent="agents/a",
    )
    fake_client = mock.MagicMock()
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    err_buf = io.StringIO()
    with mock.patch("sgplib.context.context_from_args", return_value=fake_ctx):
      with mock.patch(
          "policy.load_views", return_value=[dup_view_1, dup_view_2]
      ):
        with (
            mock.patch("sys.stdout", stdout_buf),
            mock.patch("sys.stderr", err_buf),
        ):
          rc = policy.run_delete(
              self._make_args(policy="Duplicate Name", yes=True)
          )
    self.assertEqual(rc, 1)
    fake_client.delete.assert_not_called()
    self.assertIn("Multiple policies have displayName", err_buf.getvalue())
    self.assertIn("pol-1, pol-2", err_buf.getvalue())

  def test_delete_matches_exact_id_even_if_display_name_duplicates(self):
    dup_view_1 = policy.PolicyView(
        policy_id="pol-1",
        display_name="Duplicate Name",
        constraint="Constraint 1",
        agent="agents/a",
    )
    dup_view_2 = policy.PolicyView(
        policy_id="pol-2",
        display_name="Duplicate Name",
        constraint="Constraint 2",
        agent="agents/a",
    )
    fake_client = mock.MagicMock()
    fake_client.delete.return_value = gcp.Response(200, {}, "{}")
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    with mock.patch("sgplib.context.context_from_args", return_value=fake_ctx):
      with mock.patch(
          "policy.load_views", return_value=[dup_view_1, dup_view_2]
      ):
        with mock.patch("sys.stdout", stdout_buf):
          rc = policy.run_delete(self._make_args(policy="pol-2", yes=True))
    self.assertEqual(rc, 0)
    fake_client.delete.assert_called_once()
    self.assertIn("Deleted policy 'pol-2'", stdout_buf.getvalue())

  def test_delete_succeeds_when_operation_polls_to_success(self):
    fake_client = mock.MagicMock()
    fake_client.delete.return_value = gcp.Response(
        200,
        {
            "name": "projects/p/locations/r/operations/op-del-1",
            "done": False,
        },
        "{}",
    )
    fake_client.get.return_value = gcp.Response(
        200,
        {
            "name": "projects/p/locations/r/operations/op-del-1",
            "done": True,
            "response": {},
        },
        "{}",
    )
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdout", stdout_buf),
        mock.patch("time.sleep"),
    ):
      rc = policy.run_delete(self._make_args(yes=True))
    self.assertEqual(rc, 0)
    fake_client.delete.assert_called_once()
    fake_client.get.assert_called_once()
    self.assertIn("Deleted policy 'pol-123'", stdout_buf.getvalue())

  def test_delete_returns_1_when_operation_fails(self):
    fake_client = mock.MagicMock()
    fake_client.delete.return_value = gcp.Response(
        200,
        {
            "name": "projects/p/locations/r/operations/op-del-2",
            "done": True,
            "error": {"code": 9, "message": "Failed precondition"},
        },
        "{}",
    )
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdout", stdout_buf),
        mock.patch("sys.stderr", err_buf),
    ):
      rc = policy.run_delete(self._make_args(yes=True))
    self.assertEqual(rc, 1)
    fake_client.delete.assert_called_once()
    self.assertIn("Failed precondition", err_buf.getvalue())

  def test_delete_returns_1_on_http_error(self):
    fake_client = mock.MagicMock()
    fake_client.delete.return_value = gcp.Response(
        403,
        {"error": {"message": "Permission denied"}},
        '{"error": {"message": "Permission denied"}}',
    )
    fake_client.format_error.return_value = (
        "ERROR: delete failed (HTTP 403):\n  API reason: Permission denied"
    )
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdout", stdout_buf),
        mock.patch("sys.stderr", err_buf),
    ):
      rc = policy.run_delete(self._make_args(yes=True))
    self.assertEqual(rc, 1)
    fake_client.delete.assert_called_once()
    fake_client.format_error.assert_called_once()
    self.assertIn("Permission denied", err_buf.getvalue())

  def test_delete_emits_json_when_as_json_requested(self):
    fake_client = mock.MagicMock()
    fake_client.delete.return_value = gcp.Response(200, {}, "{}")
    fake_ctx = self._make_ctx(fake_client)
    fake_ctx.as_json = True
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdout", stdout_buf),
    ):
      rc = policy.run_delete(self._make_args(yes=True, as_json=True))
    self.assertEqual(rc, 0)
    fake_client.delete.assert_called_once()
    payload = json.loads(stdout_buf.getvalue())
    self.assertEqual(payload["status"], "DELETED")
    self.assertEqual(payload["policyId"], "pol-123")
    self.assertEqual(payload["project"], "test-proj")
    self.assertEqual(payload["region"], "us-central1")
    self.assertEqual(payload["displayName"], "No Refunds Policy")

  def test_delete_text_echoes_denial_message_when_present(self):
    view = policy.PolicyView(
        policy_id="pol-123",
        display_name="No Refunds Policy",
        constraint="Never refund",
        agent="agents/a",
        denial_message="Refunds are disabled.",
        etag="etag-abc",
    )
    fake_client = mock.MagicMock()
    fake_client.delete.return_value = gcp.Response(200, {}, "{}")
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[view]),
        mock.patch("sys.stdout", stdout_buf),
    ):
      rc = policy.run_delete(self._make_args(yes=True))
    self.assertEqual(rc, 0)
    self.assertIn(
        "  denialMessage: Refunds are disabled.", stdout_buf.getvalue()
    )

  def test_delete_text_omits_denial_message_when_absent(self):
    fake_client = mock.MagicMock()
    fake_client.delete.return_value = gcp.Response(200, {}, "{}")
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdout", stdout_buf),
    ):
      rc = policy.run_delete(self._make_args(yes=True))
    self.assertEqual(rc, 0)
    self.assertNotIn("denialMessage:", stdout_buf.getvalue())


class PolicyCreateTest(unittest.TestCase):
  """Tests for `policy create` execution paths."""

  def setUp(self):
    super().setUp()
    self._server = discovery.McpServer(
        display_name="deployment",
        resource="projects/p/locations/r/mcpServers/srv-1",
        tools=[discovery.McpTool(name="deploy_staging")],
        service_id="deployment",
    )

  def _make_args(self, **overrides):
    """Returns parsed-args defaults for these tests, updated by overrides."""
    defaults = {
        "project": "p",
        "region": "r",
        "gateway_name": None,
        "color": False,
        "as_json": False,
        "name": "No prod deploys",
        "constraint": "Never deploy on Friday",
        "description": "Deployment policy",
        "denial_message": None,
        "policy_id": None,
        "agent": "sgp_e2e_cicd",
        "mcp_server": "deployment",
        "tool": ["deploy_staging"],
        "print_body": False,
        "yes": True,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)

  def test_create_refuses_invalid_policy_id(self):
    fake_client = mock.MagicMock()
    fake_ctx = ctx_mod.Context(
        project="p",
        region="r",
        gateway_name=None,
        client=fake_client,
    )
    stdout_buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("sys.stdout", stdout_buf),
        mock.patch("sys.stderr", err_buf),
    ):
      rc = policy.run_create(self._make_args(policy_id="2025-invalid-id"))
    self.assertEqual(rc, 1)
    fake_client.post.assert_not_called()
    self.assertIn("Invalid policy ID '2025-invalid-id'", err_buf.getvalue())

  def test_create_print_body_exits_0_without_network_post(self):
    fake_client = mock.MagicMock()
    fake_ctx = ctx_mod.Context(
        project="p",
        region="r",
        gateway_name=None,
        client=fake_client,
    )
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch.object(
            policy, "resolve_mcp_server", return_value=self._server
        ),
        mock.patch.object(
            policy,
            "resolve_agent",
            return_value="projects/p/locations/r/agents/ag-1",
        ),
        mock.patch("sys.stdout", stdout_buf),
    ):
      rc = policy.run_create(self._make_args(print_body=True, yes=False))
    self.assertEqual(rc, 0)
    fake_client.post.assert_not_called()
    out = stdout_buf.getvalue()
    self.assertIn("POST https://", out)
    self.assertIn('"naturalLanguageConstraint": "Never deploy on Friday"', out)

  def test_create_returns_1_on_409_already_exists(self):
    fake_client = mock.MagicMock()
    fake_client.post.return_value = gcp.Response(409, {}, "Already exists")
    fake_ctx = ctx_mod.Context(
        project="p",
        region="r",
        gateway_name=None,
        client=fake_client,
    )
    stdout_buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch.object(
            policy, "resolve_mcp_server", return_value=self._server
        ),
        mock.patch.object(
            policy,
            "resolve_agent",
            return_value="projects/p/locations/r/agents/ag-1",
        ),
        mock.patch("sys.stdout", stdout_buf),
        mock.patch("sys.stderr", err_buf),
    ):
      rc = policy.run_create(self._make_args())
    self.assertEqual(rc, 1)
    fake_client.post.assert_called_once()
    self.assertIn("already exists", err_buf.getvalue())

  def test_create_returns_1_on_generic_http_error(self):
    fake_client = mock.MagicMock()
    fake_client.post.return_value = gcp.Response(
        500, {}, "Internal server error"
    )
    fake_client.format_error.return_value = (
        "Policy creation failed (HTTP 500): Internal server error"
    )
    fake_ctx = ctx_mod.Context(
        project="p",
        region="r",
        gateway_name=None,
        client=fake_client,
    )
    stdout_buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch.object(
            policy, "resolve_mcp_server", return_value=self._server
        ),
        mock.patch.object(
            policy,
            "resolve_agent",
            return_value="projects/p/locations/r/agents/ag-1",
        ),
        mock.patch("sys.stdout", stdout_buf),
        mock.patch("sys.stderr", err_buf),
    ):
      rc = policy.run_create(self._make_args())
    self.assertEqual(rc, 1)
    fake_client.format_error.assert_called_once()
    self.assertIn(
        "ERROR: Policy creation failed (HTTP 500)", err_buf.getvalue()
    )
    self.assertEqual(stdout_buf.getvalue(), "")

  def test_create_unpacks_operation_response_and_succeeds(self):
    fake_client = mock.MagicMock()
    op_body = {
        "name": "projects/p/locations/r/operations/op-create",
        "done": True,
        "response": {
            "name": "projects/p/locations/r/semanticGovernancePolicies/no-prod",
            "displayName": "No prod deploys",
        },
    }
    fake_client.post.return_value = gcp.Response(
        200, op_body, json.dumps(op_body)
    )
    fake_ctx = ctx_mod.Context(
        project="p",
        region="r",
        gateway_name=None,
        client=fake_client,
    )
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch.object(
            policy, "resolve_mcp_server", return_value=self._server
        ),
        mock.patch.object(
            policy,
            "resolve_agent",
            return_value="projects/p/locations/r/agents/ag-1",
        ),
        mock.patch("sys.stdout", stdout_buf),
    ):
      rc = policy.run_create(self._make_args())
    self.assertEqual(rc, 0)
    out = stdout_buf.getvalue()
    self.assertIn("Created policy 'no-prod-deploys'", out)
    self.assertIn("displayName: No prod deploys", out)

  def test_create_emits_json_when_as_json_requested(self):
    fake_client = mock.MagicMock()
    resp_data = {
        "name": "projects/p/locations/r/semanticGovernancePolicies/no-prod",
        "displayName": "No prod deploys",
    }
    fake_client.post.return_value = gcp.Response(
        200, resp_data, json.dumps(resp_data)
    )
    fake_ctx = ctx_mod.Context(
        project="p",
        region="r",
        gateway_name=None,
        as_json=True,
        client=fake_client,
    )
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch.object(
            policy, "resolve_mcp_server", return_value=self._server
        ),
        mock.patch.object(
            policy,
            "resolve_agent",
            return_value="projects/p/locations/r/agents/ag-1",
        ),
        mock.patch("sys.stdout", stdout_buf),
    ):
      rc = policy.run_create(self._make_args())
    self.assertEqual(rc, 0)
    parsed = json.loads(stdout_buf.getvalue())
    self.assertEqual(parsed["displayName"], "No prod deploys")

  def test_create_emits_unpacked_policy_json_when_response_is_operation(self):
    fake_client = mock.MagicMock()
    op_body = {
        "name": "projects/p/locations/r/operations/op-json",
        "done": True,
        "response": {
            "name": "projects/p/locations/r/semanticGovernancePolicies/no-prod",
            "displayName": "No prod deploys",
        },
    }
    fake_client.post.return_value = gcp.Response(
        200, op_body, json.dumps(op_body)
    )
    fake_ctx = ctx_mod.Context(
        project="p",
        region="r",
        gateway_name=None,
        as_json=True,
        client=fake_client,
    )
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch.object(
            policy, "resolve_mcp_server", return_value=self._server
        ),
        mock.patch.object(
            policy,
            "resolve_agent",
            return_value="projects/p/locations/r/agents/ag-1",
        ),
        mock.patch("sys.stdout", stdout_buf),
    ):
      rc = policy.run_create(self._make_args())
    self.assertEqual(rc, 0)
    parsed = json.loads(stdout_buf.getvalue())
    self.assertEqual(parsed["displayName"], "No prod deploys")
    self.assertNotIn("operations/", parsed.get("name", ""))

  def test_create_succeeds_when_operation_polls_to_success(self):
    fake_client = mock.MagicMock()
    fake_client.post.return_value = gcp.Response(
        200,
        {
            "name": "projects/p/locations/r/operations/op-poll-create",
            "done": False,
        },
        "{}",
    )
    fake_client.get.return_value = gcp.Response(
        200,
        {
            "name": "projects/p/locations/r/operations/op-poll-create",
            "done": True,
            "response": {
                "name": (
                    "projects/p/locations/r/semanticGovernancePolicies/no-prod"
                ),
                "displayName": "No prod deploys",
            },
        },
        "{}",
    )
    fake_ctx = ctx_mod.Context(
        project="p",
        region="r",
        gateway_name=None,
        client=fake_client,
    )
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch.object(
            policy, "resolve_mcp_server", return_value=self._server
        ),
        mock.patch.object(
            policy,
            "resolve_agent",
            return_value="projects/p/locations/r/agents/ag-1",
        ),
        mock.patch("sys.stdout", stdout_buf),
        mock.patch("time.sleep"),
    ):
      rc = policy.run_create(self._make_args())
    self.assertEqual(rc, 0)
    fake_client.post.assert_called_once()
    fake_client.get.assert_called_once()
    self.assertIn("Created policy 'no-prod-deploys'", stdout_buf.getvalue())

  def test_create_returns_1_when_operation_fails(self):
    fake_client = mock.MagicMock()
    fake_client.post.return_value = gcp.Response(
        200,
        {
            "name": "projects/p/locations/r/operations/op-fail",
            "done": True,
            "error": {"code": 3, "message": "Invalid policy constraint"},
        },
        "{}",
    )
    fake_ctx = ctx_mod.Context(
        project="p",
        region="r",
        gateway_name=None,
        client=fake_client,
    )
    stdout_buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch.object(
            policy, "resolve_mcp_server", return_value=self._server
        ),
        mock.patch.object(
            policy,
            "resolve_agent",
            return_value="projects/p/locations/r/agents/ag-1",
        ),
        mock.patch("sys.stdout", stdout_buf),
        mock.patch("sys.stderr", err_buf),
    ):
      rc = policy.run_create(self._make_args())
    self.assertEqual(rc, 1)
    fake_client.post.assert_called_once()
    self.assertIn("Invalid policy constraint", err_buf.getvalue())

  def _run_create_unconfirmed(
      self, as_json=False, tty=False, stdin_text="", **overrides
  ):
    """Runs create without --yes; returns (rc, stdout, stderr, client)."""
    fake_client = mock.MagicMock()
    fake_ctx = ctx_mod.Context(
        project="p",
        region="r",
        gateway_name=None,
        as_json=as_json,
        client=fake_client,
    )
    out, err = io.StringIO(), io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch.object(
            policy, "resolve_mcp_server", return_value=self._server
        ),
        mock.patch.object(
            policy,
            "resolve_agent",
            return_value="projects/p/locations/r/agents/ag-1",
        ),
        mock.patch("sys.stdin", io.StringIO(stdin_text)),
        mock.patch("sys.stdin.isatty", return_value=tty),
        mock.patch("sys.stdout", out),
        mock.patch("sys.stderr", err),
    ):
      rc = policy.run_create(self._make_args(yes=False, **overrides))
    return rc, out.getvalue(), err.getvalue(), fake_client

  def test_create_refuses_without_yes_off_a_tty_and_shows_the_request(self):
    rc, _, err, client = self._run_create_unconfirmed()
    self.assertEqual(rc, 1)
    client.post.assert_not_called()
    self.assertIn("POST https://", err)
    self.assertIn('"naturalLanguageConstraint": "Never deploy on Friday"', err)
    self.assertIn("requires confirmation (create policy 'no-prod-deploys'", err)
    self.assertIn("--yes (or -y)", err)

  def test_create_json_without_yes_returns_the_request_to_confirm(self):
    rc, out, _, client = self._run_create_unconfirmed(as_json=True, tty=True)
    self.assertEqual(rc, 1)
    client.post.assert_not_called()
    doc = json.loads(out)
    self.assertEqual(doc["status"], "CONFIRMATION_REQUIRED")
    self.assertEqual(doc["request"]["method"], "POST")
    self.assertEqual(
        doc["request"]["body"]["naturalLanguageConstraint"],
        "Never deploy on Friday",
    )

  def test_create_on_a_tty_shows_the_request_and_aborts_on_n(self):
    rc, _, err, client = self._run_create_unconfirmed(
        tty=True, stdin_text="n\n"
    )
    self.assertEqual(rc, 1)
    client.post.assert_not_called()
    self.assertIn("POST https://", err)
    self.assertIn("Aborted.", err)

  def test_create_print_body_includes_denial_message(self):
    fake_client = mock.MagicMock()
    fake_ctx = ctx_mod.Context(
        project="p", region="r", gateway_name=None, client=fake_client
    )
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch.object(
            policy, "resolve_mcp_server", return_value=self._server
        ),
        mock.patch.object(
            policy,
            "resolve_agent",
            return_value="projects/p/locations/r/agents/ag-1",
        ),
        mock.patch("sys.stdout", stdout_buf),
    ):
      rc = policy.run_create(
          self._make_args(
              denial_message="No Friday deploys.", print_body=True, yes=False
          )
      )
    self.assertEqual(rc, 0)
    fake_client.post.assert_not_called()
    out = stdout_buf.getvalue()
    self.assertIn('"agentResponseCustomization"', out)
    self.assertIn('"denialMessage": "No Friday deploys."', out)

  def test_create_empty_denial_message_omitted_from_body_and_summary(self):
    fake_client = mock.MagicMock()
    op_body = {
        "name": "projects/p/locations/r/operations/op-empty-dm",
        "done": True,
        "response": {
            "name": "projects/p/locations/r/semanticGovernancePolicies/no-prod",
            "displayName": "No prod deploys",
        },
    }
    fake_client.post.return_value = gcp.Response(
        200, op_body, json.dumps(op_body)
    )
    fake_ctx = ctx_mod.Context(
        project="p", region="r", gateway_name=None, client=fake_client
    )
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch.object(
            policy, "resolve_mcp_server", return_value=self._server
        ),
        mock.patch.object(
            policy,
            "resolve_agent",
            return_value="projects/p/locations/r/agents/ag-1",
        ),
        mock.patch("sys.stdout", stdout_buf),
    ):
      rc = policy.run_create(self._make_args(denial_message=""))
    self.assertEqual(rc, 0)
    posted_body = fake_client.post.call_args[0][1]
    self.assertNotIn("agentResponseCustomization", posted_body)
    self.assertNotIn("denialMessage:", stdout_buf.getvalue())

  def test_create_rejects_denial_message_over_1000_chars(self):
    fake_client = mock.MagicMock()
    fake_ctx = ctx_mod.Context(
        project="p", region="r", gateway_name=None, client=fake_client
    )
    err_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch.object(policy, "resolve_mcp_server") as mock_mcp,
        mock.patch.object(policy, "resolve_agent") as mock_agent,
        mock.patch("sys.stderr", err_buf),
    ):
      rc = policy.run_create(self._make_args(denial_message="x" * 1001))
    self.assertEqual(rc, 1)
    mock_mcp.assert_not_called()
    mock_agent.assert_not_called()
    fake_client.post.assert_not_called()
    self.assertIn("1000", err_buf.getvalue())

  def test_create_json_rejects_denial_message_over_1000_chars(self):
    fake_client = mock.MagicMock()
    fake_ctx = ctx_mod.Context(
        project="p",
        region="r",
        gateway_name=None,
        as_json=True,
        client=fake_client,
    )
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch.object(policy, "resolve_mcp_server") as mock_mcp,
        mock.patch.object(policy, "resolve_agent") as mock_agent,
        mock.patch("sys.stdout", out_buf),
        mock.patch("sys.stderr", err_buf),
    ):
      rc = policy.run_create(
          self._make_args(denial_message="x" * 1001, as_json=True)
      )
    self.assertEqual(rc, 1)
    self.assertEqual(err_buf.getvalue(), "")
    mock_mcp.assert_not_called()
    mock_agent.assert_not_called()
    fake_client.post.assert_not_called()
    doc = json.loads(out_buf.getvalue())
    self.assertEqual(doc["status"], "ERROR")
    self.assertIn("1000", doc["error"])

  def test_create_json_without_yes_includes_denial_message_in_request(self):
    rc, out, _, client = self._run_create_unconfirmed(
        as_json=True, tty=True, denial_message="Blocked on Fridays."
    )
    self.assertEqual(rc, 1)
    client.post.assert_not_called()
    doc = json.loads(out)
    self.assertEqual(doc["status"], "CONFIRMATION_REQUIRED")
    self.assertEqual(
        doc["request"]["body"]["agentResponseCustomization"],
        {"denialMessage": "Blocked on Fridays."},
    )

  def test_create_text_summary_prints_denial_message(self):
    cases = [
        (
            "sync_response",
            {
                "name": "projects/p/locations/r/operations/op-1",
                "done": True,
                "response": {
                    "displayName": "No prod deploys",
                    "agentResponseCustomization": {
                        "denialMessage": "Blocked on Fridays."
                    },
                },
            },
            None,
        ),
        (
            "polled_lro_fallback",
            {
                "name": "projects/p/locations/r/operations/op-2",
                "done": False,
            },
            {
                "name": "projects/p/locations/r/operations/op-2",
                "done": True,
                "response": {"displayName": "No prod deploys"},
            },
        ),
    ]
    for label, post_data, poll_data in cases:
      with self.subTest(case=label):
        fake_client = mock.MagicMock()
        fake_client.post.return_value = gcp.Response(
            200, post_data, json.dumps(post_data)
        )
        if poll_data is not None:
          fake_client.get.return_value = gcp.Response(
              200, poll_data, json.dumps(poll_data)
          )
        fake_ctx = ctx_mod.Context(
            project="p", region="r", gateway_name=None, client=fake_client
        )
        stdout_buf = io.StringIO()
        with (
            mock.patch(
                "sgplib.context.context_from_args", return_value=fake_ctx
            ),
            mock.patch.object(
                policy, "resolve_mcp_server", return_value=self._server
            ),
            mock.patch.object(
                policy,
                "resolve_agent",
                return_value="projects/p/locations/r/agents/ag-1",
            ),
            mock.patch("sys.stdout", stdout_buf),
            mock.patch("time.sleep"),
        ):
          rc = policy.run_create(
              self._make_args(denial_message="Blocked on Fridays.")
          )
        self.assertEqual(rc, 0)
        self.assertIn(
            "  denialMessage: Blocked on Fridays.", stdout_buf.getvalue()
        )


class PolicyUpdateTest(unittest.TestCase):
  """Tests for `policy update` execution paths."""

  def setUp(self):
    super().setUp()
    self._fake_view = policy.PolicyView(
        policy_id="pol-123",
        display_name="No Refunds",
        constraint="Do not refund",
        agent="agents/a",
        scope=[],
        etag="etag-111",
    )
    self._server = discovery.McpServer(
        display_name="deployment",
        resource="projects/p/locations/r/mcpServers/srv-1",
        tools=[discovery.McpTool(name="deploy_staging")],
        service_id="deployment",
    )

  def _make_ctx(self, client):
    return ctx_mod.Context(
        project="p",
        region="r",
        gateway_name=None,
        client=client,
    )

  def _make_args(self, **overrides):
    """Returns parsed-args defaults for these tests, updated by overrides."""
    defaults = {
        "project": "p",
        "region": "r",
        "gateway_name": None,
        "color": False,
        "as_json": False,
        "policy": "pol-123",
        "name": None,
        "constraint": None,
        "description": None,
        "denial_message": None,
        "mcp_server": None,
        "tool": [],
        "etag": None,
        "print_body": False,
        "yes": True,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)

  def test_update_nothing_to_update_returns_1(self):
    fake_client = mock.MagicMock()
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdout", stdout_buf),
        mock.patch("sys.stderr", err_buf),
    ):
      rc = policy.run_update(self._make_args())
    self.assertEqual(rc, 1)
    fake_client.patch.assert_not_called()
    self.assertIn("Nothing to update", err_buf.getvalue())

  def test_update_print_body_exits_0_without_patch(self):
    fake_client = mock.MagicMock()
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdout", stdout_buf),
    ):
      rc = policy.run_update(
          self._make_args(
              constraint="New constraint", print_body=True, yes=False
          )
      )
    self.assertEqual(rc, 0)
    fake_client.patch.assert_not_called()
    out = stdout_buf.getvalue()
    self.assertIn("PATCH https://", out)
    self.assertIn("updateMask=naturalLanguageConstraint", out)
    self.assertIn('"naturalLanguageConstraint": "New constraint"', out)

  def test_update_404_fails(self):
    fake_client = mock.MagicMock()
    fake_client.patch.return_value = gcp.Response(404, {}, "Not found")
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdout", stdout_buf),
        mock.patch("sys.stderr", err_buf),
    ):
      rc = policy.run_update(self._make_args(constraint="New constraint"))
    self.assertEqual(rc, 1)
    self.assertIn("Policy 'pol-123' was not found", err_buf.getvalue())

  def test_update_409_etag_conflict_fails(self):
    fake_client = mock.MagicMock()
    fake_client.patch.return_value = gcp.Response(409, {}, "Conflict")
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdout", stdout_buf),
        mock.patch("sys.stderr", err_buf),
    ):
      rc = policy.run_update(self._make_args(constraint="New constraint"))
    self.assertEqual(rc, 1)
    self.assertIn("modified concurrently", err_buf.getvalue())

  def test_update_succeeds_and_waits_lro(self):
    fake_client = mock.MagicMock()
    op_body = {
        "name": "projects/p/locations/r/operations/op-update",
        "done": True,
        "response": {
            "displayName": "No Refunds",
            "naturalLanguageConstraint": "New constraint",
        },
    }
    fake_client.patch.return_value = gcp.Response(
        200, op_body, json.dumps(op_body)
    )
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdout", stdout_buf),
    ):
      rc = policy.run_update(
          self._make_args(
              constraint="New constraint",
              name="Updated Name",
              description="New desc",
          )
      )
    self.assertEqual(rc, 0)
    fake_client.patch.assert_called_once()
    called_url, called_body = fake_client.patch.call_args[0][:2]
    self.assertIn("updateMask=", called_url)
    self.assertIn("displayName", called_url)
    self.assertIn("naturalLanguageConstraint", called_url)
    self.assertIn("description", called_url)
    self.assertEqual(called_body["etag"], "etag-111")
    self.assertIn("Updated policy 'pol-123'", stdout_buf.getvalue())

  def test_update_sends_etag_in_body_not_url(self):
    # The API rejects etag as a PATCH query parameter with HTTP 400.
    fake_client = mock.MagicMock()
    fake_client.patch.return_value = gcp.Response(200, {"done": True}, "{}")
    fake_ctx = self._make_ctx(fake_client)
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdout", io.StringIO()),
    ):
      policy.run_update(self._make_args(constraint="New constraint"))
    called_url, called_body = fake_client.patch.call_args[0][:2]
    self.assertIn("?updateMask=naturalLanguageConstraint", called_url)
    self.assertNotIn("etag", called_url)
    self.assertEqual(called_body["etag"], "etag-111")

  def test_update_mcp_server_scope_and_reset(self):
    fake_client = mock.MagicMock()
    fake_client.patch.return_value = gcp.Response(200, {"done": True}, "{}")
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch.object(
            policy, "resolve_mcp_server", return_value=self._server
        ),
        mock.patch("sys.stdout", stdout_buf),
    ):
      rc = policy.run_update(
          self._make_args(mcp_server="deployment", tool=["deploy_staging"])
      )
    self.assertEqual(rc, 0)
    called_body = fake_client.patch.call_args[0][1]
    self.assertEqual(
        called_body["mcpTools"],
        [{
            "mcpServer": "projects/p/locations/r/mcpServers/srv-1",
            "tools": ["deploy_staging"],
        }],
    )

    # Test clearing scope with --mcp-server=""
    fake_client.reset_mock()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdout", stdout_buf),
    ):
      rc = policy.run_update(self._make_args(mcp_server=""))
    self.assertEqual(rc, 0)
    called_body = fake_client.patch.call_args[0][1]
    self.assertEqual(called_body["mcpTools"], [])

    # Any case of "none" clears it too, and the summary line agrees.
    fake_client.reset_mock()
    summary = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdout", summary),
    ):
      rc = policy.run_update(self._make_args(mcp_server="NONE"))
    self.assertEqual(rc, 0)
    self.assertEqual(fake_client.patch.call_args[0][1]["mcpTools"], [])
    self.assertIn("scope:       agent-wide (every tool)", summary.getvalue())

  def _run_update_unconfirmed(self, as_json=False, **overrides):
    """Runs update without --yes off a TTY; returns (rc, out, err, client)."""
    fake_client = mock.MagicMock()
    fake_ctx = ctx_mod.Context(
        project="p",
        region="r",
        gateway_name=None,
        as_json=as_json,
        client=fake_client,
    )
    out, err = io.StringIO(), io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdin.isatty", return_value=False),
        mock.patch("sys.stdout", out),
        mock.patch("sys.stderr", err),
    ):
      rc = policy.run_update(self._make_args(yes=False, **overrides))
    return rc, out.getvalue(), err.getvalue(), fake_client

  def test_update_refuses_without_yes_off_a_tty_and_shows_the_request(self):
    rc, _, err, client = self._run_update_unconfirmed(
        constraint="New constraint"
    )
    self.assertEqual(rc, 1)
    client.patch.assert_not_called()
    self.assertIn("PATCH https://", err)
    self.assertIn("updateMask=naturalLanguageConstraint", err)
    self.assertIn('"naturalLanguageConstraint": "New constraint"', err)
    self.assertIn(
        "requires confirmation (update naturalLanguageConstraint of policy"
        " 'pol-123'",
        err,
    )

  def test_update_that_clears_the_scope_says_it_covers_every_tool(self):
    rc, _, err, client = self._run_update_unconfirmed(mcp_server="")
    self.assertEqual(rc, 1)
    client.patch.assert_not_called()
    self.assertIn("removing its MCP scope so it covers every tool", err)

  def test_update_json_without_yes_returns_the_request_to_confirm(self):
    rc, out, _, client = self._run_update_unconfirmed(
        as_json=True, constraint="New constraint"
    )
    self.assertEqual(rc, 1)
    client.patch.assert_not_called()
    doc = json.loads(out)
    self.assertEqual(doc["status"], "CONFIRMATION_REQUIRED")
    self.assertEqual(doc["request"]["method"], "PATCH")
    self.assertEqual(
        doc["request"]["body"]["naturalLanguageConstraint"], "New constraint"
    )

  def test_update_print_body_set_and_clear_denial_message(self):
    for msg in ("Custom", ""):
      with self.subTest(denial_message=msg):
        fake_client = mock.MagicMock()
        fake_ctx = self._make_ctx(fake_client)
        stdout_buf = io.StringIO()
        with (
            mock.patch(
                "sgplib.context.context_from_args", return_value=fake_ctx
            ),
            mock.patch("policy.load_views", return_value=[self._fake_view]),
            mock.patch("sys.stdout", stdout_buf),
        ):
          rc = policy.run_update(
              self._make_args(denial_message=msg, print_body=True, yes=False)
          )
        self.assertEqual(rc, 0)
        fake_client.patch.assert_not_called()
        out = stdout_buf.getvalue()
        self.assertIn("PATCH https://", out)
        self.assertIn(
            "updateMask=agentResponseCustomization.denialMessage", out
        )
        self.assertIn(f'"denialMessage": "{msg}"', out)

  def test_update_sets_denial_message_and_update_mask(self):
    fake_client = mock.MagicMock()
    op_body = {
        "name": "projects/p/locations/r/operations/op-upd-dm",
        "done": True,
        "response": {
            "displayName": "No Refunds",
            "naturalLanguageConstraint": "Do not refund",
            "agentResponseCustomization": {"denialMessage": "Refunds blocked."},
        },
    }
    fake_client.patch.return_value = gcp.Response(
        200, op_body, json.dumps(op_body)
    )
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stdout", stdout_buf),
    ):
      rc = policy.run_update(self._make_args(denial_message="Refunds blocked."))
    self.assertEqual(rc, 0)
    called_url, called_body = fake_client.patch.call_args[0][:2]
    self.assertIn(
        "?updateMask=agentResponseCustomization.denialMessage", called_url
    )
    self.assertEqual(
        called_body,
        {
            "agentResponseCustomization": {"denialMessage": "Refunds blocked."},
            "etag": "etag-111",
        },
    )
    self.assertIn("  denialMessage: Refunds blocked.", stdout_buf.getvalue())

  def test_update_clears_denial_message_with_empty_string(self):
    view_with_msg = policy.PolicyView(
        policy_id="pol-123",
        display_name="No Refunds",
        constraint="Do not refund",
        agent="agents/a",
        denial_message="Existing denial.",
        etag="etag-111",
    )
    fake_client = mock.MagicMock()
    op_body = {
        "name": "projects/p/locations/r/operations/op-clr-dm",
        "done": True,
        "response": {
            "displayName": "No Refunds",
            "naturalLanguageConstraint": "Do not refund",
            "agentResponseCustomization": {},
        },
    }
    fake_client.patch.return_value = gcp.Response(
        200, op_body, json.dumps(op_body)
    )
    fake_ctx = self._make_ctx(fake_client)
    stdout_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[view_with_msg]),
        mock.patch("sys.stdout", stdout_buf),
    ):
      rc = policy.run_update(self._make_args(denial_message=""))
    self.assertEqual(rc, 0)
    called_url, called_body = fake_client.patch.call_args[0][:2]
    self.assertIn(
        "?updateMask=agentResponseCustomization.denialMessage", called_url
    )
    self.assertEqual(
        called_body["agentResponseCustomization"], {"denialMessage": ""}
    )
    self.assertIn("  denialMessage: (cleared)", stdout_buf.getvalue())

  def test_update_summary_fallback_without_lro_response(self):
    view_with_msg = policy.PolicyView(
        policy_id="pol-123",
        display_name="No Refunds",
        constraint="Do not refund",
        agent="agents/a",
        denial_message="Existing denial.",
        etag="etag-111",
    )
    cases = [
        (
            "set_msg",
            self._fake_view,
            {"denial_message": "Custom"},
            "  denialMessage: Custom",
        ),
        (
            "clear_msg",
            view_with_msg,
            {"denial_message": ""},
            "  denialMessage: (cleared)",
        ),
        (
            "unchanged_with_msg",
            view_with_msg,
            {"constraint": "New rule"},
            "  denialMessage: Existing denial.",
        ),
        (
            "unchanged_without_msg",
            self._fake_view,
            {"constraint": "New rule"},
            None,
        ),
    ]
    for label, view, overrides, expected_line in cases:
      with self.subTest(case=label):
        fake_client = mock.MagicMock()
        fake_client.patch.return_value = gcp.Response(
            200, {"done": True}, '{"done": true}'
        )
        fake_ctx = self._make_ctx(fake_client)
        stdout_buf = io.StringIO()
        with (
            mock.patch(
                "sgplib.context.context_from_args", return_value=fake_ctx
            ),
            mock.patch("policy.load_views", return_value=[view]),
            mock.patch("sys.stdout", stdout_buf),
        ):
          rc = policy.run_update(self._make_args(**overrides))
        self.assertEqual(rc, 0)
        if expected_line is None:
          self.assertNotIn("denialMessage:", stdout_buf.getvalue())
        else:
          self.assertIn(expected_line, stdout_buf.getvalue())

  def test_update_rejects_denial_message_over_1000_chars(self):
    fake_client = mock.MagicMock()
    fake_ctx = self._make_ctx(fake_client)
    err_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views") as mock_load,
        mock.patch("sys.stderr", err_buf),
    ):
      rc = policy.run_update(self._make_args(denial_message="x" * 1001))
    self.assertEqual(rc, 1)
    mock_load.assert_not_called()
    fake_client.patch.assert_not_called()
    self.assertIn("1000", err_buf.getvalue())

  def test_update_json_rejects_denial_message_over_1000_chars(self):
    fake_client = mock.MagicMock()
    fake_ctx = ctx_mod.Context(
        project="p",
        region="r",
        gateway_name=None,
        as_json=True,
        client=fake_client,
    )
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views") as mock_load,
        mock.patch("sys.stdout", out_buf),
        mock.patch("sys.stderr", err_buf),
    ):
      rc = policy.run_update(
          self._make_args(denial_message="x" * 1001, as_json=True)
      )
    self.assertEqual(rc, 1)
    self.assertEqual(err_buf.getvalue(), "")
    mock_load.assert_not_called()
    fake_client.patch.assert_not_called()
    doc = json.loads(out_buf.getvalue())
    self.assertEqual(doc["status"], "ERROR")
    self.assertIn("1000", doc["error"])

  def test_update_json_without_yes_includes_denial_message_in_request(self):
    rc, out, _, client = self._run_update_unconfirmed(
        as_json=True, denial_message="Custom denial."
    )
    self.assertEqual(rc, 1)
    client.patch.assert_not_called()
    doc = json.loads(out)
    self.assertEqual(doc["status"], "CONFIRMATION_REQUIRED")
    self.assertEqual(
        doc["request"]["body"]["agentResponseCustomization"],
        {"denialMessage": "Custom denial."},
    )
    self.assertIn(
        "updateMask=agentResponseCustomization.denialMessage",
        doc["request"]["url"],
    )

  def test_update_nothing_to_update_mentions_denial_message(self):
    fake_client = mock.MagicMock()
    fake_ctx = self._make_ctx(fake_client)
    err_buf = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=fake_ctx),
        mock.patch("policy.load_views", return_value=[self._fake_view]),
        mock.patch("sys.stderr", err_buf),
    ):
      rc = policy.run_update(self._make_args())
    self.assertEqual(rc, 1)
    self.assertIn("--denial-message", err_buf.getvalue())


class PolicyCliParserTest(unittest.TestCase):
  """Tests for CLI argument parsing and main() dispatch."""

  def test_configure_subcommands_registers_all_seven_actions(self):
    commands = policy._configure_subcommands(argparse.ArgumentParser())
    choices = commands.choices
    self.assertEqual(
        set(choices.keys()),
        {
            "create",
            "list",
            "describe",
            "review",
            "delete",
            "update",
            "history",
        },
    )
    self.assertIs(choices["create"].get_default("func"), policy.run_create)
    self.assertIs(choices["list"].get_default("func"), policy.run_list)
    self.assertIs(choices["describe"].get_default("func"), policy.run_describe)
    self.assertIs(choices["review"].get_default("func"), policy.run_review)
    self.assertIs(choices["delete"].get_default("func"), policy.run_delete)
    self.assertIs(choices["update"].get_default("func"), policy.run_update)
    self.assertIs(
        choices["history"].get_default("func"), policy_history.run_history
    )

  def test_create_and_update_accept_the_confirmation_flags(self):
    parser = argparse.ArgumentParser()
    policy.register(parser.add_subparsers(dest="ns"))
    required = {
        "create": ["--agent=a", "--name=n", "--constraint=c"],
        "update": ["pol-1", "--constraint=c"],
    }
    for command, extra in required.items():
      for flag in ("-y", "--yes", "--auto-approve"):
        with self.subTest(command=command, flag=flag):
          args = parser.parse_args(
              ["policy", command, *extra, "--project=p", "--region=r", flag]
          )
          self.assertTrue(args.yes)

  def test_create_and_update_parse_denial_message_flag(self):
    parser = argparse.ArgumentParser()
    policy.register(parser.add_subparsers(dest="ns"))

    create_default = parser.parse_args([
        "policy",
        "create",
        "--agent=a",
        "--name=n",
        "--constraint=c",
        "--project=p",
        "--region=r",
    ])
    self.assertIsNone(create_default.denial_message)

    create_with_msg = parser.parse_args([
        "policy",
        "create",
        "--agent=a",
        "--name=n",
        "--constraint=c",
        "--denial-message=Custom msg",
        "--project=p",
        "--region=r",
    ])
    self.assertEqual(create_with_msg.denial_message, "Custom msg")

    update_default = parser.parse_args([
        "policy",
        "update",
        "pol-1",
        "--constraint=c",
        "--project=p",
        "--region=r",
    ])
    self.assertIsNone(update_default.denial_message)

    update_with_msg = parser.parse_args([
        "policy",
        "update",
        "pol-1",
        "--denial-message=New msg",
        "--project=p",
        "--region=r",
    ])
    self.assertEqual(update_with_msg.denial_message, "New msg")

    update_clear = parser.parse_args([
        "policy",
        "update",
        "pol-1",
        "--denial-message=",
        "--project=p",
        "--region=r",
    ])
    self.assertEqual(update_clear.denial_message, "")


if __name__ == "__main__":
  unittest.main()
