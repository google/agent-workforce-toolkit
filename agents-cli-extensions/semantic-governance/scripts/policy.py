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

r"""Create SGP policies against an agent, optionally scoped to one MCP tool.

A policy is a natural-language constraint bound to one agent in the Agent
Registry, and optionally narrowed to specific tools on an MCP server. This
command builds that request and posts it; discovering the legal --agent,
--mcp-server and --tool values is what `agents list` and `mcp list` are for.

Values are validated against the registry before the request is sent, so a
typo'd tool name fails locally with the list of real ones rather than as an
opaque API error.

Usage:
  agents-cli sgp policy create --project=P --region=R \
      --agent=sgp_e2e_cicd --name="No prod deploys" \
      --constraint="Do not deploy to production on a Friday."

  # Scoped to one tool on one MCP server:
  agents-cli sgp policy create --project=P --region=R \
      --agent=sgp_e2e_cicd --name="No prod deploys" \
      --constraint="Do not deploy to production on a Friday." \
      --mcp-server=deployment --tool=deploy_production

  # Who created, updated or deleted policies in the last 30 days:
  agents-cli sgp policy history --project=P --region=R --since=30d
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
import dataclasses
import functools
import json
import sys
import textwrap
from typing import Any
import urllib.parse

import agents
import policy_history
from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import gcp
from sgplib import util


class PolicyInputError(Exception):
  """A caller-supplied value that is wrong before any request is sent."""


MAX_DENIAL_MESSAGE_LEN = 1000


def _validate_denial_message(denial_message: str | None) -> None:
  """Validates the custom denial message length against the API limit."""
  if (
      denial_message is not None
      and len(denial_message) > MAX_DENIAL_MESSAGE_LEN
  ):
    raise PolicyInputError(
        f"Denial message must be at most {MAX_DENIAL_MESSAGE_LEN} characters"
        f" (got {len(denial_message)})."
    )


def _extract_denial_message(pol: dict[str, Any]) -> str | None:
  """Extracts a non-empty custom denial message from a policy REST object."""
  customization = pol.get("agentResponseCustomization")
  if not isinstance(customization, dict):
    return None
  msg = customization.get("denialMessage")
  return msg if isinstance(msg, str) and msg else None


class ListUnavailableError(Exception):
  """A list this command depends on could not be read from the API."""


def _require_readable(proj: disc.RegionTopology, *fields: str) -> None:
  """Raises ListUnavailableError if any of `fields` could not be read."""
  missing = sorted(f for f in fields if f in proj.unreadable)
  if missing:
    raise ListUnavailableError(
        "; ".join(proj.notes) or f"Could not read {', '.join(missing)}."
    )


def _exits_on_unreadable(
    run: Callable[[argparse.Namespace], int],
) -> Callable[[argparse.Namespace], int]:
  """Wraps a `run_*` command so an unreadable list or bad input exits 1.

  Proceeding past an unreadable list would present it as "none exist", which
  is how a permission error turns into a wrong answer. The error goes to
  stderr, as JSON under --json, so stdout stays parseable.

  Args:
    run: The command to wrap.

  Returns:
    The wrapped command.
  """

  @functools.wraps(run)
  def wrapper(args: argparse.Namespace) -> int:
    try:
      return run(args)
    except (ListUnavailableError, PolicyInputError) as e:
      return ctx_mod.print_error(getattr(args, "as_json", False), str(e))

  return wrapper


def slugify(name: str) -> str:
  """Derives a policy id from a display name.

  Policy ids are path segments adhering to standard resource id rules:
  1-63 chars, lowercase, letters/digits/hyphens, starting with a letter.

  Args:
    name: The display name to derive from.

  Returns:
    A path-safe id, never empty.
  """
  return util.slugify(name, prefix="policy")


def build_mcp_tools(
    server_resource: str | None, tools: list[str]
) -> list[dict[str, Any]]:
  """Builds the mcpTools array for a policy body.

  The API requires each entry to carry exactly one tool, so N tools on one
  server become N entries rather than one entry with N tools. An entry with no
  tools at all is the documented way to cover every tool on that server.

  Args:
    server_resource: The `mcpServers/{uuid}` resource name, or None for an
      agent-wide policy.
    tools: Tool names to scope to; empty means all tools on the server.

  Returns:
    The mcpTools array, empty when no server was given.

  Raises:
    PolicyInputError: If tools were given without a server.
  """
  if not server_resource:
    if tools:
      raise PolicyInputError("--tool requires --mcp-server.")
    return []
  if not tools:
    return [{"mcpServer": server_resource, "tools": []}]
  return [{"mcpServer": server_resource, "tools": [tool]} for tool in tools]


def build_body(
    agent_resource: str,
    display_name: str,
    constraint: str,
    description: str | None,
    server_resource: str | None,
    tools: list[str],
    denial_message: str | None = None,
) -> dict[str, Any]:
  """Assembles the SemanticGovernancePolicy request body.

  agentIdentity is deliberately absent: the API marks it output-only and
  populates it from the agent, and gcloud does not send it either.

  Args:
    agent_resource: Full `projects/.../agents/...` name of the target agent.
    display_name: Display name for the policy.
    constraint: The natural-language constraint.
    description: Optional description.
    server_resource: `mcpServers/{uuid}` name, or None for agent-wide.
    tools: Tool names to scope to; empty means every tool on the server.
    denial_message: Optional custom denial message (max 1000 characters).

  Returns:
    The request body.

  Raises:
    PolicyInputError: If tools were given without a server or the denial
      message exceeds the maximum length.
  """
  _validate_denial_message(denial_message)
  body: dict[str, Any] = {
      "displayName": display_name,
      "naturalLanguageConstraint": constraint,
      "agent": agent_resource,
  }
  if description:
    body["description"] = description
  if denial_message:
    body["agentResponseCustomization"] = {"denialMessage": denial_message}
  mcp_tools = build_mcp_tools(server_resource, tools)
  if mcp_tools:
    body["mcpTools"] = mcp_tools
  return body


@dataclasses.dataclass
class ScopeEntry:
  """One resolved `mcpTools` entry. A `tool` of None means every tool."""

  server: str
  tool: str | None = None
  # False when the stored uuid matched no registered MCP server.
  server_resolved: bool = True

  @property
  def label(self) -> str:
    return f"{self.server}/{self.tool or '(all tools)'}"


@dataclasses.dataclass
class PolicyView:
  """A stored policy with its resource ids resolved back to display names."""

  policy_id: str
  display_name: str
  constraint: str
  agent: str
  scope: list[ScopeEntry] = dataclasses.field(default_factory=list)
  description: str | None = None
  denial_message: str | None = None
  create_time: str | None = None
  update_time: str | None = None
  etag: str | None = None
  agent_identity: str | None = None
  resource: str | None = None
  agent_resource: str | None = None

  def as_dict(self) -> dict[str, Any]:
    return {
        "policyId": self.policy_id,
        "displayName": self.display_name,
        "naturalLanguageConstraint": self.constraint,
        "agent": self.agent,
        "agentResource": self.agent_resource,
        "scope": [s.label for s in self.scope],
        "description": self.description,
        "agentResponseCustomization": (
            {"denialMessage": self.denial_message}
            if self.denial_message
            else None
        ),
        "createTime": self.create_time,
        "updateTime": self.update_time,
        "etag": self.etag,
        "agentIdentity": self.agent_identity,
        "name": self.resource,
    }


def build_views(
    proj: disc.RegionTopology, servers: list[disc.McpServer]
) -> list[PolicyView]:
  """Turns stored policies into display-name-resolved views.

  Policies persist `agent` and `mcpTools[].mcpServer` as opaque
  `agentregistry-...` ids, so reading one back is the create-time resolution
  run in reverse. An id with no match is shown as-is rather than dropped --
  that is how a policy pointing at a deleted agent stays visible.

  Args:
    proj: The discovered topology, for the policy list and the agent names.
    servers: MCP servers, for resolving the scope.

  Returns:
    One view per policy, ordered by policy id.
  """
  agent_names = disc.display_names_by_basename(proj.agents)
  server_names = {
      gcp.basename(s.resource): s.display_name for s in servers if s.resource
  }

  views = []
  for pol in proj.sgp_policies:
    agent_id = gcp.basename(pol.get("agent")) or ""
    scope = []
    for entry in pol.get("mcpTools") or []:
      server_id = gcp.basename(entry.get("mcpServer")) or "?"
      server = server_names.get(server_id, server_id)
      resolved = server_id in server_names
      tools = entry.get("tools") or []
      if tools:
        scope.extend(
            ScopeEntry(server=server, tool=t, server_resolved=resolved)
            for t in tools
        )
      else:
        scope.append(ScopeEntry(server=server, server_resolved=resolved))
    policy_id = gcp.basename(pol.get("name")) or "(unnamed)"
    views.append(
        PolicyView(
            policy_id=policy_id,
            display_name=pol.get("displayName") or policy_id,
            constraint=pol.get("naturalLanguageConstraint") or "",
            agent=agent_names.get(agent_id, agent_id or "(none)"),
            scope=scope,
            description=pol.get("description"),
            denial_message=_extract_denial_message(pol),
            create_time=pol.get("createTime"),
            update_time=pol.get("updateTime"),
            etag=pol.get("etag"),
            agent_identity=pol.get("agentIdentity"),
            resource=pol.get("name"),
            agent_resource=pol.get("agent"),
        )
    )
  return sorted(views, key=lambda v: v.policy_id)


def load_views(
    ctx: ctx_mod.Context, need_agent_names: bool = False
) -> list[PolicyView]:
  """Fetches every policy in the project/region, name-resolved.

  Args:
    ctx: The run context.
    need_agent_names: Whether the caller matches on agent display names. If so,
      an unreadable agent list is an error rather than ids shown as-is.

  Returns:
    One view per policy, ordered by policy id.

  Raises:
    ListUnavailableError: If a list the caller needs could not be read.
  """
  policies, policies_note = disc.list_sgp_policies(ctx)
  if policies is None:
    raise ListUnavailableError(policies_note or "Could not list SGP policies.")
  agents_list, agents_note = disc.list_agents(ctx)
  if agents_list is None:
    if need_agent_names:
      raise ListUnavailableError(agents_note or "Could not list agents.")
    if agents_note:
      sys.stderr.write(f"Warning: {agents_note}\n")
    agents_list = []
  servers, servers_note = disc.list_mcp_servers(ctx)
  if servers_note:
    sys.stderr.write(f"Warning: {servers_note}\n")

  proj = disc.RegionTopology()
  proj.sgp_policies = policies
  proj.agents = agents_list
  return build_views(proj, servers)


def resolve_agent(ctx: ctx_mod.Context, wanted: str) -> str:
  """Resolves an agent display name or id to its registry resource name.

  Args:
    ctx: The run context.
    wanted: A display name, registry id, or full resource name.

  Returns:
    The full `projects/.../agents/...` resource name.

  Raises:
    PolicyInputError: If no agent matches, listing the ones that exist.
    ListUnavailableError: If the agent list could not be read.
  """
  if wanted.startswith("projects/"):
    return wanted
  agents_list, note = disc.list_agents(ctx)
  if agents_list is None:
    raise ListUnavailableError(note or "Could not list agents.")
  for agent in agents_list:
    name = agent.get("name") or ""
    if wanted in (agent.get("displayName"), gcp.basename(name)):
      return name
  known = sorted(
      a.get("displayName") or gcp.basename(a.get("name")) or "?"
      for a in agents_list
  )
  raise PolicyInputError(
      f"No agent matching '{wanted}' in {ctx.project}/{ctx.region}. "
      f"Known agents: {', '.join(known) if known else '(none)'}"
  )


def resolve_mcp_server(
    ctx: ctx_mod.Context, server: str | None, tools: list[str]
) -> disc.McpServer | None:
  """Resolves an MCP server display name and checks the tool names.

  Args:
    ctx: The run context.
    server: The MCP server display name, or None.
    tools: Tool names to check against that server.

  Returns:
    The matching McpServer, or None when no server was requested.

  Raises:
    PolicyInputError: If the server or any tool is unknown.
    ListUnavailableError: If the MCP servers could not be listed.
  """
  if not server:
    return None
  servers, note = disc.list_mcp_servers(ctx)
  if note:
    raise ListUnavailableError(note)
  match = next((s for s in servers if s.display_name == server), None)
  if match is None:
    known = ", ".join(s.display_name for s in servers) or "(none)"
    raise PolicyInputError(
        f"No MCP server named '{server}'. Registered servers: {known}"
    )
  unknown = [t for t in tools if t not in match.tool_names]
  if unknown:
    known = ", ".join(match.tool_names) or "(none)"
    raise PolicyInputError(
        f"MCP server '{server}' has no tool(s) {', '.join(unknown)}. "
        f"Its tools: {known}"
    )
  return match


def create_url(ctx: ctx_mod.Context, policy_id: str) -> str:
  """Returns the POST URL, with the policy id as a query parameter."""
  base = disc.sgp_aiplatform_base_url(ctx)
  encoded_id = urllib.parse.quote(policy_id, safe="")
  return (
      f"{base}/v1/projects/{ctx.project}/locations/{ctx.region}"
      "/semanticGovernancePolicies"
      f"?semanticGovernancePolicyId={encoded_id}"
  )


def patch_url(
    ctx: ctx_mod.Context, policy_id: str, update_mask: list[str]
) -> str:
  """Returns the PATCH URL with updateMask.

  The etag goes in the request body; the API rejects it as a query parameter
  on PATCH, unlike DELETE.
  """
  base = disc.sgp_aiplatform_base_url(ctx)
  encoded_id = urllib.parse.quote(policy_id, safe="")
  return (
      f"{base}/v1/projects/{ctx.project}/locations/{ctx.region}"
      f"/semanticGovernancePolicies/{encoded_id}"
      f"?updateMask={','.join(update_mask)}"
  )


def delete_url(
    ctx: ctx_mod.Context, policy_id: str, etag: str | None = None
) -> str:
  """Returns the DELETE URL, carrying the etag as a query parameter.

  Sending the etag we just read turns a concurrent modification into an
  ABORTED error rather than silently deleting a version nobody looked at.

  Args:
    ctx: The run context.
    policy_id: Id of the policy to delete.
    etag: Etag to guard the delete with, if known.

  Returns:
    The DELETE URL.
  """
  base = disc.sgp_aiplatform_base_url(ctx)
  encoded_id = urllib.parse.quote(policy_id, safe="")
  url = (
      f"{base}/v1/projects/{ctx.project}/locations/{ctx.region}"
      f"/semanticGovernancePolicies/{encoded_id}"
  )
  # safe="" so a "/" inside the etag is escaped too; the default leaves it.
  return f"{url}?etag={urllib.parse.quote(etag, safe='')}" if etag else url


DEFECT = "defect"
NOTE = "note"


@dataclasses.dataclass
class Finding:
  """One review finding.

  Two severities, and the distinction is not cosmetic. A DEFECT is decided by
  structure -- the policy cannot fire, or points at something that no longer
  exists -- and is a fact. A NOTE is an observation that may be perfectly
  intentional. Never present the second as the first.
  """

  severity: str
  message: str
  policy_id: str | None = None

  def line(self) -> str:
    where = f"{self.policy_id}: " if self.policy_id else ""
    return f"[{self.severity}] {where}{self.message}"


def review_findings(
    views: list[PolicyView],
    rows: list[agents.AgentRow],
    servers: list[disc.McpServer],
    engine_state: str | None,
) -> list[Finding]:
  """Runs the structural checks -- everything decidable without judgment.

  Semantic problems (typos, irrelevance, contradiction, vagueness) are not
  checked here and cannot be: they need a reader. This produces the evidence a
  reader works from, plus the findings that need no reading.

  Args:
    views: The resolved policies.
    rows: `agents.AgentRow`s, for gateway reachability.
    servers: Registered MCP servers, for tool existence.
    engine_state: The SGP engine state, or None if not provisioned.

  Returns:
    Findings, defects first.
  """
  findings: list[Finding] = []
  if engine_state != "ACTIVE":
    findings.append(
        Finding(
            DEFECT,
            "SGP engine is "
            + (f"{engine_state}" if engine_state else "not provisioned")
            + " -- no policy in this project/region can fire.",
        )
    )

  row_by_id = {r.registry_id: r for r in rows if r.registry_id}
  row_by_name = {r.display: r for r in rows}
  tools_by_server = {s.display_name: set(s.tool_names) for s in servers}

  for view in views:
    target_id = (
        gcp.basename(view.agent_resource) if view.agent_resource else None
    )
    row = row_by_id.get(target_id) if target_id else row_by_name.get(view.agent)
    findings.extend(_check_one(view, row, tools_by_server))
  findings.extend(_check_across(views))
  return sorted(
      findings, key=lambda f: (f.severity != DEFECT, f.policy_id or "")
  )


def _check_one(
    view: PolicyView,
    row: agents.AgentRow | None,
    tools_by_server: dict[str, set[str]],
) -> list[Finding]:
  """Structural checks for a single policy."""
  out = []
  if not view.constraint.strip():
    out.append(Finding(DEFECT, "constraint is empty.", view.policy_id))

  if row is None:
    out.append(
        Finding(
            DEFECT,
            f"targets '{view.agent}', which is not in the Agent Registry.",
            view.policy_id,
        )
    )
  elif not row.gateway:
    why = "; ".join(row.notes) or "no gateway binding"
    out.append(
        Finding(
            DEFECT,
            f"agent '{view.agent}' is not on an Agent Gateway ({why}), so this"
            " policy can never fire.",
            view.policy_id,
        )
    )

  for entry in view.scope:
    if not entry.server_resolved:
      out.append(
          Finding(
              DEFECT,
              f"scoped to MCP server '{entry.server}', which is not"
              " registered.",
              view.policy_id,
          )
      )
    elif entry.tool and entry.tool not in tools_by_server.get(
        entry.server, set()
    ):
      known = ", ".join(sorted(tools_by_server.get(entry.server, ()))) or "none"
      out.append(
          Finding(
              DEFECT,
              f"scoped to tool '{entry.tool}', which '{entry.server}' does not"
              f" expose. Its tools: {known}.",
              view.policy_id,
          )
      )
  return out


def _check_across(views: list[PolicyView]) -> list[Finding]:
  """Checks that only make sense between policies on the same agent."""
  out = []
  by_agent: dict[str, list[PolicyView]] = {}
  for view in views:
    by_agent.setdefault(view.agent, []).append(view)

  for agent, group in sorted(by_agent.items()):
    if len(group) < 2:
      continue
    wide = [v for v in group if not v.scope]
    scoped = [v for v in group if v.scope]

    by_scope: dict[str, list[str]] = {}
    for view in group:
      by_scope.setdefault(_scope_label(view), []).append(view.policy_id)
    for label, ids in sorted(by_scope.items()):
      if len(ids) > 1:
        out.append(
            Finding(
                NOTE,
                f"{len(ids)} policies target '{agent}' at the same scope"
                f" ({label}): {', '.join(sorted(ids))}. Not necessarily wrong,"
                " but check they agree.",
            )
        )

    if wide and scoped:
      narrow_desc = ", ".join(
          f"'{n.policy_id}' ({_scope_label(n)})" for n in scoped
      )
      for broad in wide:
        out.append(
            Finding(
                NOTE,
                f"'{broad.policy_id}' is agent-wide on '{agent}' while"
                f" {narrow_desc} narrow scope. Overlapping policies --"
                " confirm they do not state near-identical rules with"
                " different values.",
            )
        )
  return out


def _scope_label(view: PolicyView, wide: str = "all tools") -> str:
  """One-line scope summary; `wide` is used when the policy is agent-wide."""
  return ", ".join(s.label for s in view.scope) or wide


def render_views(views: list[PolicyView]) -> str:
  """Renders policies as short blocks rather than a table.

  A constraint is a sentence, not a cell: it does not fit a fixed-width column
  and truncating it would hide the one field a reader actually wants. Policies
  are also few, so blocks stay compact where they would not for agents.

  Args:
    views: The resolved policies to render.

  Returns:
    The report as a string.
  """
  out = []
  for view in views:
    out.append(f'{view.policy_id}  --  "{view.display_name}"')
    out.append(f"  agent:      {view.agent}")
    out.append(f"  scope:      {_scope_label(view)}")
    out.append(f"  constraint: {view.constraint}")
    if view.description:
      out.append(f"  description: {view.description}")
    if view.denial_message:
      out.append(f"  denialMessage: {view.denial_message}")
    out.append("")
  return "\n".join(out).rstrip()


def _find_policy(views: list[PolicyView], wanted: str) -> PolicyView | None:
  """Finds one policy by policy ID first, then by unique displayName.

  Args:
    views: The list of policies to search.
    wanted: Policy ID or displayName to match.

  Returns:
    The match, or None if nothing matches.

  Raises:
    PolicyInputError: if several policies have `wanted` as displayName.
  """
  id_match = next((v for v in views if v.policy_id == wanted), None)
  if id_match is not None:
    return id_match

  display_matches = [v for v in views if v.display_name == wanted]
  if len(display_matches) > 1:
    ids = ", ".join(sorted(v.policy_id for v in display_matches))
    raise PolicyInputError(
        f"Multiple policies have displayName '{wanted}': {ids}. "
        "Specify the exact policy ID."
    )
  return display_matches[0] if display_matches else None


def _clears_scope(mcp_server: str | None) -> bool:
  """Whether an `update --mcp-server` value makes the policy agent-wide."""
  return not mcp_server or mcp_server.lower() == "none"


def _not_found(ctx: ctx_mod.Context, wanted: str, views: list[PolicyView]):
  known = ", ".join(v.policy_id for v in views) or "(none)"
  return ctx_mod.print_error(
      ctx.as_json, f"No policy matching '{wanted}'. Policies here: {known}"
  )


def render_detail(view: PolicyView) -> str:
  """Renders one policy in full, including ids and timestamps."""
  lines = [
      f"Policy:      {view.policy_id}",
      f"Display:     {view.display_name}",
      f"Agent:       {view.agent}",
      f"Scope:       {_scope_label(view, wide='all tools (agent-wide)')}",
      f"Constraint:  {view.constraint}",
  ]
  if view.description:
    lines.append(f"Description: {view.description}")
  if view.denial_message:
    lines.append(f"Denial msg:  {view.denial_message}")
  lines += [
      f"Created:     {view.create_time or '--'}",
      f"Updated:     {view.update_time or '--'}",
      f"Etag:        {view.etag or '--'}",
      f"Resource:    {view.resource or '--'}",
  ]
  if view.agent_identity:
    lines.append(f"Identity:    {view.agent_identity}")
  return "\n".join(lines)


def render_review(
    ctx: ctx_mod.Context,
    views: list[PolicyView],
    findings: list[Finding],
    servers: list[disc.McpServer],
) -> str:
  """Renders findings, then each policy beside the tools it governs.

  The evidence section exists so a reader can judge what the checks cannot:
  whether the constraint is relevant to what the tool actually does. That is
  why each policy is printed next to its tools' descriptions and parameters
  rather than next to its own metadata.

  Args:
    ctx: The run context, for the header.
    views: The resolved policies.
    findings: Structural findings to print above the evidence.
    servers: MCP servers, for tool descriptions and parameters.

  Returns:
    The full report as a string.
  """
  out = [f"Project: {ctx.project}    Region: {ctx.region}", ""]

  defects = [f for f in findings if f.severity == DEFECT]
  notes = [f for f in findings if f.severity != DEFECT]
  out.append(
      f"FINDINGS: {len(defects)} defect(s), {len(notes)} note(s)."
      if findings
      else "FINDINGS: none from the structural checks."
  )
  for finding in defects + notes:
    out.append(f"  {finding.line()}")
  out.append("")

  if not views:
    out.append("No policies to review.")
    return "\n".join(out)

  tool_by_key = {}
  for server in servers:
    for tool in server.tools:
      tool_by_key[(server.display_name, tool.name)] = tool
  out.append("EVIDENCE")
  for view in views:
    out.append(f'  {view.policy_id}  --  "{view.display_name}"')
    out.append(f"    agent:      {view.agent}")
    out.append(f"    constraint: {view.constraint}")
    if not view.scope:
      out.append("    scope:      agent-wide (every tool)")
    for entry in view.scope:
      out.append(f"    scope:      {entry.label}")
      tool = tool_by_key.get((entry.server, entry.tool or ""))
      if tool is None:
        continue
      # Indent every line, so a multi-line description cannot pass for
      # output of this command.
      if tool.description:
        out.append(textwrap.indent(f"{tool.name}: {tool.description}", " " * 6))
      if tool.params:
        out.append("      params:")
        out.extend(textwrap.indent(p.detail(), " " * 8) for p in tool.params)
    out.append("")
  return "\n".join(out).rstrip()


def _add_delete_args(parser: argparse.ArgumentParser) -> None:
  """Adds the flags for `policy delete`."""
  parser.add_argument("policy", help="Policy id or display name.")
  parser.add_argument(
      "--etag",
      help=(
          "Only delete if the policy still has this etag. Defaults to the etag"
          " read just before deleting."
      ),
  )
  parser.add_argument(
      "--ignore-missing",
      action="store_true",
      help="Exit 0 when the policy is already gone, instead of failing.",
  )
  ctx_mod.add_confirmation_args(parser)
  ctx_mod.add_common_args(parser)


def _report_absent(ctx: ctx_mod.Context, wanted: str, reason: str) -> int:
  """Reports a policy that `--ignore-missing` lets delete skip; returns 0."""
  if ctx.as_json:
    ctx_mod.print_status(
        "ABSENT", project=ctx.project, region=ctx.region, policy=wanted
    )
  else:
    print(f"No policy matching '{wanted}'; {reason}.")
  return 0


@_exits_on_unreadable
def run_delete(args: argparse.Namespace) -> int:
  """Deletes one policy. Exits non-zero if it was not found or not deleted."""
  ctx = ctx_mod.context_from_args(args)
  views = load_views(ctx)
  wanted = args.policy
  match = _find_policy(views, wanted)
  if match is None:
    if args.ignore_missing:
      return _report_absent(ctx, wanted, "nothing to delete")
    return _not_found(ctx, wanted, views)

  if not ctx_mod.confirm_significant(
      f"delete policy '{match.policy_id}' ({match.display_name}) in"
      f" {ctx.project}/{ctx.region}",
      "agents-cli sgp policy delete",
      yes=args.yes,
      as_json=ctx.as_json,
  ):
    return 1

  resp = ctx.client.delete(
      delete_url(ctx, match.policy_id, args.etag or match.etag),
      user_project=True,
  )
  if resp.status == 404:
    if args.ignore_missing:
      return _report_absent(ctx, match.policy_id, "it was already gone")
    return ctx_mod.print_error(
        ctx.as_json, f"Policy '{match.policy_id}' was already gone."
    )
  if not resp.ok:
    return ctx_mod.print_error(
        ctx.as_json, ctx.client.format_error(resp, "Delete failed")
    )

  base_url = f"{disc.sgp_aiplatform_base_url(ctx)}/v1"
  try:
    gcp.wait_lro(
        ctx.client,
        resp,
        base_url,
        f"delete policy '{match.policy_id}'",
        timeout_s=120,
        interval_s=2,
    )
  except gcp.OperationError as e:
    return ctx_mod.print_error(ctx.as_json, str(e))

  if ctx.as_json:
    ctx_mod.print_status(
        "DELETED",
        project=ctx.project,
        region=ctx.region,
        policyId=match.policy_id,
        displayName=match.display_name,
    )
    return 0

  # Echo the whole policy: after this, nothing else records what it said.
  print(f"Deleted policy '{match.policy_id}' from {ctx.project}/{ctx.region}.")
  print(f"  displayName: {match.display_name}")
  print(f"  agent:       {match.agent}")
  print(f"  scope:       {_scope_label(match)}")
  print(f"  constraint:  {match.constraint}")
  if match.denial_message:
    print(f"  denialMessage: {match.denial_message}")
  return 0


@_exits_on_unreadable
def run_review(args: argparse.Namespace) -> int:
  """Prints structural findings and evidence. Advisory; exits 0 if it ran."""
  ctx = ctx_mod.context_from_args(args)
  proj = disc.discover_project(ctx)
  _require_readable(
      proj, "agents", "reasoning_engines", "sgp_policies", "engine"
  )
  servers, servers_note = disc.list_mcp_servers(ctx)
  if servers_note:
    raise ListUnavailableError(servers_note)
  views = build_views(proj, servers)
  rows = agents.build_rows(proj)
  findings = review_findings(views, rows, servers, proj.engine_state)

  if ctx.as_json:
    print(
        json.dumps(
            {
                "project": ctx.project,
                "region": ctx.region,
                "findings": [
                    {
                        "severity": f.severity,
                        "policyId": f.policy_id,
                        "message": f.message,
                    }
                    for f in findings
                ],
                "policies": [v.as_dict() for v in views],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0
  print(render_review(ctx, views, findings, servers))
  return 0


def _add_list_args(parser: argparse.ArgumentParser) -> None:
  """Adds the flags for `policy list`."""
  parser.add_argument(
      "--agent", help="Only policies targeting this agent (name or id)."
  )
  parser.add_argument(
      "--full",
      action="store_true",
      help=(
          "Include ids, timestamps, etag and agent identity for every policy"
          " shown, rather than just the constraint."
      ),
  )
  ctx_mod.add_common_args(parser)


@_exits_on_unreadable
def run_list(args: argparse.Namespace) -> int:
  """Prints policies. Exits 0 unless the policies could not be read."""
  ctx = ctx_mod.context_from_args(args)
  wanted = args.agent
  views = load_views(ctx, need_agent_names=bool(wanted))
  if wanted:
    views = [
        v for v in views if wanted in (v.agent, gcp.basename(v.agent_resource))
    ]

  if ctx.as_json:
    print(
        json.dumps(
            {
                "project": ctx.project,
                "region": ctx.region,
                "policies": [v.as_dict() for v in views],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0

  print(f"Project: {ctx.project}    Region: {ctx.region}")
  print()
  if not views:
    scope = f" governing '{wanted}'" if wanted else ""
    print(f"No SGP policies{scope} in this project/region.")
    return 0
  if args.full:
    print("\n\n".join(render_detail(v) for v in views))
  else:
    print(render_views(views))
  print()
  print(f"{len(views)} polic{'y' if len(views) == 1 else 'ies'}.")
  return 0


@_exits_on_unreadable
def run_describe(args: argparse.Namespace) -> int:
  """Prints one policy in full. Exits 1 if it is not found or unreadable."""
  ctx = ctx_mod.context_from_args(args)
  views = load_views(ctx)
  wanted = args.policy
  match = _find_policy(views, wanted)
  if match is None:
    return _not_found(ctx, wanted, views)
  if ctx.as_json:
    print(json.dumps(match.as_dict(), indent=2, sort_keys=True))
    return 0
  print(render_detail(match))
  return 0


def _confirm_request(
    ctx: ctx_mod.Context,
    args: argparse.Namespace,
    request: dict[str, Any],
    action_desc: str,
    command_name: str,
) -> bool:
  """Shows the exact request, then asks for confirmation like `delete` does."""
  if not args.yes and not ctx.as_json:
    sys.stderr.write(
        f"{request['method']} {request['url']}\n"
        f"{json.dumps(request['body'], indent=2, sort_keys=True)}\n"
    )
  return ctx_mod.confirm_significant(
      action_desc,
      command_name,
      yes=args.yes,
      as_json=ctx.as_json,
      request=request,
  )


def _add_create_args(parser: argparse.ArgumentParser) -> None:
  """Adds the flags for `policy create`."""
  parser.add_argument(
      "--agent", required=True, help="Agent display name or Agent Registry id."
  )
  parser.add_argument(
      "--name", required=True, help="Display name for the policy."
  )
  parser.add_argument(
      "--constraint",
      required=True,
      help="The natural-language constraint the policy enforces.",
  )
  parser.add_argument("--description", help="Optional policy description.")
  parser.add_argument(
      "--denial-message",
      help=(
          "Optional custom message shown to end users when this policy denies"
          f" a request (max {MAX_DENIAL_MESSAGE_LEN} characters)."
      ),
  )
  parser.add_argument(
      "--policy-id",
      help="Resource id for the policy. Defaults to a slug of --name.",
  )
  parser.add_argument(
      "--mcp-server",
      help="Scope the policy to this MCP server (short name, see `mcp list`).",
  )
  parser.add_argument(
      "--tool",
      action="append",
      default=[],
      help=(
          "Scope to this tool on --mcp-server. Repeatable. Omit to cover every"
          " tool on the server."
      ),
  )
  parser.add_argument(
      "--print-body",
      action="store_true",
      help="Print the request that would be sent, and exit without sending.",
  )
  ctx_mod.add_confirmation_args(parser)
  ctx_mod.add_common_args(parser)


@_exits_on_unreadable
def run_create(args: argparse.Namespace) -> int:
  """Validates inputs, then posts the policy. Exits non-zero on failure."""
  ctx = ctx_mod.context_from_args(args)
  policy_id = args.policy_id or slugify(args.name)
  try:
    if not util.validate_resource_id(policy_id):
      raise PolicyInputError(
          f"Invalid policy ID '{policy_id}'. Must be 1-63 characters, start"
          " with a lowercase letter, and contain only lowercase letters,"
          " digits, and hyphens (not ending in a hyphen)."
      )
    _validate_denial_message(args.denial_message)
    server = resolve_mcp_server(ctx, args.mcp_server, args.tool)
    agent_resource = resolve_agent(ctx, args.agent)
    body = build_body(
        agent_resource=agent_resource,
        display_name=args.name,
        constraint=args.constraint,
        description=args.description,
        server_resource=server.resource if server else None,
        tools=args.tool,
        denial_message=args.denial_message,
    )
  except PolicyInputError as e:
    return ctx_mod.print_error(ctx.as_json, str(e))

  url = create_url(ctx, policy_id)
  if args.print_body:
    print(f"POST {url}")
    print(json.dumps(body, indent=2, sort_keys=True))
    return 0

  if not _confirm_request(
      ctx,
      args,
      {"method": "POST", "url": url, "body": body},
      f"create policy '{policy_id}' ({args.name}) for agent"
      f" {gcp.basename(agent_resource)} in {ctx.project}/{ctx.region}",
      "agents-cli sgp policy create",
  ):
    return 1

  resp = ctx.client.post(url, body, user_project=True)
  if resp.status == 409:
    return ctx_mod.print_error(
        ctx.as_json,
        f"A policy with id '{policy_id}' already exists. Pass --policy-id"
        " to choose another, or delete the existing one.",
    )
  if not resp.ok:
    return ctx_mod.print_error(
        ctx.as_json, ctx.client.format_error(resp, "Policy creation failed")
    )

  base_url = f"{disc.sgp_aiplatform_base_url(ctx)}/v1"
  try:
    gcp.wait_lro(
        ctx.client,
        resp,
        base_url,
        f"create policy '{policy_id}'",
        timeout_s=120,
        interval_s=2,
    )
  except gcp.OperationError as e:
    return ctx_mod.print_error(ctx.as_json, str(e))

  created = (resp.data or {}).get("response") or resp.data or {}
  if ctx.as_json:
    print(json.dumps(created, indent=2, sort_keys=True))
    return 0
  print(f"Created policy '{policy_id}' in {ctx.project}/{ctx.region}.")
  print(f"  displayName: {created.get('displayName', args.name)}")
  print(f"  agent:       {gcp.basename(agent_resource)}")
  if args.mcp_server:
    scope = ", ".join(args.tool) if args.tool else "all tools"
    print(f"  scope:       {args.mcp_server} ({scope})")
  print(f"  constraint:  {args.constraint}")
  denial_msg = _extract_denial_message(created) or (args.denial_message or None)
  if denial_msg:
    print(f"  denialMessage: {denial_msg}")
  return 0


def register(subparsers: argparse._SubParsersAction) -> None:
  """Registers the `policy` namespace on the root parser."""
  parser = subparsers.add_parser(
      "policy",
      help="Create, read, review, update, delete SGP policies; show history.",
      description=__doc__,
      formatter_class=argparse.RawDescriptionHelpFormatter,
  )
  _configure_subcommands(parser)


def _configure_subcommands(
    parser: argparse.ArgumentParser,
) -> argparse._SubParsersAction:
  """Attaches the `policy` subcommands to a parser and returns them."""
  commands = parser.add_subparsers(
      dest="policy_command", required=True, metavar="<command>"
  )
  create = commands.add_parser(
      "create", help="Create a policy governing one agent."
  )
  _add_create_args(create)
  create.set_defaults(func=run_create)

  list_parser = commands.add_parser(
      "list", help="Show policies, optionally only those governing one agent."
  )
  _add_list_args(list_parser)
  list_parser.set_defaults(func=run_list)

  describe = commands.add_parser(
      "describe", help="Full detail for one policy, by id or display name."
  )
  describe.add_argument("policy", help="Policy id or display name.")
  ctx_mod.add_common_args(describe)
  describe.set_defaults(func=run_describe)

  review = commands.add_parser(
      "review",
      help="Structural findings plus the evidence needed to judge the rest.",
  )
  ctx_mod.add_common_args(review)
  review.set_defaults(func=run_review)

  delete = commands.add_parser(
      "delete", help="Delete one policy, by id or display name."
  )
  _add_delete_args(delete)
  delete.set_defaults(func=run_delete)

  update = commands.add_parser(
      "update", help="Update fields on an existing policy."
  )
  _add_update_args(update)
  update.set_defaults(func=run_update)

  history = commands.add_parser(
      "history",
      help="Who created, updated or deleted policies, and when.",
      description=policy_history.__doc__,
      formatter_class=argparse.RawDescriptionHelpFormatter,
  )
  policy_history.add_args(history)
  history.set_defaults(func=policy_history.run_history)
  return commands


def _add_update_args(parser: argparse.ArgumentParser) -> None:
  """Adds the flags for `policy update`."""
  parser.add_argument("policy", help="Policy id or display name.")
  parser.add_argument("--name", help="New display name for the policy.")
  parser.add_argument(
      "--constraint",
      help="New natural-language constraint the policy enforces.",
  )
  parser.add_argument("--description", help="New policy description.")
  parser.add_argument(
      "--denial-message",
      help=(
          "New custom denial message"
          f" (max {MAX_DENIAL_MESSAGE_LEN} characters, or '' to clear)."
      ),
  )
  parser.add_argument(
      "--mcp-server",
      help="Scope the policy to this MCP server (or '' to remove scope).",
  )
  parser.add_argument(
      "--tool",
      action="append",
      default=[],
      help=(
          "Scope to this tool on --mcp-server. Repeatable. Omit to cover every"
          " tool on the server."
      ),
  )
  parser.add_argument(
      "--etag",
      help=(
          "Only update if the policy still has this etag. Defaults to the etag"
          " read just before updating."
      ),
  )
  parser.add_argument(
      "--print-body",
      action="store_true",
      help="Print the request that would be sent, and exit without sending.",
  )
  ctx_mod.add_confirmation_args(parser)
  ctx_mod.add_common_args(parser)


@_exits_on_unreadable
def run_update(args: argparse.Namespace) -> int:
  """Updates fields on an existing policy."""
  ctx = ctx_mod.context_from_args(args)
  try:
    _validate_denial_message(args.denial_message)
  except PolicyInputError as e:
    return ctx_mod.print_error(ctx.as_json, str(e))
  views = load_views(ctx)
  wanted = args.policy
  match = _find_policy(views, wanted)
  if match is None:
    return _not_found(ctx, wanted, views)

  body: dict[str, Any] = {}
  update_mask: list[str] = []

  if args.name is not None:
    body["displayName"] = args.name
    update_mask.append("displayName")
  if args.constraint is not None:
    body["naturalLanguageConstraint"] = args.constraint
    update_mask.append("naturalLanguageConstraint")
  if args.description is not None:
    body["description"] = args.description
    update_mask.append("description")
  if args.denial_message is not None:
    body["agentResponseCustomization"] = {"denialMessage": args.denial_message}
    update_mask.append("agentResponseCustomization.denialMessage")

  if args.mcp_server is not None:
    if _clears_scope(args.mcp_server):
      body["mcpTools"] = []
      update_mask.append("mcpTools")
    else:
      try:
        server = resolve_mcp_server(ctx, args.mcp_server, args.tool)
      except PolicyInputError as e:
        return ctx_mod.print_error(ctx.as_json, str(e))
      assert server  # A non-empty --mcp-server resolves or raises.
      body["mcpTools"] = build_mcp_tools(server.resource, args.tool)
      update_mask.append("mcpTools")
  elif args.tool:
    return ctx_mod.print_error(ctx.as_json, "--tool requires --mcp-server.")

  if not update_mask:
    return ctx_mod.print_error(
        ctx.as_json,
        "Nothing to update. Provide at least one of --name, "
        "--constraint, --description, --denial-message, or --mcp-server.",
    )

  etag = args.etag or match.etag
  if etag:
    body["etag"] = etag

  url = patch_url(ctx, match.policy_id, update_mask)
  if args.print_body:
    print(f"PATCH {url}")
    print(json.dumps(body, indent=2, sort_keys=True))
    return 0

  action = (
      f"update {', '.join(update_mask)} of policy '{match.policy_id}'"
      f" ({match.display_name}) in {ctx.project}/{ctx.region}"
  )
  if body.get("mcpTools") == []:
    action += ", removing its MCP scope so it covers every tool"
  if not _confirm_request(
      ctx,
      args,
      {"method": "PATCH", "url": url, "body": body},
      action,
      "agents-cli sgp policy update",
  ):
    return 1

  resp = ctx.client.patch(url, body, user_project=True)
  if resp.status == 404:
    return ctx_mod.print_error(
        ctx.as_json, f"Policy '{match.policy_id}' was not found."
    )
  if resp.status == 409:
    return ctx_mod.print_error(
        ctx.as_json,
        f"Policy '{match.policy_id}' was modified concurrently "
        "(etag conflict). Re-read and retry.",
    )
  if not resp.ok:
    return ctx_mod.print_error(
        ctx.as_json, ctx.client.format_error(resp, "Policy update failed")
    )

  base_url = f"{disc.sgp_aiplatform_base_url(ctx)}/v1"
  try:
    gcp.wait_lro(
        ctx.client,
        resp,
        base_url,
        f"update policy '{match.policy_id}'",
        timeout_s=120,
        interval_s=2,
    )
  except gcp.OperationError as e:
    return ctx_mod.print_error(ctx.as_json, str(e))

  updated = (resp.data or {}).get("response") or resp.data or {}
  if ctx.as_json:
    print(json.dumps(updated, indent=2, sort_keys=True))
    return 0

  print(f"Updated policy '{match.policy_id}' in {ctx.project}/{ctx.region}.")
  print(f"  displayName: {updated.get('displayName', match.display_name)}")
  print(f"  agent:       {match.agent}")
  if "mcpTools" in update_mask:
    if _clears_scope(args.mcp_server):
      print("  scope:       agent-wide (every tool)")
    else:
      scope = ", ".join(args.tool) if args.tool else "all tools"
      print(f"  scope:       {args.mcp_server} ({scope})")
  else:
    print(f"  scope:       {_scope_label(match)}")
  print(
      "  constraint: "
      f" {updated.get('naturalLanguageConstraint', match.constraint)}"
  )
  if "agentResponseCustomization.denialMessage" in update_mask:
    if args.denial_message == "":
      print("  denialMessage: (cleared)")
    else:
      print(
          "  denialMessage:"
          f" {_extract_denial_message(updated) or args.denial_message}"
      )
  else:
    denial_msg = _extract_denial_message(updated) or match.denial_message
    if denial_msg:
      print(f"  denialMessage: {denial_msg}")
  return 0
