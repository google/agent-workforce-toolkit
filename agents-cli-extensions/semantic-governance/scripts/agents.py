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

"""Lists the agents in a project and shows which ones an SGP policy governs.

It combines three sources that no single API call spans:

  * the Agent Registry  -- what is registered
  * reasoningEngines    -- what is deployed, and which gateway it egresses
                           through
  * semanticGovernancePolicies -- what governs what

Always exits 0.

Usage:
  agents-cli sgp agents list --project=PROJECT --region=REGION
  agents-cli sgp agents describe AGENT --project=PROJECT --region=REGION
"""

from __future__ import annotations

import argparse
import dataclasses
import json

from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import gcp

_NONE = "--"


@dataclasses.dataclass
class AgentRow:
  """One agent, joined across registry, engine, gateway, and policies."""

  display: str
  registry_id: str | None = None
  engine_id: str | None = None
  gateway: str | None = None
  policies: list[str] = dataclasses.field(default_factory=list)
  notes: list[str] = dataclasses.field(default_factory=list)

  @property
  def governed(self) -> bool:
    """Governed means SGP can act on it: on a gateway, with a policy."""
    return bool(self.gateway) and bool(self.policies)

  def as_dict(self) -> dict[str, object]:
    return {
        "displayName": self.display,
        "registryId": self.registry_id,
        "engineId": self.engine_id,
        "gateway": self.gateway,
        "policies": self.policies,
        "governed": self.governed,
        "notes": self.notes,
    }


def build_rows(proj: disc.RegionTopology) -> list[AgentRow]:
  """Joins registry agents, reasoning engines, and policies into rows.

  Every degradation case is represented as a row or a note rather than an
  error: unregistered engines, registry entries whose engine is gone, agents
  bound to no gateway, and policies aimed at agents that do not exist.

  Args:
    proj: The discovered project topology.

  Returns:
    One AgentRow per registry agent, plus one per deployed-but-unregistered
    reasoning engine, ordered registry-first then by display name.
  """
  engines_by_id = {
      gcp.basename(e.get("name")): e for e in proj.reasoning_engines
  }
  policies_by_agent = _policies_by_agent(proj)
  engines_known = "reasoning_engines" not in proj.unreadable
  policies_known = "sgp_policies" not in proj.unreadable
  claimed_names: set[str] = set()
  claimed_ids: set[str] = set()
  rows: list[AgentRow] = []

  for agent in proj.agents:
    registry_id = gcp.basename(agent.get("name"))
    row = AgentRow(
        display=agent.get("displayName") or registry_id or "(unnamed)",
        registry_id=registry_id,
        policies=sorted(policies_by_agent.get(registry_id or "", [])),
    )
    rows.append(row)
    engine_id = disc.engine_id_from_agent(agent)
    if not engine_id:
      row.notes.append("not engine-backed")
      continue
    row.engine_id = engine_id
    claimed_ids.add(engine_id)
    engine = engines_by_id.get(engine_id)
    if engine is None:
      row.notes.append(
          "engine missing" if engines_known else "engine list unavailable"
      )
      continue
    if engine.get("name"):
      claimed_names.add(engine["name"])
    gateway = disc.gateway_ref_from_engine(engine)
    if not gateway:
      row.notes.append("not on a gateway")
      continue
    row.gateway = gcp.basename(gateway)
    if not row.policies and policies_known:
      row.notes.append("ungoverned")

  for engine in proj.reasoning_engines:
    eng_name = engine.get("name")
    eng_id = gcp.basename(eng_name)
    if (eng_name and eng_name in claimed_names) or eng_id in claimed_ids:
      continue
    gateway = disc.gateway_ref_from_engine(engine)
    rows.append(
        AgentRow(
            display=engine.get("displayName") or eng_id or "(unnamed)",
            engine_id=eng_id,
            gateway=gcp.basename(gateway) if gateway else None,
            notes=["deployed but not registered"],
        )
    )
  return rows


def _policies_by_agent(proj: disc.RegionTopology) -> dict[str, list[str]]:
  """Maps a registry agent basename to the policies targeting it."""
  out: dict[str, list[str]] = {}
  for policy in proj.sgp_policies:
    target = gcp.basename(policy.get("agent"))
    if not target:
      continue
    display = policy.get("displayName") or gcp.basename(policy.get("name"))
    out.setdefault(target, []).append(display or "(unnamed)")
  return out


def orphan_policies(proj: disc.RegionTopology) -> list[str]:
  """Policies whose target agent is not in the Agent Registry.

  Args:
    proj: The discovered topology.

  Returns:
    "policy -> agent" strings, sorted. Empty if the agent list is unreadable,
    since no target can then be called unregistered.
  """
  if "agents" in proj.unreadable:
    return []
  known = {gcp.basename(a.get("name")) for a in proj.agents}
  out = []
  for policy in proj.sgp_policies:
    target = gcp.basename(policy.get("agent"))
    if target and target not in known:
      display = policy.get("displayName") or gcp.basename(policy.get("name"))
      out.append(f"{display} -> {target}")
  return sorted(out)


def _header_lines(ctx: ctx_mod.Context, proj: disc.RegionTopology) -> list[str]:
  """Project-level context above the table.

  Names the project and region explicitly. SGP is regional, so an inventory
  only means something alongside where it was taken; a caller that guessed the
  wrong region otherwise gets a plausible empty result with nothing in the
  output to contradict it.

  Args:
    ctx: The project/region the inventory was taken in.
    proj: The discovered project topology.

  Returns:
    The header lines to print above the table.
  """
  if proj.engine is None:
    engine = "not provisioned"
  else:
    engine = proj.engine_state or "state unknown"
  lines = [
      f"Project: {ctx.project}    Region: {ctx.region}",
      f"SGP engine: {engine}    policies: {_count(proj, 'sgp_policies')}",
      (
          f"Agent Registry: {_count(proj, 'agents')} agent(s)    "
          f"reasoning engines: {_count(proj, 'reasoning_engines')}"
      ),
  ]
  if proj.unreadable:
    lines.extend(f"Note: {note}" for note in proj.notes)
  return lines


def _count(proj: disc.RegionTopology, field: str) -> str:
  """Returns the length of a topology list field, or "unavailable"."""
  if field in proj.unreadable:
    return "unavailable"
  return str(len(getattr(proj, field)))


def render_text(
    ctx: ctx_mod.Context, proj: disc.RegionTopology, rows: list[AgentRow]
) -> str:
  """Renders a compact fixed-width table.

  Deliberately terse: an agent driving this must not need a formatting flag to
  get a correct answer, and long output invites truncation.

  Args:
    ctx: The project/region the inventory was taken in, for the header.
    proj: The discovered project topology, for the header.
    rows: The joined agent rows.

  Returns:
    The full report as a string.
  """
  out = _header_lines(ctx, proj)
  out.append("")
  if not rows:
    out.append("No agents found in this project/region.")
    return "\n".join(out)

  headers = ("AGENT", "ENGINE ID", "GATEWAY", "POLICIES", "NOTES")
  table = [
      (
          r.display,
          r.engine_id or _NONE,
          r.gateway or _NONE,
          str(len(r.policies)),
          "; ".join(r.notes),
      )
      for r in rows
  ]
  widths = [
      max(len(headers[i]), max((len(t[i]) for t in table), default=0))
      for i in range(len(headers))
  ]
  out.append(
      "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip()
  )
  for cells in table:
    out.append(
        "  ".join(c.ljust(widths[i]) for i, c in enumerate(cells)).rstrip()
    )

  out.append("")
  if "sgp_policies" in proj.unreadable:
    out.append("Governance unknown: the SGP policy list couldn't be read.")
  else:
    governed = sum(1 for r in rows if r.governed)
    out.append(f"{governed} of {len(rows)} agent(s) governed by an SGP policy.")
  for orphan in orphan_policies(proj):
    out.append(f"Policy targets an unregistered agent: {orphan}")
  return "\n".join(out)


def _render_json(
    ctx: ctx_mod.Context, proj: disc.RegionTopology, rows: list[AgentRow]
) -> str:
  return json.dumps(
      {
          "project": ctx.project,
          "region": ctx.region,
          "engineState": proj.engine_state if proj.engine else None,
          "engineProvisioned": proj.engine is not None,
          "policyCount": len(proj.sgp_policies),
          "agents": [r.as_dict() for r in rows],
          "orphanPolicies": orphan_policies(proj),
          "unreadable": sorted(proj.unreadable),
          "notes": proj.notes,
      },
      indent=2,
      sort_keys=True,
  )


def register(subparsers: argparse._SubParsersAction) -> None:
  """Registers the `agents` namespace on the root parser."""
  parser = subparsers.add_parser(
      "agents",
      help="Inventory agents and show which are governed by SGP.",
      description=__doc__,
      formatter_class=argparse.RawDescriptionHelpFormatter,
  )
  commands = parser.add_subparsers(
      dest="agents_command", required=True, metavar="<command>"
  )

  list_parser = commands.add_parser(
      "list", help="Table of every agent with its SGP policy coverage."
  )
  ctx_mod.add_common_args(list_parser)
  list_parser.set_defaults(func=run_list)

  describe_parser = commands.add_parser(
      "describe", help="Detail for one agent, by display name or registry id."
  )
  describe_parser.add_argument(
      "agent", help="Agent display name or Agent Registry id."
  )
  ctx_mod.add_common_args(describe_parser)
  describe_parser.set_defaults(func=run_describe)


def run_list(args: argparse.Namespace) -> int:
  """Prints the agent coverage table. Always exits 0 -- this reports."""
  ctx = ctx_mod.context_from_args(args)
  proj = disc.discover_project(ctx)
  rows = build_rows(proj)
  if ctx.as_json:
    print(_render_json(ctx, proj, rows))
  else:
    print(render_text(ctx, proj, rows))
  return 0


def run_describe(args: argparse.Namespace) -> int:
  """Prints detail for one agent. Exits 1 only if the agent is not found."""
  ctx = ctx_mod.context_from_args(args)
  proj = disc.discover_project(ctx)
  rows = build_rows(proj)
  wanted = args.agent
  matches = [
      r for r in rows if wanted in (r.display, r.registry_id, r.engine_id)
  ]
  if not matches:
    known = ", ".join(sorted(r.display for r in rows)) or "(none)"
    return ctx_mod.print_error(
        ctx.as_json, f"No agent matching '{wanted}'. Known agents: {known}"
    )
  if ctx.as_json:
    print(json.dumps([r.as_dict() for r in matches], indent=2, sort_keys=True))
    return 0
  if len(matches) > 1:
    print(
        f"Warning: Multiple agents match '{wanted}'. Showing all "
        f"{len(matches)} matches (disambiguate by registry ID or engine ID):"
    )
    print()
  for i, row in enumerate(matches):
    if len(matches) > 1:
      print(f"--- Agent {i + 1} of {len(matches)}: {row.display} ---")
    print(f"Agent:      {row.display}")
    print(f"Registry:   {row.registry_id or _NONE}")
    print(f"Engine:     {row.engine_id or _NONE}")
    print(f"Gateway:    {row.gateway or _NONE}")
    print(f"Governed:   {'yes' if row.governed else 'no'}")
    print(f"Policies:   {', '.join(row.policies) if row.policies else _NONE}")
    if row.notes:
      print(f"Notes:      {'; '.join(row.notes)}")
    if len(matches) > 1 and i < len(matches) - 1:
      print()
  return 0
