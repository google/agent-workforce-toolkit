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

"""Checks agents and Agent Registry <-> reasoning engine consistency.

An SGP-governed agent needs two things that must agree: an entry in the Agent
Registry (what the gateway governs) and a backing reasoning engine deployed on
prod aiplatform. This verifies at least one agent exists and that every
engine-backed registry entry actually resolves to a live reasoning engine.
"""

from __future__ import annotations

from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import gcp
from sgplib import report as report_mod
from sgplib import runner
from sgplib.report import Status

_AGENTS = "Agents"
_ENGINES = "Reasoning engines"
_CONS = "Agent <-> engine consistency"


def check_agents(
    ctx: ctx_mod.Context,
    proj: disc.RegionTopology,
    rep: report_mod.Report,
) -> None:
  """At least one agent exists; registry entries match reasoning engines."""
  del ctx
  _check_agents_available(proj, rep)
  _report_reasoning_engines(proj, rep)
  _check_consistency(proj, rep)


def _check_agents_available(
    topo: disc.RegionTopology, rep: report_mod.Report
) -> None:
  """At least one agent must be registered for the gateway to govern."""
  if "agents" in topo.unreadable:
    runner.skip_unreadable(rep, _AGENTS, "the Agent Registry agent list")
    return
  if not topo.agents:
    rep.add(
        _AGENTS,
        Status.FAIL,
        "No agents registered in the Agent Registry",
        "SGP has nothing to govern until an eligible agent is deployed.",
        remediation=(
            "Deploy a reasoning engine with identity_type=AGENT_IDENTITY and "
            "agent_gateway_config so it registers as an agent."
        ),
    )
    return
  rep.add(
      _AGENTS,
      Status.PASS,
      f"{len(topo.agents)} agent(s) available in the Agent Registry",
  )
  for agent in topo.agents:
    name = agent.get("displayName") or gcp.basename(agent.get("name"))
    engine_id = disc.engine_id_from_agent(agent)
    suffix = f" (reasoningEngine {engine_id})" if engine_id else " (global)"
    rep.add(_AGENTS, Status.INFO, f"Agent: {name}{suffix}")


def _report_reasoning_engines(
    topo: disc.RegionTopology, rep: report_mod.Report
) -> None:
  """Lists the reasoning engines in the region."""
  if "reasoning_engines" in topo.unreadable:
    runner.skip_unreadable(rep, _ENGINES, "the reasoning engine list")
    return
  if not topo.reasoning_engines:
    rep.add(
        _ENGINES,
        Status.WARN,
        "No reasoning engines found in this project/region",
        "Engine-backed agents cannot function without a reasoning engine.",
    )
    return
  rep.add(
      _ENGINES,
      Status.PASS,
      f"{len(topo.reasoning_engines)} reasoning engine(s) deployed",
  )
  for engine in topo.reasoning_engines:
    name = engine.get("displayName") or "(unnamed)"
    rep.add(
        _ENGINES,
        Status.INFO,
        f"Engine: {name} ({gcp.basename(engine.get('name'))})",
    )


def _check_consistency(
    topo: disc.RegionTopology, rep: report_mod.Report
) -> None:
  """Every engine-backed registry entry must resolve to a live engine."""
  if {"agents", "reasoning_engines"} & topo.unreadable:
    runner.skip_unreadable(
        rep, _CONS, "the agent list or the reasoning engine list"
    )
    return
  engines_by_id = {
      gcp.basename(e.get("name")): e for e in topo.reasoning_engines
  }
  engine_backed = [
      (a, engine_id)
      for a in topo.agents
      if (engine_id := disc.engine_id_from_agent(a))
  ]

  if not engine_backed:
    rep.add(
        _CONS,
        Status.INFO,
        "No engine-backed agents in the registry to cross-check.",
    )
  registered_ids = set()
  for agent, engine_id in engine_backed:
    registered_ids.add(engine_id)
    display = agent.get("displayName") or gcp.basename(agent.get("name"))
    engine = engines_by_id.get(engine_id)
    if not engine:
      rep.add(
          _CONS,
          Status.FAIL,
          f"Registry agent '{display}' points at reasoningEngine "
          f"{engine_id}, which does not exist",
          remediation=(
              "Remove the stale registry entry or redeploy the reasoning"
              " engine."
          ),
      )
      continue
    rep.add(
        _CONS,
        Status.PASS,
        f"Registry agent '{display}' resolves to reasoningEngine {engine_id}",
    )
    engine_display = engine.get("displayName")
    if engine_display and engine_display != display:
      rep.add(
          _CONS,
          Status.WARN,
          f"displayName mismatch: registry '{display}' vs engine "
          f"'{engine_display}'",
      )

  for engine_id, engine in engines_by_id.items():
    if engine_id not in registered_ids:
      display = engine.get("displayName") or engine_id
      rep.add(
          _CONS,
          Status.INFO,
          f"reasoningEngine '{display}' ({engine_id}) is deployed but not "
          "registered as an agent",
      )
