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

"""Checks the SGP governance policies loaded in the engine.

These are semanticGovernancePolicies (the natural-language governance rules the
engine enforces) -- distinct from the networksecurity authzPolicies that wire
the extension onto the gateway. Each policy usually targets an agent, so this
also cross-checks that the referenced agent exists in the Agent Registry.
"""

from __future__ import annotations

from typing import Any

from sgplib import assessment_remediation
from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import gcp
from sgplib import report as report_mod
from sgplib import runner
from sgplib.report import Status

_SECTION = "SGP policies (governance)"


def check_policies(
    ctx: ctx_mod.Context,
    proj: disc.RegionTopology,
    rep: report_mod.Report,
) -> None:
  """Reports SGP policies and cross-checks their referenced agents."""
  if "sgp_policies" in proj.unreadable:
    runner.skip_unreadable(rep, _SECTION, "the SGP policy list")
    return
  policies = proj.sgp_policies
  if not policies:
    rep.add(
        _SECTION,
        Status.WARN,
        "No SGP governance policies are configured in the engine",
        "The engine will not govern any agent behavior until policies exist.",
        remediation=assessment_remediation.policy_create(
            ctx.project, ctx.region
        ),
    )
    return

  rep.add(_SECTION, Status.PASS, f"{len(policies)} SGP policy(ies) configured")
  agent_names = _registry_agent_names(proj)
  for policy in policies:
    _report_policy(policy, agent_names, rep)


def _report_policy(
    policy: dict[str, Any],
    agent_names: set[str] | None,
    rep: report_mod.Report,
) -> None:
  """Reports one policy and validates its agent reference if present.

  Args:
    policy: The semanticGovernancePolicy resource.
    agent_names: Registry agent basenames, or None if the list was unreadable.
    rep: The report to add results to.
  """
  display = policy.get("displayName") or gcp.basename(policy.get("name"))
  rep.add(_SECTION, Status.INFO, f"Policy: {display}")

  agent_ref = policy.get("agent")
  if not agent_ref:
    return
  if agent_names is None:
    rep.add(
        _SECTION,
        Status.INFO,
        f"Policy '{display}' targets agent {gcp.basename(agent_ref)} "
        "(registry list unavailable to cross-check)",
    )
    return
  if gcp.basename(agent_ref) in agent_names:
    rep.add(
        _SECTION,
        Status.PASS,
        f"Policy '{display}' targets a registered agent "
        f"({gcp.basename(agent_ref)})",
    )
  else:
    rep.add(
        _SECTION,
        Status.WARN,
        f"Policy '{display}' targets agent {gcp.basename(agent_ref)}, "
        "which is not in the Agent Registry",
    )


def _registry_agent_names(proj: disc.RegionTopology) -> set[str] | None:
  """Returns the Agent Registry agents' basenames, or None if unreadable."""
  if "agents" in proj.unreadable:
    return None
  names = set()
  for agent in proj.agents:
    name = gcp.basename(agent.get("name"))
    if name:
      names.add(name)
  return names
