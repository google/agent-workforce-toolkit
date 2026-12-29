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

"""Checks the SGP Engine: it exists, is ACTIVE, and is attached to a gateway.

There is at most one SemanticGovernancePolicyEngine per project+region, and to
function it must be attached to an Agent Gateway. "Attached" means some Agent
Gateway's PSC endpoint (forwarding rule) targets the engine's
pscServiceAttachment -- that closes the loop end to end:
  Engine -> service attachment -> PSC endpoint IP -> DNS A record -> extension.
"""

from __future__ import annotations

from sgplib import assessment_remediation
from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import gcp
from sgplib import report as report_mod
from sgplib import runner
from sgplib.report import Status

_SECTION = "SGP Engine"


def check_engine(
    ctx: ctx_mod.Context,
    proj: disc.RegionTopology,
    rep: report_mod.Report,
) -> None:
  """Engine existence + ACTIVE state (project-level singleton)."""
  if "engine" in proj.unreadable:
    runner.skip_unreadable(rep, _SECTION, "the SGP Engine")
    return
  if not proj.engine:
    rep.add(
        _SECTION,
        Status.FAIL,
        "SGP Engine not found",
        "The semanticGovernancePolicyEngine resource did not resolve.",
        remediation=assessment_remediation.setup(ctx.project, ctx.region),
    )
    return

  rep.add(_SECTION, Status.INFO, f"Engine endpoint: {proj.engine_endpoint}")
  if proj.engine_state == "ACTIVE":
    rep.add(_SECTION, Status.PASS, "Engine state is ACTIVE")
  else:
    rep.add(
        _SECTION,
        Status.FAIL,
        f"Engine state is {proj.engine_state} (expected ACTIVE)",
        "SGP cannot govern traffic until the engine is ACTIVE.",
        remediation=_engine_state_fix(ctx, proj.engine_state),
    )
  if proj.engine_psc_attachment:
    rep.add(
        _SECTION,
        Status.INFO,
        f"Engine pscServiceAttachment: {proj.engine_psc_attachment}",
    )


def _engine_state_fix(ctx: ctx_mod.Context, state: str | None) -> str:
  """Says what to do about an engine that is not ACTIVE, by its state."""
  setup_cmd = assessment_remediation.setup(ctx.project, ctx.region)
  if state == "PROVISIONING":
    return (
        "Wait for provisioning to finish; it takes from a few minutes to 15"
        " minutes or more."
    )
  if state == "DEPROVISIONING":
    return f"Wait for deprovisioning to finish, then run: {setup_cmd}"
  # INACTIVE (never provisioned, or deprovisioned) and FAILED: setup
  # provisions the engine again.
  return setup_cmd


def check_engine_attachment(
    ctx: ctx_mod.Context,
    proj: disc.RegionTopology,
    gateways: list[disc.GatewayTopology],
    rep: report_mod.Report,
) -> None:
  """Asserts the engine is attached to exactly one Agent Gateway."""
  del ctx
  if not proj.engine or not proj.engine_psc_attachment or not gateways:
    return
  want = gcp.normalize_service_attachment(proj.engine_psc_attachment)
  attached = [
      gw
      for gw in gateways
      if gcp.normalize_service_attachment(gw.psc_target) == want
  ]
  if not attached:
    if "agent_gateways" in proj.unreadable or any(
        "psc_rules" in gw.unreadable for gw in gateways
    ):
      runner.skip_unreadable(
          rep, _SECTION, "the Agent Gateways or their forwarding rules"
      )
      return
    rep.add(
        _SECTION,
        Status.FAIL,
        "SGP Engine is not attached to any Agent Gateway",
        "No gateway has a PSC endpoint targeting the engine's service "
        "attachment; the engine cannot govern traffic.",
        remediation=(
            "Create a PSC endpoint in the gateway's VPC targeting the engine's "
            "pscServiceAttachment."
        ),
    )
    return
  for gw in attached:
    rep.add(
        _SECTION,
        Status.PASS,
        f"SGP Engine is attached to Agent Gateway '{gw.label}'",
    )
  if len(attached) > 1:
    rep.add(
        _SECTION,
        Status.WARN,
        f"{len(attached)} gateways target the engine's service attachment",
    )
