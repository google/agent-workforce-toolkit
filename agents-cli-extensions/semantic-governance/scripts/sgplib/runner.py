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

"""Glue that runs project- and gateway-scoped checks and emits the report.

Kept separate from `context` to avoid an import cycle (discovery imports
context).
"""

from __future__ import annotations

from typing import Callable

from . import assessment_remediation
from . import context as ctx_mod
from . import discovery as disc
from . import report as report_mod

# Project-scoped checks read only the project topology.
ProjectCheckFn = Callable[
    [ctx_mod.Context, disc.RegionTopology, report_mod.Report], None
]
# Gateway-scoped checks read the project topology and one gateway topology.
GatewayCheckFn = Callable[
    [
        ctx_mod.Context,
        disc.RegionTopology,
        disc.GatewayTopology,
        report_mod.Report,
    ],
    None,
]


def add_target_info(
    ctx: ctx_mod.Context,
    gateways: list[disc.GatewayTopology],
    rep: report_mod.Report,
) -> None:
  """Adds a header section describing what was assessed."""
  rep.add("Target", report_mod.Status.INFO, f"Project: {ctx.project}")
  rep.add("Target", report_mod.Status.INFO, f"Region: {ctx.region}")
  if gateways:
    names = ", ".join(gw.label for gw in gateways)
    rep.add(
        "Target",
        report_mod.Status.INFO,
        f"Agent Gateways assessed ({len(gateways)}): {names}",
    )


def add_notes(
    proj: disc.RegionTopology,
    gateways: list[disc.GatewayTopology],
    rep: report_mod.Report,
) -> None:
  """Surfaces non-fatal discovery notes from the project and each gateway."""
  for note in proj.notes:
    rep.add("Discovery notes", report_mod.Status.INFO, note)
  for gw in gateways:
    for note in gw.notes:
      rep.add("Discovery notes", report_mod.Status.INFO, f"[{gw.label}] {note}")


def skip_unreadable(rep: report_mod.Report, section: str, what: str) -> None:
  """Reports a check as skipped because its input list couldn't be read."""
  rep.add(
      section,
      report_mod.Status.SKIP,
      f"Could not read {what}; skipping this check",
      "The cause is listed under Discovery notes.",
  )


def emit(ctx: ctx_mod.Context, rep: report_mod.Report) -> None:
  """Prints the report as JSON or text according to the context."""
  if ctx.as_json:
    print(rep.render_json())
  else:
    print(rep.render_text(color=ctx.color))


def discover_all(
    ctx: ctx_mod.Context,
) -> tuple[disc.RegionTopology, list[disc.GatewayTopology]]:
  """Discovers the project topology and every targeted gateway's topology."""
  proj = disc.discover_project(ctx)
  disc.discover_iam(ctx, proj)
  disc.discover_dashboard(ctx, proj)
  listing = disc.resolve_gateways(ctx)
  if listing.note:
    proj.notes.append(listing.note)
  if listing.items is None:
    proj.unreadable.add("agent_gateways")
    if listing.service_disabled:
      proj.disabled.add("agent_gateways")
  gateways = [disc.discover_gateway(ctx, g) for g in listing.items or []]
  return proj, gateways


def add_missing_gateways(
    ctx: ctx_mod.Context,
    proj: disc.RegionTopology,
    gateways: list[disc.GatewayTopology],
    rep: report_mod.Report,
) -> None:
  """Reports when there are no gateways to assess, or they couldn't be read."""
  if gateways:
    return
  if "agent_gateways" in proj.unreadable:
    skip_unreadable(rep, "Agent Gateways", "the Agent Gateway list")
    return
  rep.add(
      "Agent Gateways",
      report_mod.Status.FAIL,
      "No Agent Gateways found in this project/region",
      remediation=assessment_remediation.setup(ctx.project, ctx.region),
  )
