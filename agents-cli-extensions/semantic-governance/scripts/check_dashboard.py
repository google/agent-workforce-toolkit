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


"""Reports the region's quickstart metrics dashboard.

The dashboard is optional, so this check only informs: it never WARNs or
FAILs, and it says how to create or update the dashboard.
"""

from __future__ import annotations

from sgplib import context as ctx_mod
from sgplib import dashboard
from sgplib import discovery as disc
from sgplib import report as report_mod
from sgplib import runner
from sgplib.report import Status

_SECTION = "Metrics dashboard"


def _command(ctx: ctx_mod.Context, verb: str) -> str:
  return dashboard.command(ctx.project, ctx.region, verb)


def check_dashboard(
    ctx: ctx_mod.Context,
    proj: disc.RegionTopology,
    rep: report_mod.Report,
) -> None:
  """Reports whether the dashboard exists and is the current version."""
  dashboard_id = dashboard.dashboard_id(ctx.region)
  if "dashboard" in proj.disabled:
    rep.add(
        _SECTION,
        Status.SKIP,
        "The Cloud Monitoring API is disabled, so the dashboard can't be read",
        "Enable monitoring.googleapis.com to use SGP metrics.",
    )
    return
  if "dashboard" in proj.unreadable:
    runner.skip_unreadable(rep, _SECTION, f"dashboard {dashboard_id}")
    return
  found = proj.dashboard
  if found is None:
    rep.add(
        _SECTION,
        Status.INFO,
        f"No SGP metrics dashboard ({dashboard_id}) in this region",
        f"To create one, run: {_command(ctx, 'create')}",
    )
    return
  url = dashboard.console_url(ctx.project, ctx.region)
  if not dashboard.is_managed(found):
    rep.add(
        _SECTION,
        Status.INFO,
        f"Dashboard {dashboard_id} exists but was not created by agents-cli"
        " sgp",
        url,
    )
    return
  version = dashboard.version_of(found)
  if version != dashboard.VERSION:
    rep.add(
        _SECTION,
        Status.INFO,
        f"Dashboard {dashboard_id} is an older version ({version or 'none'};"
        f" current {dashboard.VERSION})",
        f"To update it, run: {_command(ctx, 'delete')}, then:"
        f" {_command(ctx, 'create')}",
    )
    return
  rep.add(_SECTION, Status.PASS, f"Dashboard {dashboard_id} exists", url)
