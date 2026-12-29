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

"""Checks that the Google Cloud APIs SGP needs, or benefits from, are enabled.

These are Google's own service identifiers (not user-chosen resource names), so
matching them by name is correct.
"""

from __future__ import annotations

from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import endpoints
from sgplib import report as report_mod
from sgplib import runner
from sgplib.report import Status

_SECTION = "Google Cloud APIs"


def check_apis(
    ctx: ctx_mod.Context,
    proj: disc.RegionTopology,
    rep: report_mod.Report,
) -> None:
  """Reports which required/recommended APIs are enabled on the project."""
  if "enabled_services" in proj.unreadable:
    runner.skip_unreadable(rep, _SECTION, "the enabled-service list")
    return
  enabled = proj.enabled_services

  def enable_command(apis: list[str]) -> str:
    return f"gcloud services enable {' '.join(apis)} --project={ctx.project}"

  missing: list[str] = []
  for apis, status in (
      (endpoints.required_apis(), Status.FAIL),
      (endpoints.recommended_apis(), Status.WARN),
  ):
    for api in apis:
      if api in enabled:
        rep.add(_SECTION, Status.PASS, f"{api} enabled")
        continue
      missing.append(api)
      rep.add(
          _SECTION,
          status,
          f"{api} is not enabled",
          endpoints.api_reason(api),
          remediation=enable_command([api]),
      )
  if len(missing) > 1:
    # An INFO line shows its detail; the command goes there.
    rep.add(
        _SECTION,
        Status.INFO,
        f"To enable all {len(missing)} missing APIs at once:",
        enable_command(missing),
    )
