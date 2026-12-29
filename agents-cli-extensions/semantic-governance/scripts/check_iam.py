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

"""Checks that the service accounts SGP uses hold the required IAM roles.

Always checks the Agent Gateway Service Agent's DNS-peering validation roles
(`roles/compute.networkViewer` and `roles/dns.reader`) and the AI Platform
Service Agent's `roles/aiplatform.serviceAgent`. `roles/compute.networkAdmin`
and `roles/dns.admin` on the AI Platform Service Agent are checked only when
the SGP Engine uses Google-managed binding (`gatewayConfigs`). Under
self-managed binding, the caller manages the PSC endpoint and private DNS
records directly.
"""

from __future__ import annotations

from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import iam
from sgplib import report as report_mod
from sgplib import runner
from sgplib.report import Status

_SECTION = "IAM roles"


def _remediation(ctx: ctx_mod.Context, grant: iam.Grant) -> str:
  return (
      f"gcloud projects add-iam-policy-binding {ctx.project}"
      f" --member={grant.member} --role={grant.role}"
  )


def check_iam(
    ctx: ctx_mod.Context,
    proj: disc.RegionTopology,
    rep: report_mod.Report,
) -> None:
  """Reports each grant: held, or missing (FAIL if SGP needs it, else WARN).

  Includes `roles/compute.networkAdmin` and `roles/dns.admin` only when the
  discovered SGP Engine uses Google-managed binding (`gatewayConfigs`).
  """
  if "iam_policy" in proj.disabled:
    rep.add(
        _SECTION,
        Status.SKIP,
        "The Cloud Resource Manager API is disabled, so the IAM policy can't"
        " be read",
        # A SKIP shows its detail but not a remediation.
        "To enable it: gcloud services enable"
        f" cloudresourcemanager.googleapis.com --project={ctx.project}",
    )
    return
  if "iam_policy" in proj.unreadable or proj.iam_policy is None:
    runner.skip_unreadable(rep, _SECTION, "the project IAM policy")
    return
  wanted = iam.grants(
      proj.project_number or "",
      google_managed_binding=disc.uses_google_managed_binding(proj.engine),
  )
  missing = set(iam.missing_grants(proj.iam_policy, wanted))
  for grant in wanted:
    if grant not in missing:
      rep.add(_SECTION, Status.PASS, f"{grant.principal} has {grant.role}")
      continue
    rep.add(
        _SECTION,
        Status.FAIL if grant.required else Status.WARN,
        f"{grant.principal} is missing {grant.role}",
        grant.purpose,
        remediation=_remediation(ctx, grant),
    )
