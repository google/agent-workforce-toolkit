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

"""Checks the authz policies and extension on one gateway -- by content.

Policy *names* are reported but not asserted; what matters is that the required
behaviors are present on policies that target the gateway:

  * a base ALLOW (REQUEST_AUTHZ) policy that permits traffic,
  * an ALLOW that covers Google APIs egress (or a broad allow-all that does),
  * a CUSTOM CONTENT_AUTHZ policy wired to an authz extension (the SGP hook),
    and that extension pointing at the SGP service hostname with failOpen=false.
"""

from __future__ import annotations

from typing import Any

from sgplib import assessment_remediation
from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import gcp
from sgplib import report as report_mod
from sgplib import runner
from sgplib import util
from sgplib.report import Status


def _pol(gw: disc.GatewayTopology) -> str:
  return f"[{gw.label}] AuthZ policies"


def _ext(gw: disc.GatewayTopology) -> str:
  return f"[{gw.label}] AuthZ extension"


def check_authz(
    ctx: ctx_mod.Context,
    proj: disc.RegionTopology,
    gw: disc.GatewayTopology,
    rep: report_mod.Report,
) -> None:
  """Runs authz policy + extension content checks for one gateway."""
  del proj
  if "authz_policies" in gw.unreadable:
    runner.skip_unreadable(rep, _pol(gw), "the authz policy list")
  else:
    _check_policies(ctx, gw, rep)
  _report_extensions(gw, rep)


def _check_policies(
    ctx: ctx_mod.Context, gw: disc.GatewayTopology, rep: report_mod.Report
) -> None:
  """Checks the authz policies that target this gateway."""
  policies = gw.authz_policies
  if not policies:
    rep.add(
        _pol(gw),
        Status.FAIL,
        "No authz policies target this gateway",
        remediation=(
            "Create the base allow policy and the SGP CUSTOM/CONTENT_AUTHZ "
            "policy targeting the gateway."
        ),
    )
  else:
    for policy in policies:
      rep.add(
          _pol(gw),
          Status.INFO,
          f"{gcp.basename(policy.get('name'))}: "
          f"action={policy.get('action')} "
          f"profile={policy.get('policyProfile')}",
      )

  broad_allow = _find_broad_allow(policies)
  _check_base_allow(gw, broad_allow, rep)
  _check_google_apis_allow(gw, policies, broad_allow, rep)
  _check_sgp_custom(ctx, gw, policies, rep)


def _check_base_allow(
    gw: disc.GatewayTopology,
    broad_allow: dict[str, Any] | None,
    rep: report_mod.Report,
) -> None:
  """A base ALLOW policy permitting all paths should exist."""
  if broad_allow is None:
    rep.add(
        _pol(gw),
        Status.FAIL,
        "No base ALLOW policy permitting all traffic ('/') was found",
        remediation="Create an ALLOW policy with an httpRule path prefix '/'.",
    )
    return
  profile = broad_allow.get("policyProfile")
  detail = f"policy: {gcp.basename(broad_allow.get('name'))}"
  if profile in (None, "REQUEST_AUTHZ"):
    rep.add(
        _pol(gw),
        Status.PASS,
        "Base ALLOW (request authz) policy present",
        detail,
    )
  else:
    rep.add(
        _pol(gw),
        Status.WARN,
        f"Base ALLOW policy has profile {profile} (expected REQUEST_AUTHZ)",
        detail,
    )


def _check_google_apis_allow(
    gw: disc.GatewayTopology,
    policies: list[dict[str, Any]],
    broad_allow: dict[str, Any] | None,
    rep: report_mod.Report,
) -> None:
  """Google APIs egress must be permitted, directly or via the broad allow."""
  google_apis = _find_google_apis_allow(policies)
  if google_apis is not None:
    rep.add(
        _pol(gw),
        Status.PASS,
        "Google-APIs ALLOW policy present",
        f"policy: {gcp.basename(google_apis.get('name'))}",
    )
  elif broad_allow is not None:
    rep.add(
        _pol(gw),
        Status.PASS,
        "Google APIs egress is covered by the broad allow-all policy",
    )
  else:
    rep.add(
        _pol(gw),
        Status.WARN,
        "No policy explicitly allows googleapis.com egress",
    )


def _check_sgp_custom(
    ctx: ctx_mod.Context,
    gw: disc.GatewayTopology,
    policies: list[dict[str, Any]],
    rep: report_mod.Report,
) -> None:
  """The SGP CUSTOM CONTENT_AUTHZ policy wired to an extension must exist."""
  custom = _find_sgp_custom(policies)
  if custom is None:
    rep.add(
        _pol(gw),
        Status.FAIL,
        "No CUSTOM CONTENT_AUTHZ policy (the SGP hook) targets the gateway",
        remediation=(
            "Create a CUSTOM policy with policyProfile=CONTENT_AUTHZ whose "
            "customProvider.authzExtension references the SGP authz extension."
        ),
    )
    return
  rep.add(
      _pol(gw),
      Status.PASS,
      "SGP CUSTOM/CONTENT_AUTHZ policy present",
      f"policy: {gcp.basename(custom.get('name'))}",
  )
  ext_refs = (
      util.dig(custom, "customProvider", "authzExtension", "resources") or []
  )
  if not ext_refs:
    rep.add(
        _pol(gw), Status.FAIL, "CUSTOM policy has no authzExtension provider"
    )
  else:
    ext_id = gcp.basename(ext_refs[0]) or ext_refs[0]
    rep.add(
        _pol(gw), Status.INFO, f"CUSTOM policy -> authz extension: {ext_id}"
    )
    _check_referenced_extension(ctx, gw, ext_id, rep)
  _check_custom_scoping(ctx, gw, custom, rep)


def _check_referenced_extension(
    ctx: ctx_mod.Context,
    gw: disc.GatewayTopology,
    ext_id: str,
    rep: report_mod.Report,
) -> None:
  """The referenced extension exists; report its hostname and failOpen."""
  if "authz_extensions" in gw.unreadable:
    return  # _report_extensions reports the SKIP.
  match = None
  for ext in gw.authz_extensions:
    if gcp.basename(ext.get("name")) == ext_id:
      match = ext
      break
  if match is None:
    rep.add(
        _ext(gw),
        Status.FAIL,
        f"Referenced extension '{ext_id}' not found in the region listing",
        "The extension referenced by the AuthzPolicy does not exist in this "
        "region, causing policy evaluation to fail.",
        remediation=(
            f"Create the AuthzExtension '{ext_id}' in this region or update "
            "the AuthzPolicy to reference an existing extension."
        ),
    )
    return
  host = match.get("service") or match.get("authority")
  rep.add(
      _ext(gw),
      Status.PASS,
      f"Authz extension exists: {ext_id}",
      f"service: {host}",
  )
  # proto3 JSON omits false-valued fields, so an absent failOpen means false
  # (fail closed) -- the recommended, secure setting.
  if match.get("failOpen"):
    rep.add(
        _ext(gw),
        Status.WARN,
        "Extension failOpen=true (docs recommend false)",
        "With failOpen=true, engine outages let traffic through ungoverned.",
        remediation=assessment_remediation.authz_extension_fail_closed(
            ctx.project, ctx.region, ext_id
        ),
    )
  else:
    rep.add(_ext(gw), Status.PASS, "Extension fails closed (failOpen=false)")

  rep.add(_ext(gw), Status.INFO, enforcement_summary(match.get("metadata")))


def enforcement_summary(metadata: dict[str, Any] | None) -> str:
  """Describes the enforcement mode recorded on the authz extension.

  Reported unconditionally, and as INFO in both states: dry run is a
  deliberate, supported configuration rather than a defect. It is stated
  outright because a setup that passes every other check while blocking
  nothing is precisely the thing a reader should be told rather than left to
  infer from a clean run.

  Args:
    metadata: The extension's `metadata` map, or None.

  Returns:
    A one-line summary naming the mode and what it means for a DENY.
  """
  mode = (metadata or {}).get("sgpEnforcementMode")
  if mode == "DRY_RUN":
    detail = "policies evaluate and log verdicts, but no DENY blocks a request"
  elif mode:
    detail = "unrecognised value; expected DRY_RUN or the key to be absent"
  else:
    mode = "ENFORCE"
    detail = "a DENY blocks the request"
  return f"Enforcement: {mode} -- {detail}"


def scoping_strategy(whens: list[str]) -> tuple[list[str], list[str]]:
  """Names how a CUSTOM policy's CEL narrows traffic, and what that misses.

  SGP is meant to evaluate **agent-to-model** calls -- not agent-to-agent, and
  not agent-to-tool. There is no single correct CEL for that, because it
  depends on where the models are hosted, so the report names the strategy in
  use and its blind spot rather than silently passing any of them.

  Args:
    whens: The `when` expressions from the policy's httpRules.

  Returns:
    (strategies, implications). Both empty when nothing narrows the traffic.
  """
  joined = " ".join(whens).lower()
  strategies = []
  implications = []

  if "grpc" in joined:
    strategies.append("excludes gRPC")
  if "path" in joined or "generatecontent" in joined:
    strategies.append("restricts to model-invocation paths")
    implications.append(
        "Path scoping is host-independent, so it governs a model called through"
        " generativelanguage.googleapis.com or any other host. It matches only"
        " the method names it lists; SGP does not govern calls to other model"
        " methods."
    )
  if "host" in joined or "aiplatform" in joined:
    strategies.append("restricts by host")
    implications.append(
        "Host scoping governs only model calls sent to the host the CEL above"
        " names. An agent calling its model through a different host, e.g."
        " generativelanguage.googleapis.com, is not governed by SGP."
    )
  if strategies == ["excludes gRPC"]:
    implications.append(
        "Excluding gRPC alone still sends agent-to-tool and agent-to-agent"
        " HTTP traffic to the engine, which SGP is not meant to evaluate."
    )
  return strategies, implications


def _check_custom_scoping(
    ctx: ctx_mod.Context,
    gw: disc.GatewayTopology,
    custom: dict[str, Any],
    rep: report_mod.Report,
) -> None:
  """The CUSTOM policy must be scoped so it doesn't intercept all traffic.

  Non-LLM / gRPC traffic (e.g. Cloud Resource Manager) reaching the engine
  breaks agent startup. A CEL excluding gRPC, a CEL restricting to model
  paths or hosts, or operation host/path matchers all prevent that. Any of
  them passes; a match-everything CUSTOM policy does not.

  Which one is in use is reported explicitly, because each has a different
  blind spot and the choice depends on where the project's models are hosted.

  Args:
    ctx: The run context, for rendering the remediation command.
    gw: The gateway topology (for the section name).
    custom: The CUSTOM CONTENT_AUTHZ policy dict.
    rep: The report to append results to.
  """
  rules = util.dig(custom, "httpRules") or []
  whens = [when for rule in rules if (when := rule.get("when"))]
  strategies, implications = scoping_strategy(whens)

  if strategies:
    rep.add(
        _pol(gw),
        Status.PASS,
        f"CUSTOM policy scoping: {'; '.join(strategies)}",
    )
  elif _rules_restrict_targets(rules):
    rep.add(
        _pol(gw),
        Status.PASS,
        "CUSTOM policy scoping: operation host/path matchers",
    )
  else:
    rep.add(
        _pol(gw),
        Status.WARN,
        "CUSTOM policy is unscoped (matches all traffic)",
        "Unscoped, it sends gRPC and non-LLM traffic to the engine, which "
        "breaks agent startup. The command below applies a CEL condition that "
        "scopes by model-invocation path, so it keeps working whichever host "
        "the model is called through; a host filter is a legitimate "
        "alternative when the model host is known.",
        remediation=assessment_remediation.authz_policy_scope(
            ctx.project, ctx.region, gcp.basename(custom.get("name")) or "?"
        ),
    )
  # The CEL comes first: the implications below refer to it.
  for when in whens:
    rep.add(_pol(gw), Status.INFO, f"CUSTOM policy CEL: {when}")
  for implication in implications:
    rep.add(_pol(gw), Status.INFO, implication)


def _rules_restrict_targets(rules: list[dict[str, Any]]) -> bool:
  """Returns True if any operation restricts hosts or non-root paths."""
  for rule in rules:
    for op in util.dig(rule, "to", "operations") or []:
      if op.get("hosts"):
        return True
      for path in op.get("paths") or []:
        if isinstance(path, dict):
          if any(k in path for k in ("exact", "suffix", "regex")):
            return True
        elif isinstance(path, str) and path != "/":
          return True
  return False


def _report_extensions(
    gw: disc.GatewayTopology, rep: report_mod.Report
) -> None:
  """Lists every authz extension discovered, for transparency."""
  if "authz_extensions" in gw.unreadable:
    runner.skip_unreadable(rep, _ext(gw), "the authz extension list")
    return
  if not gw.authz_extensions:
    rep.add(_ext(gw), Status.INFO, "No authz extensions found in the region.")
    return
  for ext in gw.authz_extensions:
    host = ext.get("service") or ext.get("authority")
    fail_open = bool(ext.get("failOpen"))  # absent == false (proto3 JSON)
    rep.add(
        _ext(gw),
        Status.INFO,
        f"Extension {gcp.basename(ext.get('name'))} -> {host} "
        f"(failOpen={str(fail_open).lower()})",
    )


def _find_broad_allow(
    policies: list[dict[str, Any]],
) -> dict[str, Any] | None:
  """Returns an ALLOW policy whose rules allow all paths with no host filter."""
  for policy in policies:
    if policy.get("action") != "ALLOW":
      continue
    for rule in util.dig(policy, "httpRules") or []:
      for op in util.dig(rule, "to", "operations") or []:
        hosts = op.get("hosts")
        paths = op.get("paths") or []
        methods = op.get("methods") or []
        allows_root = any(
            (p.get("prefix") == "/" if isinstance(p, dict) else p == "/")
            for p in paths
        )
        unrestricted_methods = not methods or "*" in methods
        if allows_root and not hosts and unrestricted_methods:
          return policy
  return None


def _find_google_apis_allow(
    policies: list[dict[str, Any]],
) -> dict[str, Any] | None:
  """Returns an ALLOW policy that references googleapis.com hosts."""
  for policy in policies:
    if policy.get("action") != "ALLOW":
      continue
    for rule in util.dig(policy, "httpRules") or []:
      for op in util.dig(rule, "to", "operations") or []:
        for host in op.get("hosts") or []:
          # In the AuthzPolicy API (authz_policy.proto), hosts is a repeated
          # StringMatch message (serialized as a dict, e.g. {"suffix": "..."}),
          # unlike AuthorizationPolicy where hosts is repeated string. Handle
          # both dict and str to guard against review-agent false positives.
          values = list(host.values()) if isinstance(host, dict) else [host]
          for val in values:
            s = str(val).rstrip(".").lower()
            if s == "googleapis.com" or s.endswith(".googleapis.com"):
              return policy
  return None


def _find_sgp_custom(
    policies: list[dict[str, Any]],
) -> dict[str, Any] | None:
  """Returns a CUSTOM CONTENT_AUTHZ policy (the SGP extension hook)."""
  for policy in policies:
    if (
        policy.get("action") == "CUSTOM"
        and policy.get("policyProfile") == "CONTENT_AUTHZ"
    ):
      return policy
  return None
