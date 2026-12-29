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

"""Checks one Agent Gateway and the VPC networking it depends on.

Covers, per gateway: the gateway is AGENT_TO_ANYWHERE; the egress network
attachment is registered and ACCEPT_AUTOMATIC; the subnet/VPC exist in the right
region; a proxy-only subnet exists; firewall rules permit health-check and proxy
traffic; DNS peering is registered and points at the same VPC; and an Agent
Registry is registered on the gateway matching the one the assessor queries.
"""

from __future__ import annotations

from collections.abc import Sequence
import ipaddress
from typing import Any

from sgplib import assessment_remediation
from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import gcp
from sgplib import report as report_mod
from sgplib import runner
from sgplib import sgp_defaults as defaults
from sgplib import util
from sgplib.report import Status


def _sec(gw: disc.GatewayTopology, name: str) -> str:
  """Builds a per-gateway report section name."""
  return f"[{gw.label}] {name}"


def check_gateway_network(
    ctx: ctx_mod.Context,
    proj: disc.RegionTopology,
    gw: disc.GatewayTopology,
    rep: report_mod.Report,
) -> None:
  """Runs all gateway + networking consistency checks for one gateway."""
  _check_gateway(gw, rep)
  _check_network_attachment(ctx, gw, rep)
  _check_subnet_vpc(ctx, gw, rep)
  _check_firewalls(gw, rep)
  _check_dns_peering(gw, rep)
  _check_registry(ctx, proj, gw, rep)


def _check_gateway(gw: disc.GatewayTopology, rep: report_mod.Report) -> None:
  """Gateway existence and egress governed-access path."""
  section = _sec(gw, "Agent Gateway")
  rep.add(section, Status.INFO, f"Gateway: {gw.gateway_name}")
  if gw.governed_access_path == disc.EGRESS_ACCESS_PATH:
    rep.add(
        section,
        Status.PASS,
        f"Gateway is an egress ({disc.EGRESS_ACCESS_PATH}) gateway",
    )
  else:
    rep.add(
        section,
        Status.WARN,
        f"governedAccessPath is {gw.governed_access_path} "
        f"(SGP egress governance expects {disc.EGRESS_ACCESS_PATH})",
    )


def _check_network_attachment(
    ctx: ctx_mod.Context, gw: disc.GatewayTopology, rep: report_mod.Report
) -> None:
  """Egress attachment is registered on the gateway and ACCEPT_AUTOMATIC."""
  section = _sec(gw, "Network attachment")
  if not gw.egress_attachment_ref:
    gw_name = gw.gateway_name or "GATEWAY_NAME"
    path = (
        f"projects/{ctx.project}/locations/{ctx.region}/agentGateways/{gw_name}"
    )
    na_sample = (
        f"projects/{ctx.project}/regions/{ctx.region}/networkAttachments/"
        "ATTACHMENT_NAME"
    )
    rep.add(
        section,
        Status.FAIL,
        "Gateway has no egress network attachment registered",
        remediation=(
            "curl -s -X PATCH \\\n"
            f'    "https://networkservices.googleapis.com/v1/{path}'
            '?updateMask=networkConfig.egress.networkAttachment" \\\n'
            '    -H "Authorization: Bearer '
            '$(gcloud auth print-access-token)" \\\n'
            f'    -H "x-goog-user-project: {ctx.project}" \\\n'
            '    -H "Content-Type: application/json" \\\n'
            '    -d \'{"networkConfig": {"egress": {"networkAttachment": "'
            f'{na_sample}"}}}}'
            "'"
        ),
    )
    return
  rep.add(
      section,
      Status.PASS,
      "Egress network attachment registered on gateway",
      f"{gw.egress_attachment_ref}",
  )
  if not gw.network_attachment:
    rep.add(
        section,
        Status.FAIL,
        "Referenced network attachment could not be read",
    )
    return
  rep.add(
      section,
      Status.INFO,
      f"Network attachment: {gcp.basename(gw.network_attachment.get('name'))}",
  )
  if gw.na_connection_preference == "ACCEPT_AUTOMATIC":
    rep.add(section, Status.PASS, "connectionPreference = ACCEPT_AUTOMATIC")
  else:
    rep.add(
        section,
        Status.FAIL,
        f"connectionPreference = {gw.na_connection_preference} "
        "(must be ACCEPT_AUTOMATIC)",
        remediation=assessment_remediation.network_attachment_accept_automatic(
            ctx.project,
            ctx.region,
            gcp.basename(gw.egress_attachment_ref) or "ATTACHMENT",
        ),
    )
  if gw.na_region and gw.na_region != ctx.region:
    rep.add(
        section,
        Status.FAIL,
        f"Network attachment is in {gw.na_region}, not {ctx.region}",
        "Agent Gateway and its network attachment must be in the same region.",
        remediation=(
            f"Create a network attachment in {ctx.region} and update the "
            "gateway's networkConfig.egress.networkAttachment."
        ),
    )


def _check_subnet_vpc(
    ctx: ctx_mod.Context, gw: disc.GatewayTopology, rep: report_mod.Report
) -> None:
  """Subnet/VPC exist and the subnet is in the requested region."""
  section = _sec(gw, "VPC & subnet")
  if not gw.subnet:
    rep.add(
        section,
        Status.FAIL,
        "Could not resolve the subnet behind the network attachment",
    )
    return
  rep.add(
      section,
      Status.INFO,
      f"Subnet: {gcp.basename(gw.subnet.get('name'))} ({gw.subnet_range}) "
      f"in VPC {gw.vpc_name}",
  )
  if gw.subnet_region == ctx.region:
    rep.add(
        section,
        Status.PASS,
        f"Subnet is in the requested region ({ctx.region})",
    )
  else:
    rep.add(
        section,
        Status.FAIL,
        f"Subnet is in {gw.subnet_region}, not {ctx.region}",
    )
  if "proxy_subnets" in gw.unreadable:
    runner.skip_unreadable(rep, section, "the subnetwork list")
  elif gw.proxy_subnets:
    ranges = ", ".join(
        f"{gcp.basename(s.get('name'))} ({s.get('ipCidrRange')})"
        for s in gw.proxy_subnets
    )
    rep.add(section, Status.PASS, "Proxy-only subnet present", ranges)
  else:
    vpc = gw.vpc_name or "VPC_NAME"
    rep.add(
        section,
        Status.WARN,
        "No REGIONAL_MANAGED_PROXY subnet found on the VPC",
        "Required for managed load balancers used by Agent Gateway egress.",
        remediation=(
            "gcloud compute networks subnets create proxy-only-subnet \\\n"
            f"    --project={ctx.project} --region={ctx.region} \\\n"
            f"    --network={vpc} --range=<CIDR> \\\n"
            "    --purpose=REGIONAL_MANAGED_PROXY --role=ACTIVE"
        ),
    )


def _check_firewalls(gw: disc.GatewayTopology, rep: report_mod.Report) -> None:
  """Firewall rules permit health-check and proxy->backend ingress."""
  section = _sec(gw, "Firewall rules")
  if not gw.vpc_name:
    rep.add(section, Status.SKIP, "VPC unknown; skipping firewall checks")
    return
  if "firewalls" in gw.unreadable:
    runner.skip_unreadable(rep, section, "the firewall rule list")
    return
  ingress_allow = [
      r
      for r in gw.firewalls
      if r.get("direction") == "INGRESS"
      and r.get("allowed")
      and not r.get("disabled")
  ]
  if not ingress_allow:
    rep.add(section, Status.WARN, "No enabled INGRESS allow rules on the VPC")
    return
  names = ", ".join(gcp.basename(r.get("name")) or "?" for r in ingress_allow)
  rep.add(section, Status.INFO, f"Ingress-allow rules: {names}")

  if _any_rule_covers(ingress_allow, defaults.HEALTH_CHECK_RANGES):
    rep.add(section, Status.PASS, "Health-check ranges are allowed")
  else:
    rep.add(
        section,
        Status.WARN,
        "No rule allows the Google health-check ranges "
        f"({', '.join(defaults.HEALTH_CHECK_RANGES)})",
    )
  if "proxy_subnets" in gw.unreadable:
    runner.skip_unreadable(rep, section, "the subnetwork list")
    return
  proxy_ranges: list[str] = [
      s["ipCidrRange"] for s in gw.proxy_subnets if s.get("ipCidrRange")
  ]
  if not proxy_ranges:
    return
  if _any_rule_covers(ingress_allow, proxy_ranges):
    rep.add(section, Status.PASS, "Proxy-subnet traffic to backends is allowed")
  else:
    rep.add(
        section,
        Status.WARN,
        f"No rule allows the proxy subnet range(s): {', '.join(proxy_ranges)}",
    )


def _check_dns_peering(
    gw: disc.GatewayTopology, rep: report_mod.Report
) -> None:
  """DNS peering is registered on the gateway and points at the same VPC."""
  section = _sec(gw, "DNS peering")
  domains = util.dig(gw.dns_peering, "domains") if gw.dns_peering else None
  if not domains:
    rep.add(
        section,
        Status.FAIL,
        "Gateway has no DNS peering configured",
        remediation=(
            "PATCH the gateway networkConfig.dnsPeeringConfig with the private "
            "zone domain and the target VPC."
        ),
    )
    return
  rep.add(section, Status.PASS, "DNS peering configured", f"domains: {domains}")
  target_network = util.dig(gw.dns_peering, "targetNetwork")
  if target_network:
    if gcp.basename(target_network) == gw.vpc_name:
      rep.add(section, Status.PASS, "DNS peering targets the discovered VPC")
    else:
      rep.add(
          section,
          Status.WARN,
          f"DNS peering targetNetwork is {gcp.basename(target_network)}, "
          f"but the gateway egress uses VPC {gw.vpc_name}",
      )


def _check_registry(
    ctx: ctx_mod.Context,
    proj: disc.RegionTopology,
    gw: disc.GatewayTopology,
    rep: report_mod.Report,
) -> None:
  """An Agent Registry is bound to the gateway and matches the assessed one."""
  section = _sec(gw, "Agent Registry registration")
  if not gw.registries:
    gw_name = gw.gateway_name or "GATEWAY_NAME"
    path = (
        f"projects/{ctx.project}/locations/{ctx.region}/agentGateways/{gw_name}"
    )
    reg_ref = proj.registry_ref or (
        f"//agentregistry.googleapis.com/projects/{ctx.project}/locations/"
        f"{ctx.region}"
    )
    rep.add(
        section,
        Status.FAIL,
        "Gateway has no Agent Registry registered",
        "Without a registered registry the gateway governs no agents.",
        remediation=(
            "curl -s -X PATCH \\\n"
            f'    "https://networkservices.googleapis.com/v1/{path}'
            '?updateMask=registries" \\\n'
            '    -H "Authorization: Bearer '
            '$(gcloud auth print-access-token)" \\\n'
            f'    -H "x-goog-user-project: {ctx.project}" \\\n'
            '    -H "Content-Type: application/json" \\\n'
            f'    -d \'{{"registries": ["{reg_ref}"]}}\''
        ),
    )
    return
  for ref in gw.registries:
    rep.add(section, Status.INFO, f"Registered registry: {ref}")
  want = _normalize_registry(proj.registry_ref)
  if any(_normalize_registry(ref) == want for ref in gw.registries):
    rep.add(
        section,
        Status.PASS,
        "Registered registry matches the assessed project/region",
    )
  else:
    rep.add(
        section,
        Status.WARN,
        "Gateway's registered registry differs from the one assessed "
        f"({proj.registry_ref}); the agents governed may not be the agents "
        "checked here",
    )


def _normalize_registry(ref: str | None) -> str | None:
  """Normalizes an agentregistry ref for comparison."""
  if not ref:
    return None
  idx = ref.find("projects/")
  suffix = ref[idx:] if idx >= 0 else ref
  return suffix.rstrip("/").lower()


def _any_rule_covers(
    rules: list[dict[str, Any]], targets: Sequence[str]
) -> bool:
  """Returns True if any rule's source ranges cover any target CIDR."""
  for rule in rules:
    source_ranges = rule.get("sourceRanges", [])
    for target in targets:
      if _covers(source_ranges, target):
        return True
  return False


def _covers(source_ranges: list[str], target_cidr: str) -> bool:
  """Returns True if any source range contains the target CIDR."""
  try:
    target = ipaddress.ip_network(target_cidr, strict=False)
  except ValueError:
    return False
  for src in source_ranges:
    try:
      network = ipaddress.ip_network(src, strict=False)
    except ValueError:
      continue
    if _same_family_subnet(target, network):
      return True
  return False


def _same_family_subnet(
    inner: ipaddress.IPv4Network | ipaddress.IPv6Network,
    outer: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> bool:
  """Whether inner lies within outer; an IPv4/IPv6 pair never does."""
  if isinstance(inner, ipaddress.IPv4Network) and isinstance(
      outer, ipaddress.IPv4Network
  ):
    return inner.subnet_of(outer)
  if isinstance(inner, ipaddress.IPv6Network) and isinstance(
      outer, ipaddress.IPv6Network
  ):
    return inner.subnet_of(outer)
  return False
