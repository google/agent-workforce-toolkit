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

"""Checks one gateway's DNS <-> PSC <-> SGP Engine internal consistency.

The central question: the DNS name the authz extension calls -- is it registered
in the private zone, and does it resolve to the very IP the PSC endpoint uses?
And does that PSC endpoint target the SGP Engine's service attachment (i.e. is
the engine attached to this Agent Gateway)? Names are reported for transparency,
never asserted against any setup script.

Because the zone is private, "resolves to" is validated from the zone's A
records, not from public DNS.
"""

from __future__ import annotations

from typing import Any
import urllib.parse

from sgplib import assessment_remediation
from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import gcp
from sgplib import report as report_mod
from sgplib import runner
from sgplib.report import Status


def _sec(gw: disc.GatewayTopology, name: str) -> str:
  """Builds a per-gateway report section name."""
  return f"[{gw.label}] {name}"


def check_dns_psc(
    ctx: ctx_mod.Context,
    proj: disc.RegionTopology,
    gw: disc.GatewayTopology,
    rep: report_mod.Report,
) -> None:
  """Runs the PSC, DNS, engine-attachment, and cross-consistency checks."""
  section = _sec(gw, "DNS <-> PSC")
  wiring_known = not {"psc_rules", "private_zones"} & gw.unreadable
  if wiring_known and not _is_sgp_wired(gw):
    rep.add(
        section,
        Status.INFO,
        "This Agent Gateway is not configured for SGP "
        "(no PSC endpoint, private zone, or DNS peering); skipping SGP checks.",
    )
    return
  _check_psc(gw, rep)
  _check_engine_attached(proj, gw, rep)
  _check_dns(gw, rep)
  _check_consistency(ctx, gw, rep)


def _is_sgp_wired(gw: disc.GatewayTopology) -> bool:
  """Whether this gateway looks intended for SGP (has PSC/zone/peering)."""
  return bool(gw.psc_rules or gw.private_zones or gw.dns_peering)


def _check_psc(gw: disc.GatewayTopology, rep: report_mod.Report) -> None:
  """A PSC forwarding rule to a service attachment exists; report its IP."""
  section = _sec(gw, "PSC endpoint")
  if "psc_rules" in gw.unreadable:
    runner.skip_unreadable(rep, section, "the forwarding rule list")
    return
  if not gw.psc_ip:
    rep.add(
        section,
        Status.FAIL,
        "No PSC forwarding rule to a service attachment found",
        "Expected a forwarding rule whose target is a serviceAttachment.",
        remediation=(
            "Create a PSC endpoint (forwarding rule) targeting the SGP "
            "Engine's pscServiceAttachment."
        ),
    )
    return
  rep.add(
      section,
      Status.PASS,
      f"PSC endpoint found: {gcp.basename(gw.psc_rules[0].get('name'))}",
      f"IP {gw.psc_ip} -> {gw.psc_target}",
  )
  if "addresses" in gw.unreadable:
    runner.skip_unreadable(rep, section, "the reserved address list")
    return
  reserved = [a for a in gw.addresses if a.get("address") == gw.psc_ip]
  if reserved:
    rep.add(
        section,
        Status.PASS,
        "PSC IP is a reserved static address: "
        f"{gcp.basename(reserved[0].get('name'))}",
    )
  else:
    rep.add(
        section,
        Status.INFO,
        f"PSC IP {gw.psc_ip} is not a named reserved address "
        "(dynamic or ephemeral subnet allocation)",
    )


def _check_engine_attached(
    proj: disc.RegionTopology,
    gw: disc.GatewayTopology,
    rep: report_mod.Report,
) -> None:
  """This gateway's PSC endpoint should target the SGP Engine's attachment."""
  section = _sec(gw, "PSC endpoint")
  if not proj.engine_psc_attachment or not gw.psc_target:
    return
  want = gcp.normalize_service_attachment(proj.engine_psc_attachment)
  got = gcp.normalize_service_attachment(gw.psc_target)
  if want == got:
    rep.add(
        section,
        Status.PASS,
        "PSC endpoint targets the SGP Engine's service attachment "
        "(engine is attached to this gateway)",
    )
  else:
    rep.add(
        section,
        Status.FAIL,
        "PSC endpoint does NOT target the SGP Engine's service attachment",
        f"engine: {want}  vs  forwarding rule: {got}",
        remediation=(
            "Recreate the PSC endpoint with --target-service-attachment set to "
            "the engine's pscServiceAttachment."
        ),
    )


def _check_dns(gw: disc.GatewayTopology, rep: report_mod.Report) -> None:
  """A private DNS zone on the VPC exists and has A records."""
  section = _sec(gw, "Private DNS")
  if "private_zones" in gw.unreadable:
    runner.skip_unreadable(rep, section, "the DNS managed zone list")
    return
  if not gw.private_zones:
    rep.add(
        section,
        Status.FAIL,
        "No private DNS zone found on the VPC",
        remediation=(
            "Create a private managed zone visible to the VPC and add an A "
            "record for the SGP service hostname."
        ),
    )
    return
  for zone in gw.private_zones:
    rep.add(
        section,
        Status.INFO,
        f"Private zone: {zone.get('name')} ({zone.get('dnsName')})",
    )
  if "a_records" in gw.unreadable:
    runner.skip_unreadable(rep, section, "the zones' DNS records")
    return
  if not gw.a_records:
    rep.add(section, Status.FAIL, "Private zone(s) contain no A records")
    return
  for record in gw.a_records:
    rep.add(
        section,
        Status.INFO,
        f"A record: {record.get('name')} -> {record.get('rrdatas')}",
    )


def _check_consistency(
    ctx: ctx_mod.Context, gw: disc.GatewayTopology, rep: report_mod.Report
) -> None:
  """The extension hostname resolves (in-zone) to the PSC endpoint IP.

  Args:
    ctx: The run context, for rendering the remediation command.
    gw: The gateway topology.
    rep: The report to append to.
  """
  section = _sec(gw, "DNS <-> PSC consistency")
  rep.add(
      section,
      Status.INFO,
      "Private-zone A records are used to validate resolution "
      "(the zone is not public).",
  )
  if {"psc_rules", "a_records", "authz_extensions"} & gw.unreadable:
    runner.skip_unreadable(
        rep,
        section,
        "the forwarding rules, DNS records, or authz extensions",
    )
    return
  if not gw.psc_ip or not gw.a_records:
    rep.add(
        section,
        Status.SKIP,
        "Cannot cross-check without both a PSC endpoint IP and A records",
    )
    return

  hostnames = _extension_hostnames(gw)
  if not hostnames:
    _consistency_without_extension(gw, rep, section)
    return

  for hostname in hostnames:
    record = _find_a_record(gw, hostname)
    if not record:
      rep.add(
          section,
          Status.FAIL,
          f"Extension hostname '{hostname}' has no A record in the private"
          " zone",
          remediation=_dns_fix(ctx, gw, hostname, exists=False),
      )
      continue
    rep.add(
        section,
        Status.PASS,
        f"Extension hostname '{hostname}' has a DNS A record",
    )
    if gw.psc_ip in record.get("rrdatas", []):
      rep.add(
          section,
          Status.PASS,
          f"'{hostname}' resolves to the PSC endpoint IP ({gw.psc_ip})",
      )
    else:
      rep.add(
          section,
          Status.FAIL,
          f"'{hostname}' resolves to {record.get('rrdatas')}, "
          f"but the PSC endpoint IP is {gw.psc_ip}",
          remediation=_dns_fix(ctx, gw, hostname, exists=True),
      )


def _consistency_without_extension(
    gw: disc.GatewayTopology, rep: report_mod.Report, section: str
) -> None:
  """Fallback when no authz extension exists to name the hostname."""
  matches = [r for r in gw.a_records if gw.psc_ip in r.get("rrdatas", [])]
  if matches:
    rep.add(
        section,
        Status.PASS,
        f"An A record ({matches[0].get('name')}) resolves to the PSC IP "
        f"({gw.psc_ip})",
    )
  else:
    rep.add(
        section,
        Status.FAIL,
        f"No A record resolves to the PSC endpoint IP ({gw.psc_ip})",
    )


def _zone_serving(gw: disc.GatewayTopology, hostname: str) -> str | None:
  """Returns the most specific private zone whose DNS name covers hostname.

  A record in any other zone would not be served for this name, so there is
  no fallback to an arbitrary zone.
  """
  norm_host = hostname.strip(".").lower()
  best_name, best_len = None, -1
  for zone in gw.private_zones:
    dns_name = (zone.get("dnsName") or "").strip(".").lower()
    covers = dns_name and (
        norm_host == dns_name or norm_host.endswith(f".{dns_name}")
    )
    if covers and len(dns_name) > best_len:
      best_name, best_len = zone.get("name"), len(dns_name)
  return best_name


def _dns_fix(
    ctx: ctx_mod.Context,
    gw: disc.GatewayTopology,
    hostname: str,
    exists: bool,
) -> str:
  """Renders the exact gcloud command, when the zone can be identified."""
  record = _find_a_record(gw, hostname) if exists else None
  zone = (record or {}).get("zone") or _zone_serving(gw, hostname)
  if not zone or not gw.psc_ip:
    return f"Point an A record for {hostname} at the PSC endpoint IP."
  return assessment_remediation.dns_record_set(
      ctx.project, zone, hostname, gw.psc_ip, exists=exists
  )


def _extension_hostnames(gw: disc.GatewayTopology) -> list[str]:
  """Returns the distinct service/authority hostnames of authz extensions."""
  # A dict's keys are unique and keep first-seen order.
  hostnames: dict[str, None] = {}
  for ext in gw.authz_extensions:
    for key in ("service", "authority"):
      if value := ext.get(key):
        if "://" in value:
          host = urllib.parse.urlparse(value).hostname or ""
        else:
          host = urllib.parse.urlparse("//" + value).hostname or value
        if clean := host.rstrip("."):
          hostnames[clean] = None
  return list(hostnames)


def _find_a_record(
    gw: disc.GatewayTopology, hostname: str
) -> dict[str, Any] | None:
  """Finds an A record whose name matches the hostname (dot-insensitive)."""
  target = hostname.rstrip(".")
  for record in gw.a_records:
    if (record.get("name") or "").rstrip(".") == target:
      return record
  return None
