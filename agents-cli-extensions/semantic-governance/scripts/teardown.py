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

"""Tear down Day-0 / Day-1 SGP infrastructure on a GCP project and region.

Removes the SGP infrastructure that `agents-cli sgp setup` creates, in reverse
dependency order, so that no delete fails because another resource still
refers to it. Before deleting anything, teardown discovers the resources the
Agent Gateway uses and reads each one, and it stops if any of those
reads fail. The plan it shows is what it then does.

  1. Deletes all SGP governance policies in the region.
  2. Deletes the gateway's AuthZ policies, then the SGP AuthZ extensions they
     use, waiting for each delete to finish.
  3. Deletes the Agent Gateway. With --preserve-gateway, keeps the gateway and
     removes only its SGP DNS peering domain.
  4. Deletes the PSC forwarding rule to the SGP Engine, then deprovisions the
     engine (POST :deprovision).
  5. Deletes the reserved PSC IP address and the private Cloud DNS zones for
     the SGP DNS domain.
  6. Deletes the network attachment, firewall rules, subnets, and VPC network.
     A subnet or VPC still in use by other resources is kept. With
     --preserve-gateway, all of this networking is kept.
  7. Deletes the region's quickstart metrics dashboard (sgp-quickstart-REGION),
     if it carries the label managed-by=agents-cli-sgp. With
     --preserve-dashboard, keeps it.

Teardown keeps, with a warning, any resource it finds that doesn't look like
one setup created: an AuthZ policy on another gateway, an AuthZ extension or
DNS zone outside the SGP DNS domain, a Compute resource on another VPC
network, an SGP Engine in an unexpected state, or a dashboard with the
quickstart id but without the managed-by label.

Project-level IAM bindings are left in place, so unrelated workloads keep
working.

Usage:
  agents-cli sgp teardown --project=PROJECT --region=REGION
                          [--gateway-name=NAME]
                          [--preserve-gateway]
                          [--preserve-dashboard]
                          [--plan]
                          [-y | --yes]
                          [--json]

Without --gateway-name, teardown uses the region's egress (AGENT_TO_ANYWHERE)
gateway. If the region has more than one, it stops and asks for --gateway-name.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
import dataclasses
import functools
import sys
import time
from typing import Any

from sgplib import compute
from sgplib import context as ctx_mod
from sgplib import dashboard
from sgplib import discovery as disc
from sgplib import gcp
from sgplib import plan as plan_mod
from sgplib import sgp_defaults as defaults
from sgplib import util

_NETSERVICES_V1 = "https://networkservices.googleapis.com/v1"
_NETSECURITY = "https://networksecurity.googleapis.com"
_DNS = "https://dns.googleapis.com/dns/v1"


_POLL_ATTEMPTS = 60
_POLL_INTERVAL_SECS = 2
_ENGINE_POLL_INTERVAL_SECS = 15
_ENGINE_TIMEOUT_SECS = 1800
_DELETE_ATTEMPTS = 6
# Fewer retries where "in use" usually means shared, not unbinding lag.
_MAYBE_SHARED_DELETE_ATTEMPTS = 3
# The SGP Engine API accepts :deprovision again on an engine that is already
# DEPROVISIONING and re-runs the deprovision, which also recovers an engine
# left stuck in that state by an earlier failed attempt. It rejects
# :deprovision while the engine is PROVISIONING, so teardown waits for
# provisioning to finish first.
_DEPROVISIONABLE_ENGINE_STATES = (
    "ACTIVE",
    "PROVISIONING",
    "FAILED",
    "DEPROVISIONING",
)
_ENGINE = "SGP Engine"
_ENGINE_NAME = "semanticGovernancePolicyEngine"
_ENGINE_KEY = "sgpEngine"
_TOTAL_STEPS = 8

_DELETE = "DELETE"
_DEPROVISION = "DEPROVISION"
_UNWIRE = "UNWIRE SGP DNS"
_PRESERVE = "PRESERVE"
_ABSENT = "ABSENT"
_PRESERVE_GATEWAY = "--preserve-gateway"
_PRESERVE_DASHBOARD = "--preserve-dashboard"
_DASHBOARD = "Metrics Dashboard"

_HELP = "Tear down SGP infrastructure in reverse dependency order."


class TeardownError(Exception):
  """Raised when a teardown step fails unexpectedly."""


@dataclasses.dataclass
class TeardownSummary:
  """Tracks deleted, already-absent, and preserved resources."""

  deleted: list[str] = dataclasses.field(default_factory=list)
  absent: list[str] = dataclasses.field(default_factory=list)
  preserved: list[str] = dataclasses.field(default_factory=list)
  warnings: list[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class TeardownTarget:
  """Resolved resource names for SGP infrastructure teardown."""

  gateway_name: str = defaults.GATEWAY
  authz_policies: list[str] = dataclasses.field(
      default_factory=lambda: [defaults.AUTHZ_POLICY, defaults.ALLOW_POLICY]
  )
  authz_extensions: list[str] = dataclasses.field(
      default_factory=lambda: [defaults.AUTHZ_EXTENSION]
  )
  nw_attachment: str = defaults.NW_ATTACHMENT
  subnets: list[str] = dataclasses.field(
      default_factory=lambda: [defaults.SUBNET, defaults.PROXY_SUBNET]
  )
  network: str = defaults.NETWORK
  psc_fr_name: str = defaults.PSC_ENDPOINT
  psc_ip_name: str = defaults.PSC_IP
  dns_zones: list[str] = dataclasses.field(default_factory=list)
  preserve_gateway: bool = False
  preserve_dashboard: bool = False
  # Agents whose traffic goes through the gateway. The API refuses to delete
  # a gateway that agents use, so teardown keeps it, and what goes with it.
  bound_agents: list[str] = dataclasses.field(default_factory=list)
  # Whether the VPC network also has subnetworks in other regions, which keep
  # it in use after this region's resources are gone.
  network_in_other_regions: bool = False
  # Reads that failed during discovery. Teardown stops on these rather than
  # guess the names those reads would have supplied.
  read_failures: list[str] = dataclasses.field(default_factory=list)
  # Why some names above may be only the defaults although nothing failed:
  # an API is disabled, so none of its resources can exist.
  discovery_notes: list[str] = dataclasses.field(default_factory=list)

  @property
  def keep_gateway(self) -> bool:
    return self.preserve_gateway or bool(self.bound_agents)

  @property
  def keep_gateway_reason(self) -> str:
    if self.preserve_gateway:
      return _PRESERVE_GATEWAY
    return f"in use by {len(self.bound_agents)} agent(s)"

  def note_read_failure(self, note: str | None, service_disabled: bool) -> None:
    if not note:
      return
    if service_disabled:
      self.discovery_notes.append(note)
    else:
      self.read_failures.append(note)


@dataclasses.dataclass
class Decision:
  """What teardown does to one resource, decided before anything changes."""

  step: int
  resource: str
  name: str
  key: str
  action: str
  reason: str = ""
  warning: str = ""
  # Makes the change; called as apply(ctx, summary). None when teardown only
  # records the resource as absent or preserved.
  apply: Callable[[ctx_mod.Context, TeardownSummary], None] | None = None


def _absent(step: int, resource: str, name: str, key: str) -> Decision:
  return Decision(step, resource, name, key, _ABSENT)


def _preserve(
    step: int,
    resource: str,
    name: str,
    key: str,
    reason: str,
    warning: str = "",
) -> Decision:
  return Decision(
      step, resource, name, key, _PRESERVE, reason=reason, warning=warning
  )


def _discover_teardown_target(
    ctx: ctx_mod.Context, gateway_name: str | None
) -> TeardownTarget:
  """Discovers custom resource names attached to the regional Agent Gateway."""
  reg_zone = f"{defaults.DNS_ZONE}-{ctx.region}"
  target = TeardownTarget(
      gateway_name=gateway_name or defaults.GATEWAY, dns_zones=[reg_zone]
  )
  gw = _find_gateway(ctx, gateway_name, target)
  if gw:
    _apply_gateway_names(ctx, target, gw, reg_zone)
    target.bound_agents = _agents_bound_to_gateway(ctx, target)
  target.network_in_other_regions = compute.other_regions_have_subnets(
      ctx.client, ctx.project, ctx.region, target.network
  )
  return target


def _bound_agents_warning(target: TeardownTarget) -> str:
  """Names the agents that keep the gateway, and how to free it."""
  if target.preserve_gateway or not target.bound_agents:
    return ""
  return (
      f"{len(target.bound_agents)} agent(s) send their traffic through"
      f" '{target.gateway_name}': {', '.join(target.bound_agents)}. Teardown"
      " keeps the gateway, its allow policy, and its networking. To remove"
      " them, detach these agents from the gateway (redeploy them without the"
      " gateway, or remove their agentGatewayConfig) or delete them, then run"
      " teardown again. Use --preserve-gateway to keep the gateway on purpose."
  )


def _agents_bound_to_gateway(
    ctx: ctx_mod.Context, target: TeardownTarget
) -> list[str]:
  """Names the reasoning engines that egress through the target gateway."""
  listing = disc.list_reasoning_engines(ctx)
  if listing.items is None:
    target.note_read_failure(listing.note, listing.service_disabled)
    return []
  # Matched without the project, which an engine may name by number.
  suffix = f"/locations/{ctx.region}/agentGateways/{target.gateway_name}"
  return sorted(
      engine.get("displayName") or gcp.basename(engine.get("name")) or ""
      for engine in listing.items
      if (disc.gateway_ref_from_engine(engine) or "").endswith(suffix)
  )


def _apply_gateway_names(
    ctx: ctx_mod.Context,
    target: TeardownTarget,
    gw: disc.GatewayTopology,
    reg_zone: str,
) -> None:
  """Replaces default names in the target with those the gateway uses."""
  target.gateway_name = gw.gateway_name or target.gateway_name
  if gw.unreadable - gw.disabled:
    target.read_failures.extend(gw.notes)
  elif gw.unreadable:
    target.discovery_notes.extend(gw.notes)
  target.authz_policies = _names(
      _basenames(gw.authz_policies),
      (defaults.AUTHZ_POLICY, defaults.ALLOW_POLICY),
  )
  target.authz_extensions = _names(
      _gateway_sgp_extensions(gw), (defaults.AUTHZ_EXTENSION,)
  )
  target.nw_attachment = (
      _basename_of(gw.network_attachment) or target.nw_attachment
  )
  gateway_subnets = ([gw.subnet] if gw.subnet else []) + gw.proxy_subnets
  target.subnets = _names(
      _basenames(gateway_subnets), (defaults.SUBNET, defaults.PROXY_SUBNET)
  )
  target.network = gw.vpc_name or target.network
  target.dns_zones = _names(_sgp_zone_names(gw.private_zones), (reg_zone,))
  _apply_psc_names(ctx, target, gw)


def _sgp_zone_names(zones: list[dict[str, Any]]) -> list[str | None]:
  """Returns the names of the zones that serve the SGP DNS domain."""
  # Discovery returns every private zone the gateway's VPC network can see,
  # most of which have nothing to do with SGP.
  names = []
  for zone in zones:
    if defaults.in_sgp_dns_domain(zone.get("dnsName")):
      names.append(zone.get("name"))
  return names


def _find_gateway(
    ctx: ctx_mod.Context, gateway_name: str | None, target: TeardownTarget
) -> disc.GatewayTopology | None:
  """Discovers the chosen gateway, or returns None if there isn't one."""
  listing = disc.resolve_gateways(ctx)
  if listing.items is None:
    target.note_read_failure(listing.note, listing.service_disabled)
  chosen = _choose_gateway(listing.items or [], gateway_name)
  if chosen is None:
    return None
  return disc.discover_gateway(ctx, chosen)


def _choose_gateway(
    raw_gateways: list[dict[str, Any]], gateway_name: str | None
) -> dict[str, Any] | None:
  """Returns the named gateway, or the region's only egress gateway.

  Args:
    raw_gateways: Every Agent Gateway in the region.
    gateway_name: The --gateway-name value, if given.

  Returns:
    The gateway to tear down, or None if there is none.

  Raises:
    TeardownError: No name was given and the region has several egress
      gateways. Guessing could delete a gateway SGP does not use.
  """
  if gateway_name is None:
    egress = [g for g in raw_gateways if disc.is_egress_gateway(g)]
    if len(egress) > 1:
      names = ", ".join(
          sorted(gcp.basename(g.get("name")) or "" for g in egress)
      )
      raise TeardownError(
          "This region has more than one egress (AGENT_TO_ANYWHERE) Agent"
          f" Gateway: {names}. Pass --gateway-name to choose the one to tear"
          " down."
      )
    return egress[0] if egress else None
  return next(
      (g for g in raw_gateways if gcp.basename(g.get("name")) == gateway_name),
      None,
  )


def _basename_of(resource: dict[str, Any] | None) -> str | None:
  return gcp.basename(resource.get("name")) if resource else None


def _basenames(resources: list[dict[str, Any]]) -> list[str | None]:
  return [_basename_of(r) for r in resources]


def _names(
    discovered: Sequence[str | None], fallbacks: tuple[str, ...]
) -> list[str]:
  """Returns discovered names in order, then missing fallbacks, deduplicated."""
  return list(dict.fromkeys(n for n in [*discovered, *fallbacks] if n))


def _apply_psc_names(
    ctx: ctx_mod.Context, target: TeardownTarget, gw: disc.GatewayTopology
) -> None:
  """Names the PSC forwarding rule to the SGP Engine and its reserved IP."""
  psc_rule = _engine_psc_rule(ctx, target, gw.psc_rules)
  if not psc_rule:
    return
  target.psc_fr_name = gcp.basename(psc_rule.get("name")) or target.psc_fr_name
  # Compute returns a forwarding rule's IPAddress as a literal IP, so the
  # reserved address is found through its `users` back-reference instead.
  fr_link = psc_rule.get("selfLink")
  for addr in gw.addresses:
    if fr_link and fr_link in addr.get("users", []):
      target.psc_ip_name = gcp.basename(addr.get("name")) or target.psc_ip_name
      break


def _engine_url(ctx: ctx_mod.Context) -> str:
  return (
      f"{disc.sgp_aiplatform_base_url(ctx)}/v1/projects/{ctx.project}"
      f"/locations/{ctx.region}/semanticGovernancePolicyEngine"
  )


def _engine_psc_rule(
    ctx: ctx_mod.Context,
    target: TeardownTarget,
    psc_rules: list[dict[str, Any]],
) -> dict[str, Any] | None:
  """Returns the PSC forwarding rule that targets the SGP Engine, if any."""
  resp = ctx.client.get(_engine_url(ctx), user_project=True)
  if not resp.ok:
    if resp.status != 404:
      target.note_read_failure(
          ctx.client.format_error(resp, "Could not read the SGP Engine"),
          gcp.is_service_disabled(resp),
      )
    return None
  want = gcp.normalize_service_attachment(
      (resp.data or {}).get("pscServiceAttachment")
  )
  if not want:
    return None
  return next(
      (
          rule
          for rule in psc_rules
          if gcp.normalize_service_attachment(rule.get("target")) == want
      ),
      None,
  )


def _stop_on_read_failures(target: TeardownTarget) -> None:
  if not target.read_failures:
    return
  details = "\n".join(f"  - {failure}" for failure in target.read_failures)
  raise TeardownError(
      "Stopped before deleting anything: discovery couldn't read the"
      " resources below, so teardown can't tell which ones to delete.\n"
      + details
  )


def _log_step(ctx: ctx_mod.Context, step_num: int, title: str) -> None:
  if not ctx.as_json:
    print(f"\n[{step_num}/{_TOTAL_STEPS}] {title}")


def _log_info(ctx: ctx_mod.Context, message: str) -> None:
  if not ctx.as_json:
    print(f"  {message}")


def _warn(ctx: ctx_mod.Context, summary: TeardownSummary, message: str) -> None:
  summary.warnings.append(message)
  _log_info(ctx, f"WARNING: {message}")


def _exists(ctx: ctx_mod.Context, resp: gcp.Response, label: str) -> bool:
  """Returns whether a GET found the resource; raises if the GET failed."""
  # A disabled API holds no resources, so, as in discovery, that is absent.
  if resp.status == 404 or gcp.is_service_disabled(resp):
    return False
  if not resp.ok:
    raise TeardownError(
        ctx.client.format_error(resp, f"Could not read {label}")
    )
  return True


def _policy_extensions(policy: dict[str, Any] | None) -> list[str]:
  """Returns the names of the AuthZ extensions an AuthZ policy delegates to."""
  providers = (
      util.dig(policy or {}, "customProvider", "authzExtension", "resources")
      or []
  )
  return [name for provider in providers if (name := gcp.basename(provider))]


def _is_sgp_authz_policy(
    policy: dict[str, Any] | None, extensions: list[str]
) -> bool:
  """Returns True if the policy delegates to an AuthZ extension to delete."""
  return any(name in extensions for name in _policy_extensions(policy))


def _targets_gateway(policy: dict[str, Any], gateway_name: str) -> bool:
  resources = util.dig(policy, "target", "resources") or []
  return any(gcp.basename(res) == gateway_name for res in resources)


def _gateway_sgp_extensions(gw: disc.GatewayTopology) -> list[str]:
  """Returns the SGP AuthZ extensions that this gateway's policies use.

  Discovery lists every AuthZ extension in the region. An extension is
  teardown's to delete only if this gateway's AuthZ policies delegate to it
  and it calls the SGP service, whose host setup puts in the SGP DNS domain.

  Args:
    gw: The discovered gateway topology.
  """
  used: set[str] = set()
  for policy in gw.authz_policies:
    used.update(_policy_extensions(policy))
  names = []
  for ext in gw.authz_extensions:
    name = gcp.basename(ext.get("name"))
    if name in used and defaults.in_sgp_dns_domain(ext.get("service")):
      names.append(name)
  return names


def inspect_teardown(
    ctx: ctx_mod.Context, target: TeardownTarget
) -> list[Decision]:
  """Reads every resource teardown would touch and decides what to do.

  All reads happen before any change, so a failed read stops teardown before
  it deletes anything, and the plan shows exactly what execution will do.

  Args:
    ctx: The execution context.
    target: The discovered teardown target.

  Returns:
    The decisions, in the order teardown applies them.
  """
  decisions = []
  for inspect in (
      inspect_sgp_policies,
      inspect_authz,
      inspect_gateway,
      inspect_psc_and_engine,
      inspect_psc_ip_and_dns,
      inspect_networking,
      inspect_dashboard,
  ):
    decisions.extend(inspect(ctx, target))
  return decisions


def inspect_sgp_policies(
    ctx: ctx_mod.Context, target: TeardownTarget
) -> list[Decision]:
  """Decides to delete every SGP governance policy in the region."""
  del target
  base = f"{disc.sgp_aiplatform_base_url(ctx)}/v1"
  listing = disc.list_sgp_policy_pages(ctx)
  # A disabled API holds no policies, so, as in discovery, that is absent.
  if listing.items is None and not listing.service_disabled:
    raise TeardownError(
        f"Could not read SGP governance policies: {listing.note}"
    )
  policies = listing.items or []
  decisions = []
  for policy in policies:
    name = policy.get("name")
    short_id = gcp.basename(name)
    if not short_id:
      continue
    decisions.append(
        Decision(
            1,
            "SGP Governance Policy",
            short_id,
            f"policy:{short_id}",
            _DELETE,
            apply=functools.partial(
                _delete_sgp_policy,
                url=f"{base}/{name}",
                lro_base_url=base,
                short_id=short_id,
            ),
        )
    )
  if not decisions:
    wildcard = "semanticGovernancePolicies/*"
    decisions.append(_absent(1, "SGP Governance Policies", wildcard, wildcard))
  return decisions


def inspect_authz(
    ctx: ctx_mod.Context, target: TeardownTarget
) -> list[Decision]:
  """Decides what to do with the gateway's AuthZ policies and extensions."""
  decisions = [
      _inspect_authz_policy(ctx, target, name) for name in target.authz_policies
  ]
  decisions.extend(
      _inspect_authz_extension(ctx, name) for name in target.authz_extensions
  )
  return decisions


def _inspect_authz_policy(
    ctx: ctx_mod.Context, target: TeardownTarget, name: str
) -> Decision:
  """Deletes the AuthZ policy unless it isn't this gateway's or is kept."""
  resource = "AuthZ Policy"
  url = (
      f"{_NETSECURITY}/v1/projects/{ctx.project}/locations/{ctx.region}"
      f"/authzPolicies/{name}"
  )
  key = f"authzPolicy:{name}"
  label = f"AuthZ policy '{name}'"
  resp = ctx.client.get(url, user_project=True)
  if not _exists(ctx, resp, label):
    return _absent(2, resource, name, key)
  policy = resp.data or {}
  if not _targets_gateway(policy, target.gateway_name):
    return _preserve(
        2,
        resource,
        name,
        key,
        "not on this gateway",
        warning=(
            f"{label} doesn't apply to Agent Gateway"
            f" '{target.gateway_name}', so teardown keeps it."
        ),
    )
  if target.keep_gateway and not _is_sgp_authz_policy(
      policy, target.authz_extensions
  ):
    return _preserve(2, resource, name, key, target.keep_gateway_reason)
  return Decision(
      2,
      resource,
      name,
      key,
      _DELETE,
      apply=functools.partial(
          _delete_and_wait,
          url=url,
          lro_base_url=f"{_NETSECURITY}/v1",
          label=label,
          key=key,
      ),
  )


def _inspect_authz_extension(ctx: ctx_mod.Context, name: str) -> Decision:
  """Deletes the AuthZ extension if it calls the SGP service."""
  resource = "AuthZ Extension"
  url = (
      f"{_NETSERVICES_V1}/projects/{ctx.project}/locations/{ctx.region}"
      f"/authzExtensions/{name}"
  )
  key = f"authzExtension:{name}"
  label = f"AuthZ extension '{name}'"
  resp = ctx.client.get(url, user_project=True)
  if not _exists(ctx, resp, label):
    return _absent(2, resource, name, key)
  service = (resp.data or {}).get("service")
  if not defaults.in_sgp_dns_domain(service):
    return _preserve(
        2,
        resource,
        name,
        key,
        "not the SGP service",
        warning=(
            f"{label} calls '{service}', which isn't the SGP service, so"
            " teardown keeps it."
        ),
    )
  return Decision(
      2,
      resource,
      name,
      key,
      _DELETE,
      apply=functools.partial(
          _delete_and_wait,
          url=url,
          lro_base_url=_NETSERVICES_V1,
          label=label,
          key=key,
      ),
  )


def inspect_gateway(
    ctx: ctx_mod.Context, target: TeardownTarget
) -> list[Decision]:
  """Deletes the gateway, or with --preserve-gateway unwires its SGP DNS."""
  resource = "Agent Gateway"
  name = target.gateway_name
  url = (
      f"{_NETSERVICES_V1}/projects/{ctx.project}/locations/{ctx.region}"
      f"/agentGateways/{name}"
  )
  key = f"agentGateway:{name}"
  label = f"Agent Gateway '{name}'"
  resp = ctx.client.get(url, user_project=True)
  if not _exists(ctx, resp, label):
    return [_absent(3, resource, name, key)]
  if not target.keep_gateway:
    return [
        Decision(
            3,
            resource,
            name,
            key,
            _DELETE,
            apply=functools.partial(
                _delete_and_wait,
                url=url,
                lro_base_url=_NETSERVICES_V1,
                label=label,
                key=key,
            ),
        )
    ]
  peer_cfg = (
      util.dig(resp.data or {}, "networkConfig", "dnsPeeringConfig") or {}
  )
  domains = peer_cfg.get("domains") or []
  remaining = [d for d in domains if not defaults.in_sgp_dns_domain(d)]
  if len(remaining) == len(domains):
    return [
        _preserve(
            3,
            resource,
            name,
            key,
            target.keep_gateway_reason,
            warning=_bound_agents_warning(target),
        )
    ]
  return [
      Decision(
          3,
          resource,
          name,
          key,
          _UNWIRE,
          reason=(
              "keeps the gateway"
              if target.preserve_gateway
              else target.keep_gateway_reason
          ),
          warning=_bound_agents_warning(target),
          apply=functools.partial(
              _unwire_gateway_sgp_dns,
              url=url,
              label=label,
              key=key,
              peer_cfg=peer_cfg,
              remaining=remaining,
          ),
      )
  ]


def inspect_psc_and_engine(
    ctx: ctx_mod.Context, target: TeardownTarget
) -> list[Decision]:
  """Deletes the PSC forwarding rule, then deprovisions the SGP Engine."""
  # The API would also allow the reverse order: a PSC producer can be deleted
  # while consumer endpoints are still connected. But discovery finds a
  # custom-named forwarding rule, and its reserved IP, only through the
  # engine's pscServiceAttachment. If a run deprovisioned the engine and then
  # failed before this delete, the next run could no longer find the rule and
  # would leave it behind. Deleting the consumer first avoids that.
  name = target.psc_fr_name
  psc_rule = _inspect_compute(
      ctx,
      target,
      4,
      "PSC Forwarding Rule",
      name,
      f"{_regional_compute_url(ctx)}/forwardingRules/{name}",
      f"forwardingRule:{name}",
      f"PSC forwarding rule '{name}'",
      region=ctx.region,
  )
  return [psc_rule, _inspect_engine(ctx)]


def _unexpected_engine_state(state: str | None) -> str:
  return (
      f"The SGP Engine is in unexpected state {state}, so teardown doesn't"
      " deprovision it. Retry teardown once the engine is ACTIVE or FAILED."
  )


def _inspect_engine(ctx: ctx_mod.Context) -> Decision:
  """Deprovisions the SGP Engine if it is in a state that allows it."""
  url = _engine_url(ctx)
  resp = ctx.client.get(url, user_project=True)
  if not _exists(ctx, resp, "the SGP Engine"):
    return _absent(4, _ENGINE, _ENGINE_NAME, _ENGINE_KEY)
  state = (resp.data or {}).get("state")
  if state == "INACTIVE":
    return _absent(4, _ENGINE, _ENGINE_NAME, _ENGINE_KEY)
  name = f"{_ENGINE_NAME} ({state})"
  if state not in _DEPROVISIONABLE_ENGINE_STATES:
    return _preserve(
        4,
        _ENGINE,
        name,
        _ENGINE_KEY,
        "unexpected state",
        warning=_unexpected_engine_state(state),
    )
  return Decision(
      4,
      _ENGINE,
      name,
      _ENGINE_KEY,
      _DEPROVISION,
      reason="after provisioning finishes" if state == "PROVISIONING" else "",
      apply=functools.partial(_deprovision_engine, url=url, state=state),
  )


def inspect_psc_ip_and_dns(
    ctx: ctx_mod.Context, target: TeardownTarget
) -> list[Decision]:
  """Deletes the reserved PSC IP and the SGP private DNS zones."""
  ip_name = target.psc_ip_name
  decisions = [
      _inspect_compute(
          ctx,
          target,
          5,
          "Reserved Static IP",
          ip_name,
          f"{_regional_compute_url(ctx)}/addresses/{ip_name}",
          f"address:{ip_name}",
          f"reserved static IP '{ip_name}'",
          region=ctx.region,
          preserve_if_in_use=True,
          check_network=False,
      )
  ]
  decisions.extend(_inspect_dns_zone(ctx, zone) for zone in target.dns_zones)
  return decisions


def _inspect_dns_zone(ctx: ctx_mod.Context, name: str) -> Decision:
  """Deletes the private DNS zone if it serves the SGP DNS domain."""
  resource = "Private DNS Zone"
  url = f"{_DNS}/projects/{ctx.project}/managedZones/{name}"
  key = f"managedZone:{name}"
  label = f"DNS zone '{name}'"
  resp = ctx.client.get(url, user_project=True)
  if not _exists(ctx, resp, label):
    return _absent(5, resource, name, key)
  dns_name = (resp.data or {}).get("dnsName")
  if not defaults.in_sgp_dns_domain(dns_name):
    return _preserve(
        5,
        resource,
        name,
        key,
        "not the SGP DNS domain",
        warning=(
            f"{label} serves '{dns_name}', which isn't in the SGP DNS domain"
            f" {defaults.DNS_DOMAIN}, so teardown keeps it."
        ),
    )
  return Decision(
      5,
      resource,
      name,
      key,
      _DELETE,
      apply=functools.partial(
          _delete_managed_zone, zone_url=url, zone_name=name
      ),
  )


def inspect_networking(
    ctx: ctx_mod.Context, target: TeardownTarget
) -> list[Decision]:
  """Deletes the network attachment, firewall rules, subnets, and VPC."""
  regional = _regional_compute_url(ctx)
  global_url = f"{compute.COMPUTE_V1}/projects/{ctx.project}/global"
  inspect = functools.partial(
      _inspect_compute, ctx, target, 6, preserved_with_gateway=True
  )
  nwa = target.nw_attachment
  decisions = [
      inspect(
          "Network Attachment",
          nwa,
          f"{regional}/networkAttachments/{nwa}",
          f"networkAttachment:{nwa}",
          f"network attachment '{nwa}'",
          region=ctx.region,
      )
  ]
  for rule in defaults.FIREWALL_RULES:
    fw = defaults.regional_firewall_name(rule, ctx.region)
    decisions.append(
        inspect(
            "Firewall Rule",
            fw,
            f"{global_url}/firewalls/{fw}",
            f"firewall:{fw}",
            f"firewall rule '{fw}'",
        )
    )
  for sub in target.subnets:
    decisions.append(
        inspect(
            "Subnetwork",
            sub,
            f"{regional}/subnetworks/{sub}",
            f"subnetwork:{sub}",
            f"subnetwork '{sub}'",
            region=ctx.region,
            preserve_if_in_use=True,
        )
    )
  net = target.network
  decisions.append(
      inspect(
          "VPC Network",
          net,
          f"{global_url}/networks/{net}",
          f"network:{net}",
          f"VPC network '{net}'",
          preserve_if_in_use=True,
          check_network=False,
          keep_reason=(
              "has subnets in other regions"
              if target.network_in_other_regions
              else ""
          ),
      )
  )
  return decisions


def _regional_compute_url(ctx: ctx_mod.Context) -> str:
  return f"{compute.COMPUTE_V1}/projects/{ctx.project}/regions/{ctx.region}"


def _inspect_compute(
    ctx: ctx_mod.Context,
    target: TeardownTarget,
    step: int,
    resource: str,
    name: str,
    url: str,
    key: str,
    label: str,
    region: str | None = None,
    preserve_if_in_use: bool = False,
    check_network: bool = True,
    preserved_with_gateway: bool = False,
    keep_reason: str = "",
) -> Decision:
  """Decides whether to delete a Compute Engine resource.

  Args:
    ctx: The execution context.
    target: The discovered teardown target.
    step: The teardown step that handles the resource.
    resource: The resource type shown in the plan.
    name: The resource name.
    url: The resource's REST URL.
    key: The key recorded in the summary.
    label: How messages refer to the resource.
    region: The region of a regional resource, for its operations.
    preserve_if_in_use: Keep the resource if Compute refuses to delete it
      because other resources use it.
    check_network: Keep the resource, with a warning, if it is on a VPC network
      other than the SGP one.
    preserved_with_gateway: Keep the resource with --preserve-gateway.
    keep_reason: If set, keep the resource for this reason.

  Returns:
    The decision.
  """
  resp = ctx.client.get(url, user_project=True)
  if not _exists(ctx, resp, label):
    return _absent(step, resource, name, key)
  if preserved_with_gateway and target.keep_gateway:
    return _preserve(step, resource, name, key, target.keep_gateway_reason)
  if keep_reason:
    return _preserve(step, resource, name, key, keep_reason)
  network = gcp.basename((resp.data or {}).get("network"))
  if check_network and network != target.network:
    return _preserve(
        step,
        resource,
        name,
        key,
        "not on the SGP network",
        warning=(
            f"{label} is on VPC network '{network}', not '{target.network}',"
            " so teardown keeps it."
        ),
    )
  return Decision(
      step,
      resource,
      name,
      key,
      _DELETE,
      reason="kept if still in use" if preserve_if_in_use else "",
      apply=functools.partial(
          _delete_compute,
          url=url,
          label=label,
          key=key,
          region=region,
          preserve_if_in_use=preserve_if_in_use,
      ),
  )


def _delete_sgp_policy(
    ctx: ctx_mod.Context,
    summary: TeardownSummary,
    url: str,
    lro_base_url: str,
    short_id: str,
) -> None:
  """Deletes an SGP governance policy and waits for the delete to finish."""
  key = f"policy:{short_id}"
  label = f"SGP policy '{short_id}'"
  resp = _delete_with_retry(ctx, url, label)
  if resp.status == 404:
    _log_info(ctx, f"✓ Already absent: {label}")
    summary.absent.append(key)
    return
  if not resp.ok:
    raise TeardownError(
        ctx.client.format_error(resp, f"Failed to delete {label}")
    )
  _wait_lro(ctx, resp, lro_base_url, f"Deleting {label}")
  _log_info(ctx, f"✓ Deleted {label}")
  summary.deleted.append(key)


def _delete_and_wait(
    ctx: ctx_mod.Context,
    summary: TeardownSummary,
    url: str,
    lro_base_url: str,
    label: str,
    key: str,
) -> None:
  """Deletes a resource, waits for its LRO, then until a GET returns 404."""
  _log_info(ctx, f"Deleting {label}...")
  resp = _delete_with_retry(ctx, url, label)
  if resp.status != 404 and not resp.ok:
    raise TeardownError(
        ctx.client.format_error(resp, f"Failed to delete {label}")
    )
  _wait_lro(ctx, resp, lro_base_url, f"Deleting {label}")
  _poll_until_404(ctx.client, url, label)
  _log_info(ctx, f"✓ Deleted {label}")
  summary.deleted.append(key)


def _unwire_gateway_sgp_dns(
    ctx: ctx_mod.Context,
    summary: TeardownSummary,
    url: str,
    label: str,
    key: str,
    peer_cfg: dict[str, Any],
    remaining: list[str],
) -> None:
  """Removes the SGP DNS peering domains from a gateway that is kept."""
  _log_info(ctx, f"Unwiring SGP DNS peering domain from {label}...")
  # With no domains left, drop the field: it is named in the mask and absent
  # from the body. An empty object is a config missing its required fields.
  network_config = (
      {"dnsPeeringConfig": {**peer_cfg, "domains": remaining}}
      if remaining
      else {}
  )
  patch_resp = ctx.client.patch(
      f"{url}?updateMask=networkConfig.dnsPeeringConfig",
      {"networkConfig": network_config},
      user_project=True,
  )
  if not patch_resp.ok:
    raise TeardownError(
        ctx.client.format_error(
            patch_resp, f"Failed to unwire SGP DNS peering on {label}"
        )
    )
  _wait_lro(
      ctx, patch_resp, _NETSERVICES_V1, f"Unwiring SGP DNS peering on {label}"
  )
  _log_info(ctx, f"✓ Unwired SGP DNS peering and preserved {label}")
  summary.preserved.append(key)


def _wait_for_engine_provisioning(
    ctx: ctx_mod.Context, eng_url: str
) -> str | None:
  """Waits for the SGP Engine to leave PROVISIONING and returns its state."""
  _log_info(
      ctx, "Waiting for SGP Engine provisioning to finish before deprovisioning"
  )
  deadline = time.monotonic() + _ENGINE_TIMEOUT_SECS
  while time.monotonic() < deadline:
    if _ENGINE_POLL_INTERVAL_SECS > 0:
      time.sleep(_ENGINE_POLL_INTERVAL_SECS)
    resp = ctx.client.get(eng_url, user_project=True)
    if not _exists(ctx, resp, "the SGP Engine"):
      return None
    state = (resp.data or {}).get("state")
    if state != "PROVISIONING":
      return state
  raise TeardownError(
      "The SGP Engine is still provisioning after"
      f" {_ENGINE_TIMEOUT_SECS // 60} minutes, so teardown can't deprovision"
      " it yet. Retry teardown later."
  )


def _deprovision_engine(
    ctx: ctx_mod.Context, summary: TeardownSummary, url: str, state: str
) -> None:
  """Deprovisions the SGP Engine, first waiting out any provisioning."""
  if state == "PROVISIONING":
    settled = _wait_for_engine_provisioning(ctx, url)
    if settled is None or settled == "INACTIVE":
      _log_info(ctx, "✓ SGP Engine already absent/deprovisioned")
      summary.absent.append(_ENGINE_KEY)
      return
    state = settled
    if state not in _DEPROVISIONABLE_ENGINE_STATES:
      _warn(ctx, summary, _unexpected_engine_state(state))
      summary.preserved.append(_ENGINE_KEY)
      return
  _log_info(ctx, f"Deprovisioning SGP Engine (current state: {state})...")
  resp = ctx.client.post(f"{url}:deprovision", {}, user_project=True)
  if resp.status == 404:
    _log_info(ctx, "✓ SGP Engine already absent/deprovisioned")
    summary.absent.append(_ENGINE_KEY)
    return
  if not resp.ok:
    raise TeardownError(
        ctx.client.format_error(
            resp, "Failed to initiate SGP Engine deprovisioning"
        )
    )
  _wait_lro(
      ctx,
      resp,
      f"{disc.sgp_aiplatform_base_url(ctx)}/v1",
      "SGP Engine deprovisioning",
      timeout_s=_ENGINE_TIMEOUT_SECS,
      interval_s=_ENGINE_POLL_INTERVAL_SECS,
  )
  _log_info(ctx, "✓ SGP Engine deprovisioned")
  summary.deleted.append(_ENGINE_KEY)


def _is_resource_in_use_400(resp: gcp.Response) -> bool:
  """Returns True if Compute Engine refused a delete because of a dependent."""
  if resp.status != 400:
    return False
  txt = (resp.text or "").lower()
  return (
      "resourceinusebyanotherresource" in txt
      or "already being used" in txt
      or "in use by" in txt
  )


def _is_transient_delete_conflict(resp: gcp.Response) -> bool:
  """Returns True if a DELETE hit cross-service unbinding lag (400/409)."""
  if resp.status not in (400, 409):
    return False
  txt = (resp.text or "").lower()
  return (
      _is_resource_in_use_400(resp)
      or "precondition" in txt
      or "not ready" in txt
      or "resourcenotready" in txt
  )


def _delete_with_retry(
    ctx: ctx_mod.Context,
    url: str,
    label: str,
    attempts: int = _DELETE_ATTEMPTS,
) -> gcp.Response:
  """Performs DELETE with retries on HTTP 400/409 dependency unbinding lag."""
  resp = ctx.client.delete(url, user_project=True)
  for attempt in range(2, attempts + 1):
    if not _is_transient_delete_conflict(resp):
      return resp
    delay = _POLL_INTERVAL_SECS * 2
    _log_info(
        ctx,
        f"Dependent resource still unbinding for {label}; retrying delete"
        f" ({attempt}/{attempts})...",
    )
    if delay > 0:
      time.sleep(delay)
    resp = ctx.client.delete(url, user_project=True)
  return resp


def _wait_compute_op(
    ctx: ctx_mod.Context, op_resp: gcp.Response, region: str | None = None
) -> None:
  ok, msg = compute.wait_for_operation(
      ctx.client,
      ctx.project,
      op_resp,
      region=region,
      interval_s=_POLL_INTERVAL_SECS,
  )
  if not ok:
    raise TeardownError(f"Compute operation failed: {msg}")


def _delete_compute(
    ctx: ctx_mod.Context,
    summary: TeardownSummary,
    url: str,
    label: str,
    key: str,
    region: str | None = None,
    preserve_if_in_use: bool = False,
) -> None:
  """Deletes a Compute Engine resource, waits, and records the outcome."""
  _log_info(ctx, f"Deleting {label}...")
  attempts = (
      _MAYBE_SHARED_DELETE_ATTEMPTS if preserve_if_in_use else _DELETE_ATTEMPTS
  )
  resp = _delete_with_retry(ctx, url, label, attempts=attempts)
  # Something else can delete the resource between our GET and DELETE.
  if resp.status == 404:
    _log_info(ctx, f"✓ Already absent: {label}")
    summary.absent.append(key)
    return
  if preserve_if_in_use and _is_resource_in_use_400(resp):
    _log_info(ctx, f"Note: Leaving {label} intact (in use by other resources)")
    summary.preserved.append(key)
    return
  _wait_compute_op(ctx, resp, region=region)
  _log_info(ctx, f"✓ Deleted {label}")
  summary.deleted.append(key)


def _poll_until_404(client: gcp.GcpClient, url: str, label: str) -> None:
  """Polls GET on a resource URL until it returns HTTP 404."""
  for _ in range(_POLL_ATTEMPTS):
    chk = client.get(url, user_project=True)
    if chk.status == 404:
      return
    if _POLL_INTERVAL_SECS > 0:
      time.sleep(_POLL_INTERVAL_SECS)
  raise TeardownError(f"Timed out waiting for {label} deletion to settle (404)")


def _wait_lro(
    ctx: ctx_mod.Context,
    resp: gcp.Response,
    base_url: str,
    what: str,
    **poll_kwargs,
) -> None:
  """Waits for the LRO a mutating call returned, if it is one."""
  try:
    gcp.wait_lro(ctx.client, resp, base_url, what, **poll_kwargs)
  except gcp.OperationError as e:
    raise TeardownError(str(e)) from e


def _purge_zone_records(
    ctx: ctx_mod.Context, zone_url: str, label: str
) -> None:
  """Removes every deletable record-set from a managed zone.

  Cloud DNS refuses to delete a managed zone that still holds resource records
  other than the mandatory SOA and NS entries (HTTP 400 containerNotEmpty). The
  rrsets.list API also rejects a `type` filter unless `name` is supplied, so
  this lists every record-set unfiltered (every page) and deletes the
  non-SOA/NS ones in a single changes transaction.

  Args:
    ctx: The execution context.
    zone_url: Fully-qualified REST URL of the managed zone.
    label: Human-readable resource label for error messages.
  """
  listing = disc.list_pages(
      ctx, f"{zone_url}/rrsets", "rrsets", f"the records of {label}", True
  )
  if listing.items is None:
    raise TeardownError(listing.note)
  deletions = [r for r in listing.items if r.get("type") not in ("SOA", "NS")]
  if not deletions:
    return
  chg = ctx.client.post(
      f"{zone_url}/changes", {"deletions": deletions}, user_project=True
  )
  if not chg.ok:
    raise TeardownError(
        ctx.client.format_error(
            chg, f"Failed to clear resource records from {label}"
        )
    )


def _delete_managed_zone(
    ctx: ctx_mod.Context,
    summary: TeardownSummary,
    zone_url: str,
    zone_name: str,
) -> None:
  """Clears a managed zone's records, then deletes the zone itself."""
  label = f"DNS zone '{zone_name}'"
  _purge_zone_records(ctx, zone_url, label)
  _log_info(ctx, f"Deleting private {label}...")
  zone_del = _delete_with_retry(ctx, zone_url, label)
  if zone_del.status != 404 and not zone_del.ok:
    raise TeardownError(
        ctx.client.format_error(zone_del, f"Failed to delete {label}")
    )
  _log_info(ctx, f"✓ Deleted private {label}")
  summary.deleted.append(f"managedZone:{zone_name}")


def inspect_dashboard(
    ctx: ctx_mod.Context, target: TeardownTarget
) -> list[Decision]:
  """Deletes the quickstart dashboard, unless preserved or not ours."""
  name = dashboard.dashboard_id(ctx.region)
  key = f"dashboard:{name}"
  if target.preserve_dashboard:
    return [_preserve(7, _DASHBOARD, name, key, _PRESERVE_DASHBOARD)]
  lookup = dashboard.get(ctx.client, ctx.project, ctx.region)
  # A disabled API holds no dashboards, so, as in `_exists`, that is absent.
  if lookup.error and not lookup.service_disabled:
    raise TeardownError(lookup.error)
  if lookup.dashboard is None:
    return [_absent(7, _DASHBOARD, name, key)]
  if not dashboard.is_managed(lookup.dashboard):
    return [
        _preserve(
            7,
            _DASHBOARD,
            name,
            key,
            "not created by agents-cli sgp",
            warning=dashboard.unmanaged_note(ctx.project, ctx.region),
        )
    ]
  return [Decision(7, _DASHBOARD, name, key, _DELETE, apply=_delete_dashboard)]


def _delete_dashboard(ctx: ctx_mod.Context, summary: TeardownSummary) -> None:
  """Deletes the dashboard, rechecking the label, and records the outcome."""
  name = dashboard.dashboard_id(ctx.region)
  key = f"dashboard:{name}"
  try:
    outcome = dashboard.delete_managed(ctx.client, ctx.project, ctx.region)
  except dashboard.DashboardError as e:
    raise TeardownError(str(e)) from e
  if outcome == dashboard.DELETED:
    _log_info(ctx, f"✓ Deleted {_DASHBOARD} '{name}'")
    summary.deleted.append(key)
  elif outcome == dashboard.ABSENT:
    _log_info(ctx, f"✓ {_DASHBOARD} '{name}' already absent")
    summary.absent.append(key)
  else:
    _warn(ctx, summary, dashboard.unmanaged_note(ctx.project, ctx.region))
    summary.preserved.append(key)


def _apply_decision(
    ctx: ctx_mod.Context, summary: TeardownSummary, decision: Decision
) -> None:
  """Applies one decision and records its outcome in the summary."""
  if decision.warning:
    _warn(ctx, summary, decision.warning)
  if decision.apply:
    decision.apply(ctx, summary)
    return
  label = f"{decision.resource} '{decision.name}'"
  if decision.action == _ABSENT:
    _log_info(ctx, f"✓ {label} already absent")
    summary.absent.append(decision.key)
    return
  reason = f" ({decision.reason})" if decision.reason else ""
  _log_info(ctx, f"✓ Preserved {label}{reason}")
  summary.preserved.append(decision.key)


def _step_titles(
    preserve_gateway: bool, preserve_dashboard: bool
) -> dict[int, str]:
  """Returns each step's title, which depends on what is preserved."""
  dashboard_title = (
      "Preserving Metrics Dashboard"
      if preserve_dashboard
      else "Deleting Metrics Dashboard"
  )
  if preserve_gateway:
    gateway = "Preserving Agent Gateway & Unwiring SGP DNS Peering"
    networking = "Preserving Network Attachment, Firewalls, Subnets & VPC"
  else:
    gateway = "Deleting Agent Gateway"
    networking = "Deleting Network Attachment, Firewalls, Subnets & VPC"
  return {
      1: "Deleting SGP Governance Policies",
      2: "Deleting AuthZ Policies & Extension",
      3: gateway,
      4: "Deleting PSC Endpoint & Deprovisioning SGP Engine",
      5: "Deleting Reserved Static IP & Private Cloud DNS Zone",
      6: networking,
      7: dashboard_title,
  }


def execute_teardown(
    ctx: ctx_mod.Context,
    target: TeardownTarget,
    decisions: list[Decision],
    summary: TeardownSummary,
) -> None:
  """Applies the decisions step by step, recording outcomes in the summary."""
  titles = _step_titles(target.keep_gateway, target.preserve_dashboard)
  for step, title in titles.items():
    _log_step(ctx, step, title)
    for decision in decisions:
      if decision.step == step:
        _apply_decision(ctx, summary, decision)
  _log_step(ctx, _TOTAL_STEPS, "Teardown Complete")
  _log_info(
      ctx,
      f"✓ Deleted {len(summary.deleted)} resource(s),"
      f" {len(summary.absent)} already absent,"
      f" {len(summary.preserved)} preserved",
  )


def compute_teardown_plan(
    ctx: ctx_mod.Context, target: TeardownTarget, decisions: list[Decision]
) -> dict[str, Any]:
  """Builds the reverse-DAG teardown plan from the inspected decisions."""
  resources = []
  warnings = []
  for decision in decisions:
    action = decision.action
    if decision.reason:
      action = f"{action} ({decision.reason})"
    resources.append({
        "resource": decision.resource,
        "name": decision.name,
        "action": action,
    })
    if decision.warning:
      warnings.append(decision.warning)
  return {
      "project": ctx.project,
      "region": ctx.region,
      "resources": resources,
      "warnings": warnings,
      "discovery_notes": target.discovery_notes,
  }


def render_teardown_plan(plan: dict[str, Any]) -> None:
  """Prints a formatted human-readable SGP teardown execution plan."""
  plan_mod.print_plan(
      "SGP Teardown Execution Plan (Reverse Dependency Order)", plan
  )
  warnings = plan.get("warnings") or []
  notes = plan.get("discovery_notes") or []
  if warnings or notes:
    print("")
  if warnings:
    print("  Warnings:")
    for warning in warnings:
      print(f"    - {warning}")
  if notes:
    print(
        "  Note: some APIs are disabled, so their resources can't exist and"
        " only default names are planned for them:"
    )
    for note in notes:
      print(f"    - {note}")


def _add_teardown_args(parser: argparse.ArgumentParser) -> None:
  """Registers CLI flags for `agents-cli sgp teardown`."""
  ctx_mod.add_common_args(parser)
  ctx_mod.add_gateway_name_arg(
      parser,
      "Agent Gateway that teardown targets. If omitted, the region's egress"
      " (AGENT_TO_ANYWHERE) gateway is used; with more than one, teardown"
      " stops and asks for this flag.",
  )
  ctx_mod.add_confirmation_args(parser)
  parser.add_argument(
      "--preserve-gateway",
      dest="preserve_gateway",
      action="store_true",
      default=False,
      help=(
          "Remove SGP governance (Engine, policies, AuthZ extension, PSC "
          "endpoint, and SGP DNS zone) while preserving the Agent Gateway, "
          "AuthZ policies that don't use the SGP AuthZ extension, and the "
          "gateway's underlying VPC/subnet networking."
      ),
  )
  parser.add_argument(
      _PRESERVE_DASHBOARD,
      dest="preserve_dashboard",
      action="store_true",
      default=False,
      help=(
          "Keep the region's quickstart metrics dashboard"
          " (sgp-quickstart-REGION)."
      ),
  )
  parser.add_argument(
      "--plan",
      dest="plan",
      action="store_true",
      default=False,
      help=(
          "Inspect live state, display the teardown plan in reverse "
          "dependency order, and exit without deleting any resources."
      ),
  )


def register(subparsers: Any) -> None:
  """Registers the `teardown` subcommand onto the router's subparsers."""
  p = subparsers.add_parser(
      "teardown",
      help=_HELP,
      description=__doc__,
      formatter_class=argparse.RawDescriptionHelpFormatter,
  )
  _add_teardown_args(p)
  p.set_defaults(func=run)


def _report_teardown_error(
    ctx: ctx_mod.Context,
    e: TeardownError,
    summary: TeardownSummary | None = None,
) -> int:
  """Reports a failure, plus what teardown had already done if it started."""
  if ctx.as_json:
    done = dataclasses.asdict(summary) if summary else {}
    return ctx_mod.print_error(True, str(e), **done)
  sys.stderr.write(f"\nERROR: {e}\n")
  if summary and summary.deleted:
    sys.stderr.write("Deleted before the failure:\n")
    for item in summary.deleted:
      sys.stderr.write(f"  - {item}\n")
  return 1


def run(args: argparse.Namespace) -> int:
  """Executes the reverse-DAG SGP teardown workflow."""
  ctx = ctx_mod.context_from_args(args)
  try:
    target = _discover_teardown_target(ctx, ctx.gateway_name)
    _stop_on_read_failures(target)
    target.preserve_gateway = args.preserve_gateway
    target.preserve_dashboard = args.preserve_dashboard
    decisions = inspect_teardown(ctx, target)
  except TeardownError as e:
    return _report_teardown_error(ctx, e)
  plan = compute_teardown_plan(ctx, target, decisions)

  if args.plan:
    if ctx.as_json:
      ctx_mod.print_status("PLAN", plan=plan)
    else:
      render_teardown_plan(plan)
    return 0

  if not args.yes:
    # JSON output is for programs, so it never prompts; see
    # confirm_significant.
    if not ctx.as_json:
      render_teardown_plan(plan)
    if not ctx_mod.confirm_significant(
        "deleting the resources in the plan",
        "agents-cli sgp teardown",
        as_json=ctx.as_json,
        plan=plan,
    ):
      return 1

  summary = TeardownSummary()
  try:
    execute_teardown(ctx, target, decisions, summary)
  except TeardownError as e:
    return _report_teardown_error(ctx, e, summary)

  if ctx.as_json:
    ctx_mod.print_status(
        "OK",
        project=ctx.project,
        region=ctx.region,
        **dataclasses.asdict(summary),
    )
  return 0
