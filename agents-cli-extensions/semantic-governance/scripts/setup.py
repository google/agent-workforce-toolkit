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

"""Provision Day-0 / Day-1 SGP infrastructure on a GCP project and region.

Idempotently provisions and wires the Semantic Governance Policy (SGP)
enforcement stack on an Agent Gateway:

  1. Checks project prerequisites (ACTIVE state, billing enabled, ADC token).
  2. Enables required Google Cloud APIs and materializes AI Platform service
     identities.
  3. Applies required IAM bindings using a check-then-grant workflow (skipping
     IAM modifications when required roles are already bound).
  4. Creates or adopts the regional egress Agent Gateway (AGENT_TO_ANYWHERE)
     and base REQUEST_AUTHZ allow policy.
  5. Provisions the SGP Engine (handling ACTIVE, PROVISIONING, FAILED, and
     DEPROVISIONING states) and captures its pscServiceAttachment.
  6. Provisions VPC networking, subnets, private Cloud DNS zone, network
     attachment, firewall rules, static IP, PSC forwarding rule (with active
     drift detection against the engine's service attachment), and DNS A record.
  7. Wires network egress, DNS peering, and Agent Registry onto the Agent
     Gateway, and creates/refreshes the AuthZ extension and CONTENT_AUTHZ
     policy.
  8. Verifies the provisioned topology using the `assess` check suite.

Does NOT deploy demo agents or create SGP governance policies.

Usage:
  agents-cli sgp setup --project=PROJECT --region=REGION
                       [--plan]
                       [-y | --yes]
                       [--gateway-name=sgp-agent-gateway]
                       [--network=agent-network]
                       [--subnet=agent-subnet]
                       [--proxy-subnet=agent-proxy-subnet]
                       [--subnet-cidr=CIDR] [--proxy-subnet-cidr=CIDR]
                       [--recreate-authz]
                       [--skip-assess]
                       [--json]
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
import copy
import dataclasses
import ipaddress
import sys
import time
from typing import Any
import urllib.parse

import assess
from sgplib import assessment_remediation
from sgplib import compute
from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import endpoints
from sgplib import gcp
from sgplib import iam
from sgplib import plan as plan_mod
from sgplib import report as report_mod
from sgplib import runner
from sgplib import sgp_defaults as defaults
from sgplib import util
from sgplib.report import Status

_NETSERVICES_V1 = "https://networkservices.googleapis.com/v1"
_NETSECURITY_V1 = "https://networksecurity.googleapis.com/v1"
_DNS_V1 = "https://dns.googleapis.com/dns/v1"
_SERVICEUSAGE_V1 = "https://serviceusage.googleapis.com/v1"


_SUBNET_CIDR = "10.11.12.0/24"
_PROXY_SUBNET_CIDR = "10.11.13.0/24"


# Enabled by setup (here and in _bootstrap_foundational_apis) but not checked
# by assess: nothing in this extension calls it, and whether SGP needs it is
# unconfirmed.
_UNCHECKED_SETUP_APIS = ("iam.googleapis.com",)


def _required_apis() -> list[str]:
  """Returns the full list of APIs to enable for setup, aligned with assess."""
  return (
      endpoints.required_apis()
      + endpoints.recommended_apis()
      + list(_UNCHECKED_SETUP_APIS)
  )


# Tunable wait durations (overridable in unit tests to keep execution instant).
_IAM_PROPAGATION_SECS = 15
_IAM_SA_RETRY_ATTEMPTS = 6
_IAM_SA_RETRY_DELAY_SECS = 5
_API_PROPAGATION_RETRY_ATTEMPTS = 12
_API_PROPAGATION_RETRY_DELAY_SECS = 5
_ENGINE_POLL_INTERVAL_SECS = 10
_ENGINE_POLL_TIMEOUT_SECS = 2700
_AGW_RETRY_ATTEMPTS = 4
_AGW_RETRY_DELAY_SECS = 5
_AUTHZ_DELETE_POLL_ATTEMPTS = 15
_AUTHZ_DELETE_POLL_SECS = 2
_AUTHZ_SETTLE_SECS = 3
_COMPUTE_POLL_SECS = 2
_COMPUTE_POLL_TIMEOUT_SECS = 120
_COMPUTE_READY_RETRY_ATTEMPTS = 10
_DNS_TTL_SECS = 300
_LB_SCHEME_UNSPECIFIED = "LOAD_BALANCING_SCHEME_UNSPECIFIED"

_HELP = (
    "Provision Day-0 / Day-1 SGP infrastructure on a GCP project and region."
)


class SetupError(Exception):
  """Raised when a provisioning step fails irrecoverably."""


def _wait_for_compute_op(
    ctx: ctx_mod.Context, resp: gcp.Response, region: str | None = None
) -> None:
  """Waits for the Compute Engine operation in resp; raises if it failed."""
  ok, msg = compute.wait_for_operation(
      ctx.client,
      ctx.project,
      resp,
      region=region,
      timeout_s=_COMPUTE_POLL_TIMEOUT_SECS,
      interval_s=_COMPUTE_POLL_SECS,
  )
  if not ok:
    raise SetupError(f"Compute operation failed: {msg}")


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
    raise SetupError(str(e)) from e


def _mutate_with_ready_retry(
    ctx: ctx_mod.Context,
    method: str,
    url: str,
    body: dict[str, Any],
    region: str | None = None,
    wait_compute: bool = True,
) -> gcp.Response:
  """Executes POST/PATCH, retrying on 400 resourceNotReady and polling LRO."""
  client_fn = ctx.client.patch if method == "PATCH" else ctx.client.post
  resp = client_fn(url, body, user_project=True)
  attempt = 1
  while (
      not resp.ok
      and resp.status == 400
      and (
          "resourcenotready" in (resp.text or "").lower()
          or "not ready" in (resp.text or "").lower()
      )
      and attempt < _COMPUTE_READY_RETRY_ATTEMPTS
  ):
    attempt += 1
    _log_info(
        ctx,
        "Upstream resource not yet ready; retrying"
        f" ({attempt}/{_COMPUTE_READY_RETRY_ATTEMPTS})...",
    )
    if _COMPUTE_POLL_SECS > 0:
      time.sleep(_COMPUTE_POLL_SECS)
    resp = client_fn(url, body, user_project=True)

  if resp.ok and wait_compute:
    _wait_for_compute_op(ctx, resp, region=region)
  return resp


@dataclasses.dataclass
class SetupConfig:
  """Resource naming and behavior configuration for SGP setup."""

  gateway_name: str = defaults.GATEWAY
  network: str = defaults.NETWORK
  subnet: str = defaults.SUBNET
  proxy_subnet: str = defaults.PROXY_SUBNET
  subnet_cidr: str = ""
  proxy_subnet_cidr: str = ""
  dns_zone: str = defaults.DNS_ZONE
  nw_attachment: str = defaults.NW_ATTACHMENT
  psc_ip_name: str = defaults.PSC_IP
  psc_endpoint: str = defaults.PSC_ENDPOINT
  authz_ext: str = defaults.AUTHZ_EXTENSION
  authz_policy: str = defaults.AUTHZ_POLICY
  recreate_authz: bool = False
  skip_assess: bool = False


def _log_step(ctx: ctx_mod.Context, step_num: int, title: str) -> None:
  """Prints a human-readable step banner when not in JSON mode."""
  if not ctx.as_json:
    print(f"\n[{step_num}/8] {title}...")


def _log_info(ctx: ctx_mod.Context, message: str) -> None:
  """Prints a status line when not in JSON mode."""
  if not ctx.as_json:
    print(f"  {message}")


def _location_path(ctx: ctx_mod.Context) -> str:
  """Returns the 'projects/.../locations/...' path prefix for this context."""
  return f"projects/{ctx.project}/locations/{ctx.region}"


def _exists(ctx: ctx_mod.Context, resp: gcp.Response, label: str) -> bool:
  """Returns whether a GET found the resource; raises on unexpected error."""
  if resp.status == 404 or gcp.is_service_disabled(resp):
    return False
  if not resp.ok:
    raise SetupError(
        ctx.client.format_error(resp, f"Could not check existence of {label}")
    )
  return True


def _bootstrap_foundational_apis(ctx: ctx_mod.Context) -> None:
  """Enables foundational APIs via gcloud on 403 SERVICE_DISABLED."""
  _log_info(ctx, "Bootstrapping foundational APIs via gcloud...")
  proc = gcp.gcloud([
      "services",
      "enable",
      "serviceusage.googleapis.com",
      "cloudresourcemanager.googleapis.com",
      "cloudbilling.googleapis.com",
      "iam.googleapis.com",
      f"--project={ctx.project}",
  ])
  if proc.returncode != 0:
    raise SetupError(
        f"Failed to bootstrap foundational APIs: {proc.stderr.strip()}"
    )


def _get_with_bootstrap(ctx: ctx_mod.Context, url: str) -> gcp.Response:
  """GET request, bootstrapping foundational APIs on 403 SERVICE_DISABLED."""
  resp = ctx.client.get(url, user_project=True)
  if gcp.is_service_disabled(resp):
    _bootstrap_foundational_apis(ctx)
    resp = ctx.client.get(url, user_project=True)
  return resp


def _post_with_bootstrap(
    ctx: ctx_mod.Context, url: str, body: dict[str, Any]
) -> gcp.Response:
  """POST request, bootstrapping foundational APIs on 403 SERVICE_DISABLED."""
  resp = ctx.client.post(url, body, user_project=True)
  if gcp.is_service_disabled(resp):
    _bootstrap_foundational_apis(ctx)
    resp = ctx.client.post(url, body, user_project=True)
  return resp


def check_prerequisites(ctx: ctx_mod.Context) -> str:
  """Verifies project ACTIVE state, billing enabled, and ADC token via REST.

  Args:
    ctx: The execution context.

  Returns:
    The numeric project number string.

  Raises:
    SetupError: If the project is not ACTIVE or billing is disabled.
  """
  proj_url = (
      f"https://cloudresourcemanager.googleapis.com/v1/projects/{ctx.project}"
  )
  resp = _get_with_bootstrap(ctx, proj_url)
  if not resp.ok or not resp.data:
    raise SetupError(
        f"Could not describe project '{ctx.project}' (HTTP {resp.status}). "
        "Verify the project ID exists and your account has viewer access."
    )

  state = resp.data.get("lifecycleState")
  if state != "ACTIVE":
    raise SetupError(
        f"Project '{ctx.project}' lifecycleState is '{state}' (expected"
        " ACTIVE)."
    )
  project_number = str(resp.data.get("projectNumber") or "")
  if not project_number:
    raise SetupError(f"Could not determine projectNumber for '{ctx.project}'.")

  bill_url = (
      f"https://cloudbilling.googleapis.com/v1/projects/{ctx.project}"
      "/billingInfo"
  )
  bill_resp = _get_with_bootstrap(ctx, bill_url)
  if bill_resp.ok and bill_resp.data is not None:
    if not bill_resp.data.get("billingEnabled"):
      raise SetupError(
          f"Billing is not enabled on project '{ctx.project}'. Attach an active"
          " billing account before provisioning SGP infrastructure."
      )
    _log_info(
        ctx,
        f"✓ Project '{ctx.project}' (#{project_number}) is ACTIVE with billing"
        " enabled",
    )
  else:
    _log_info(
        ctx,
        f"⚠️  Could not verify billing status for project '{ctx.project}'"
        f" (HTTP {bill_resp.status}); proceeding assuming billing is active.",
    )
    _log_info(ctx, f"✓ Project '{ctx.project}' (#{project_number}) is ACTIVE")
  return project_number


def enable_apis_and_identities(ctx: ctx_mod.Context) -> None:
  """Enables required Google Cloud APIs and materializes AI Platform SAs."""
  list_url = (
      f"https://serviceusage.googleapis.com/v1/projects/{ctx.project}/services"
      "?filter=state:ENABLED&pageSize=200"
  )
  list_resp = _get_with_bootstrap(ctx, list_url)
  enabled: set[str] = set()
  if list_resp.ok and list_resp.data:
    for svc_obj in list_resp.data.get("services", []) or []:
      cfg_name = util.dig(svc_obj, "config", "name")
      if cfg_name:
        enabled.add(cfg_name)
      elif svc_obj.get("name"):
        enabled.add(str(svc_obj["name"]).rsplit("/", 1)[-1])

  required = _required_apis()

  missing = [api for api in required if api not in enabled]
  if missing:
    _log_info(ctx, f"Enabling {len(missing)} required APIs...")
    batch_url = (
        f"https://serviceusage.googleapis.com/v1/projects/{ctx.project}"
        "/services:batchEnable"
    )
    en_resp = _post_with_bootstrap(ctx, batch_url, {"serviceIds": missing})
    if not en_resp.ok:
      raise SetupError(
          f"Failed to enable required APIs (HTTP {en_resp.status}):"
          f" {en_resp.text}"
      )
    _wait_lro(
        ctx,
        en_resp,
        _SERVICEUSAGE_V1,
        "Enabling required APIs",
        timeout_s=300,
    )
  else:
    _log_info(ctx, "✓ Required production APIs already enabled")

  for svc in endpoints.service_identity_apis():
    id_url = (
        f"https://serviceusage.googleapis.com/v1beta1/projects/{ctx.project}"
        f"/services/{svc}:generateServiceIdentity"
    )
    id_resp = _post_with_bootstrap(ctx, id_url, {})
    if not id_resp.ok:
      raise SetupError(
          f"Failed to generate service identity for {svc} (HTTP"
          f" {id_resp.status}): {id_resp.text}"
      )
    _wait_lro(
        ctx,
        id_resp,
        "https://serviceusage.googleapis.com/v1beta1",
        f"Generating service identity for {svc}",
    )
  _log_info(ctx, "✓ AI Platform service identities materialized")


def _build_iam_policy_payload(
    pol_data: dict[str, Any], missing: list[tuple[str, str]]
) -> dict[str, Any]:
  """Returns a new IAM policy dict with missing (member, role) pairs added."""
  updated_bindings = copy.deepcopy(list(pol_data.get("bindings", []) or []))
  for member, role in missing:
    target_binding = None
    for b in updated_bindings:
      if b.get("role") == role and not b.get("condition"):
        target_binding = b
        break
    if target_binding is not None:
      if member not in target_binding.get("members", []):
        target_binding.setdefault("members", []).append(member)
    else:
      updated_bindings.append({"role": role, "members": [member]})

  new_policy: dict[str, Any] = {
      "bindings": updated_bindings,
      "version": max(pol_data.get("version", 1), 3),
  }
  if "etag" in pol_data:
    new_policy["etag"] = pol_data["etag"]
  return new_policy


def _split_setup_grants(
    project_number: str,
) -> tuple[list[iam.Grant], list[iam.Grant]]:
  """Splits self-managed setup grants into pre-gateway and Agent Gateway sets.

  The Agent Gateway service agent (`gcp-sa-agentgateway`) is created on first
  Agent Gateway creation, so its roles are bound right after Step 4 rather than
  in Step 3.
  """
  agw_member = (
      f"serviceAccount:{endpoints.agentgateway_service_agent(project_number)}"
  )
  all_grants = iam.grants(project_number)
  pre_gateway = [g for g in all_grants if g.member != agw_member]
  agw_only = [g for g in all_grants if g.member == agw_member]
  return pre_gateway, agw_only


def configure_iam(
    ctx: ctx_mod.Context,
    project_number: str,
    wanted: Sequence[iam.Grant] | None = None,
    label: str = "Required IAM bindings",
) -> bool:
  """Applies required IAM roles using a REST check-then-grant pattern.

  Args:
    ctx: The execution context.
    project_number: Numeric GCP project ID.
    wanted: Optional subset of grants to verify and apply; defaults to all
      self-managed `iam.grants(project_number)`.
    label: Human-readable label for progress log lines.

  Returns:
    True if any new IAM bindings were added, False if all were already present.
  """
  get_iam_url = (
      f"https://cloudresourcemanager.googleapis.com/v1/projects/{ctx.project}"
      ":getIamPolicy"
  )
  pol_resp = _post_with_bootstrap(
      ctx, get_iam_url, {"options": {"requestedPolicyVersion": 3}}
  )
  if not pol_resp.ok or not pol_resp.data:
    raise SetupError(
        f"Failed to read IAM policy for '{ctx.project}' (HTTP"
        f" {pol_resp.status}): {pol_resp.text}"
    )

  pol_data = pol_resp.data
  compute_email = iam.compute_service_account(project_number)
  compute_sa = f"serviceAccount:{compute_email}"
  grants_to_apply = iam.grants(project_number) if wanted is None else wanted
  missing = [
      (grant.member, grant.role)
      for grant in iam.missing_grants(pol_data, grants_to_apply)
  ]

  if not missing:
    if label == "Required IAM bindings":
      _log_info(ctx, "✓ Required IAM bindings already present")
    else:
      _log_info(ctx, f"✓ {label} bindings already present")
    return False

  if label == "Required IAM bindings":
    _log_info(ctx, f"Granting {len(missing)} missing IAM binding(s)...")
  else:
    _log_info(ctx, f"Granting {len(missing)} missing {label} binding(s)...")
  set_iam_url = (
      f"https://cloudresourcemanager.googleapis.com/v1/projects/{ctx.project}"
      ":setIamPolicy"
  )
  new_policy = _build_iam_policy_payload(pol_data, missing)
  set_resp = ctx.client.post(
      set_iam_url, {"policy": new_policy}, user_project=True
  )

  # When compute.googleapis.com or aiplatform.googleapis.com is newly enabled,
  # or when the first Agent Gateway was just created, service account creation
  # in IAM is asynchronous and may lag behind the LRO. Retry setIamPolicy if
  # IAM reports a service account does not exist.
  attempt = 1
  while (
      not set_resp.ok
      and set_resp.status == 400
      and "does not exist" in (set_resp.text or "")
      and attempt < _IAM_SA_RETRY_ATTEMPTS
  ):
    attempt += 1
    _log_info(
        ctx,
        "Service account not yet propagated in IAM; retrying"
        f" ({attempt}/{_IAM_SA_RETRY_ATTEMPTS})...",
    )
    if _IAM_SA_RETRY_DELAY_SECS > 0:
      time.sleep(_IAM_SA_RETRY_DELAY_SECS)
    set_resp = ctx.client.post(
        set_iam_url, {"policy": new_policy}, user_project=True
    )

  # If the default Compute Engine SA still does not exist after retries
  # (e.g. org policy disables default compute SAs), grant SGP Engine roles only.
  if (
      not set_resp.ok
      and set_resp.status == 400
      and compute_email in (set_resp.text or "")
      and "does not exist" in (set_resp.text or "")
  ):
    _log_info(
        ctx,
        f"⚠️  Default compute service account '{compute_email}' does not exist;"
        " skipping compute SA bindings and granting SGP Engine roles only.",
    )
    ai_only_missing = [
        (member, role) for member, role in missing if member != compute_sa
    ]
    if not ai_only_missing:
      return False
    new_policy = _build_iam_policy_payload(pol_data, ai_only_missing)
    set_resp = ctx.client.post(
        set_iam_url, {"policy": new_policy}, user_project=True
    )

  if not set_resp.ok:
    raise SetupError(
        f"Failed to set IAM policy on '{ctx.project}' (HTTP {set_resp.status}):"
        f" {set_resp.text}"
    )

  if _IAM_PROPAGATION_SECS > 0:
    _log_info(ctx, f"Waiting {_IAM_PROPAGATION_SECS}s for IAM propagation...")
    time.sleep(_IAM_PROPAGATION_SECS)
  return True


def _call_with_agw_retry(fn: Callable[[], Any], description: str = "") -> Any:
  """Retries an API call when Agent Gateway reports not-in-ready state."""
  for attempt in range(1, _AGW_RETRY_ATTEMPTS + 1):
    try:
      return fn()
    except SetupError as e:
      msg = str(e).lower()
      if "not in ready state" not in msg and "resource is locked" not in msg:
        raise
      if attempt == _AGW_RETRY_ATTEMPTS:
        raise
      target = f" for {description}" if description else ""
      if gcp.is_verbose():
        sys.stderr.write(
            f"Agent Gateway not ready{target}; retrying in"
            f" {_AGW_RETRY_DELAY_SECS}s"
            f" (attempt {attempt}/{_AGW_RETRY_ATTEMPTS})...\n"
        )
      time.sleep(_AGW_RETRY_DELAY_SECS)


@dataclasses.dataclass(frozen=True)
class GatewayChoice:
  """The egress Agent Gateway setup adopts, or creates if it doesn't exist."""

  name: str
  exists: bool
  warning: str | None = None
  service_disabled: bool = False


def _engine_bound_gateway(
    ctx: ctx_mod.Context,
) -> tuple[str | None, str | None]:
  """Returns the Agent Gateway the region's reasoning engines egress through.

  Args:
    ctx: The execution context.

  Returns:
    (gateway resource name, or None if no engine is bound, None), or
    (None, note) if the engines couldn't be listed.
  """
  listing = disc.list_reasoning_engines(ctx)
  if listing.items is None:
    return None, listing.note
  # The API allows engines in one project/region to bind to only one egress
  # gateway, so there is at most one ref; sorting just makes it deterministic.
  refs = sorted({
      ref
      for engine in listing.items
      if (ref := disc.gateway_ref_from_engine(engine))
  })
  return (refs[0] if refs else None), None


def _named_gateway_exists(gateways: list[dict[str, Any]], name: str) -> bool:
  """Returns whether the egress gateway `name` exists in `gateways`.

  Args:
    gateways: The region's Agent Gateways.
    name: The --gateway-name value.

  Raises:
    SetupError: If `name` exists but isn't an egress gateway.
  """
  gateway = next(
      (gw for gw in gateways if gcp.basename(gw.get("name")) == name), None
  )
  if gateway is None:
    return False
  if not disc.is_egress_gateway(gateway):
    path = util.dig(gateway, "googleManaged", "governedAccessPath")
    raise SetupError(
        f"Agent Gateway '{name}' has governedAccessPath {path}, not "
        f"{disc.EGRESS_ACCESS_PATH}; pass a different --gateway-name."
    )
  return True


def _is_gateway_match(
    ctx: ctx_mod.Context,
    gw_name_or_resource: str | None,
    bound_ref: str | None,
) -> bool:
  """Returns True if bound_ref refers to the same Agent Gateway."""
  if not bound_ref or not gw_name_or_resource:
    return False
  if gw_name_or_resource == bound_ref:
    return True
  ref_parts = bound_ref.split("/")
  gw_parts = gw_name_or_resource.split("/")
  if len(gw_parts) == 1 and len(ref_parts) == 6:
    if (
        ref_parts[0] == "projects"
        and ref_parts[2] == "locations"
        and ref_parts[4] == "agentGateways"
    ):
      if ref_parts[5] != gw_parts[0]:
        return False
      if ctx.region and ref_parts[3] != ctx.region:
        return False
      if (
          ctx.project
          and not ref_parts[1].isdigit()
          and ref_parts[1] != ctx.project
      ):
        return False
      return True
  if (
      len(ref_parts) == 6
      and len(gw_parts) == 6
      and ref_parts[0] == "projects"
      and gw_parts[0] == "projects"
      and ref_parts[2] == "locations"
      and gw_parts[2] == "locations"
      and ref_parts[4] == "agentGateways"
      and gw_parts[4] == "agentGateways"
  ):
    if ref_parts[5] != gw_parts[5]:
      return False
    if ctx.region and (ref_parts[3] != ctx.region or gw_parts[3] != ctx.region):
      return False
    if ref_parts[3] != gw_parts[3]:
      return False
    if ref_parts[1] == gw_parts[1]:
      return True
    if ctx.project:
      ref_p, gw_p = ref_parts[1], gw_parts[1]
      if not ref_p.isdigit() and ref_p != ctx.project:
        return False
      if not gw_p.isdigit() and gw_p != ctx.project:
        return False
      return True
    return False
  return False


def _discovered_gateway(
    ctx: ctx_mod.Context,
    gateways: list[dict[str, Any]],
    bound_ref: str | None,
    engines_note: str | None,
    default_name: str,
) -> tuple[str, bool]:
  """Picks the egress gateway when --gateway-name is omitted.

  Args:
    ctx: The execution context.
    gateways: The region's Agent Gateways.
    bound_ref: The gateway the region's reasoning engines egress through.
    engines_note: Why the reasoning engines couldn't be listed, if they
      couldn't.
    default_name: The name to create when there is no egress gateway.

  Returns:
    (name, exists).

  Raises:
    SetupError: If several egress gateways exist and the region's reasoning
      engines don't identify one of them.
  """
  egress_gateways = [gw for gw in gateways if disc.is_egress_gateway(gw)]
  named = [
      (name, gw)
      for gw in egress_gateways
      if (name := gcp.basename(gw.get("name")))
  ]
  names = [name for name, _ in named]
  if not names:
    return default_name, False
  if len(names) == 1:
    return names[0], True
  for name, gw in named:
    if _is_gateway_match(ctx, gw["name"], bound_ref):
      return name, True
  reason = engines_note or (
      "no reasoning engine in the region egresses through any of them"
  )
  raise SetupError(
      f"Found {len(names)} egress Agent Gateways ({', '.join(names)}) and "
      f"can't tell which to use: {reason}. Pass --gateway-name to choose one."
  )


def _binding_warning(
    ctx: ctx_mod.Context, name: str, bound_ref: str | None
) -> str | None:
  if not bound_ref or _is_gateway_match(ctx, name, bound_ref):
    return None
  return (
      f"Reasoning engines in {ctx.project}/{ctx.region} egress through "
      f"'{bound_ref}', so they won't be governed by '{name}'. Engines in "
      f"other projects can still bind to '{name}'."
  )


def _choose_gateway(
    ctx: ctx_mod.Context,
    cfg: SetupConfig,
    *,
    check_engines: bool = True,
    allow_disabled: bool = False,
    retry_disabled: bool = False,
) -> GatewayChoice:
  """Picks the egress gateway: --gateway-name if given, else a discovered one.

  Args:
    ctx: The execution context.
    cfg: Setup configuration.
    check_engines: Whether to list reasoning engines to check bindings.
    allow_disabled: When True, a SERVICE_DISABLED response from
      `networkservices.googleapis.com` returns a CREATE choice instead of
      raising `SetupError`.
    retry_disabled: When True, retries SERVICE_DISABLED responses to absorb
      propagation delay right after Step 2 enables the API.

  Returns:
    The chosen gateway.

  Raises:
    SetupError: If the gateways couldn't be listed (treating that as "none"
      would plan, and then create, a second gateway), or the choice is invalid
      or ambiguous.
  """
  listing = disc.list_agent_gateways(ctx)
  attempt = 1
  while (
      retry_disabled
      and listing.items is None
      and listing.service_disabled
      and attempt < _API_PROPAGATION_RETRY_ATTEMPTS
  ):
    attempt += 1
    _log_info(
        ctx,
        "Network Services API enablement still propagating; retrying"
        f" ({attempt}/{_API_PROPAGATION_RETRY_ATTEMPTS})...",
    )
    if _API_PROPAGATION_RETRY_DELAY_SECS > 0:
      time.sleep(_API_PROPAGATION_RETRY_DELAY_SECS)
    listing = disc.list_agent_gateways(ctx)
  if listing.items is None:
    if allow_disabled and listing.service_disabled:
      return GatewayChoice(
          ctx.gateway_name or cfg.gateway_name, False, service_disabled=True
      )
    raise SetupError(listing.note)
  gateways = listing.items
  bound_ref, engines_note = (
      _engine_bound_gateway(ctx) if check_engines else (None, None)
  )
  if ctx.gateway_name:
    name = ctx.gateway_name
    exists = _named_gateway_exists(gateways, name)
  else:
    name, exists = _discovered_gateway(
        ctx, gateways, bound_ref, engines_note, cfg.gateway_name
    )
  return GatewayChoice(name, exists, _binding_warning(ctx, name, bound_ref))


def ensure_agent_gateway_and_allow_policy(
    ctx: ctx_mod.Context, cfg: SetupConfig
) -> str:
  """Creates or adopts the regional egress Agent Gateway and base allow policy.

  Args:
    ctx: The execution context.
    cfg: Setup configuration.

  Returns:
    The active Agent Gateway short name.
  """
  gateways_url = f"{_NETSERVICES_V1}/{_location_path(ctx)}/agentGateways"
  choice = _choose_gateway(ctx, cfg, retry_disabled=True)
  if choice.warning:
    _log_info(ctx, f"⚠️  {choice.warning}")

  active_gw_name = choice.name
  if choice.exists:
    _log_info(ctx, f"✓ Found existing egress Agent Gateway '{active_gw_name}'")
  else:
    _log_info(ctx, f"Creating Agent Gateway '{active_gw_name}'...")
    create_url = f"{gateways_url}?agentGatewayId={active_gw_name}"
    registry_ref = f"//agentregistry.googleapis.com/{_location_path(ctx)}"
    body = {
        "description": "SGP Governed Agent Gateway",
        "googleManaged": {"governedAccessPath": disc.EGRESS_ACCESS_PATH},
        "registries": [registry_ref],
    }
    post_resp = ctx.client.post(create_url, body, user_project=True)
    if not post_resp.ok:
      raise SetupError(
          f"Failed to create Agent Gateway '{active_gw_name}' "
          f"(HTTP {post_resp.status}): {post_resp.text}"
      )
    _wait_lro(
        ctx,
        post_resp,
        _NETSERVICES_V1,
        f"Creating Agent Gateway '{active_gw_name}'",
        timeout_s=900,
    )
    _log_info(ctx, f"✓ Created Agent Gateway '{active_gw_name}'")

  loc = _location_path(ctx)
  allow_url = f"{_NETSECURITY_V1}/{loc}/authzPolicies/{defaults.ALLOW_POLICY}"
  allow_get = ctx.client.get(allow_url, user_project=True)
  if _exists(ctx, allow_get, f"base allow policy '{defaults.ALLOW_POLICY}'"):
    _log_info(
        ctx, f"✓ Base allow policy '{defaults.ALLOW_POLICY}' already exists"
    )
    return active_gw_name

  def _create_allow() -> None:
    post_url = (
        f"{_NETSECURITY_V1}/{loc}"
        f"/authzPolicies?authzPolicyId={defaults.ALLOW_POLICY}"
    )
    gw_full = f"{loc}/agentGateways/{active_gw_name}"
    body = {
        "name": f"{loc}/authzPolicies/{defaults.ALLOW_POLICY}",
        "target": {"resources": [gw_full]},
        "httpRules": [{"to": {"operations": [{"paths": [{"prefix": "/"}]}]}}],
        "action": "ALLOW",
        "policyProfile": "REQUEST_AUTHZ",
    }
    p_resp = ctx.client.post(post_url, body, user_project=True)
    if not p_resp.ok:
      raise SetupError(
          f"Failed to create allow policy (HTTP {p_resp.status}): {p_resp.text}"
      )
    _wait_lro(ctx, p_resp, _NETSECURITY_V1, "Creating the allow policy")

  _log_info(ctx, f"Creating base allow policy '{defaults.ALLOW_POLICY}'...")
  _call_with_agw_retry(_create_allow, "base allow policy")
  _log_info(ctx, f"✓ Created base allow policy '{defaults.ALLOW_POLICY}'")
  return active_gw_name


def ensure_sgp_engine(ctx: ctx_mod.Context) -> tuple[str, bool]:
  """Provisions or adopts the SGP Engine and returns its pscServiceAttachment.

  Handles the full SGP Engine state machine:
    - ACTIVE: reuses existing engine without modification.
    - PROVISIONING: resumes polling without issuing a duplicate PATCH.
    - FAILED / DEPROVISIONING: waits for teardown/deprovisions first before
      re-provisioning, as a FAILED engine cannot be updated in place.

  Args:
    ctx: The execution context.

  Returns:
    (psc_service_attachment, engine_was_reprovisioned)
  """
  base = disc.sgp_aiplatform_base_url(ctx)
  url = f"{base}/v1/{_location_path(ctx)}/semanticGovernancePolicyEngine"
  resp = ctx.client.get(url, user_project=True)
  engine_exists = _exists(ctx, resp, "the SGP Engine")
  state = (
      (resp.data or {}).get("state") if engine_exists and resp.data else None
  )
  psc_att = (
      (resp.data or {}).get("pscServiceAttachment")
      if engine_exists and resp.data
      else None
  )

  if state == "ACTIVE" and psc_att:
    _log_info(ctx, f"✓ SGP Engine already ACTIVE ({base})")
    return psc_att, False

  reprovisioned = True
  if state in ("FAILED", "DEPROVISIONING"):
    _log_info(
        ctx,
        f"SGP Engine is in {state} state; deprovisioning before fresh"
        " provision...",
    )
    if state == "FAILED":
      dep_resp = ctx.client.post(f"{url}:deprovision", {}, user_project=True)
      if not dep_resp.ok and dep_resp.status != 404:
        raise SetupError(
            "Failed to initiate SGP Engine deprovision"
            f" (HTTP {dep_resp.status}): {dep_resp.text}"
        )
    deadline = time.monotonic() + _ENGINE_POLL_TIMEOUT_SECS
    deprovisioned = False
    while time.monotonic() < deadline:
      time.sleep(_ENGINE_POLL_INTERVAL_SECS)
      chk = ctx.client.get(url, user_project=True)
      if chk.status == 404:
        deprovisioned = True
        break
      if not chk.ok:
        continue
      cur_state = (chk.data or {}).get("state")
      if cur_state == "INACTIVE":
        deprovisioned = True
        break
    if not deprovisioned:
      raise SetupError(
          "SGP Engine deprovision did not complete within"
          f" {_ENGINE_POLL_TIMEOUT_SECS}s."
      )
    state = None

  if state != "PROVISIONING":
    _log_info(ctx, f"Provisioning SGP Engine on {base}...")
    patch_url = f"{url}?updateMask=SemanticGovernancePolicyEngine"
    p_resp = ctx.client.patch(patch_url, {}, user_project=True)
    if not p_resp.ok:
      raise SetupError(
          f"Failed to initiate SGP Engine provisioning (HTTP {p_resp.status}): "
          f"{p_resp.text}"
      )
  else:
    _log_info(ctx, "SGP Engine is already PROVISIONING; resuming poll...")

  deadline = time.monotonic() + _ENGINE_POLL_TIMEOUT_SECS
  while time.monotonic() < deadline:
    chk = ctx.client.get(url, user_project=True)
    if chk.ok and chk.data:
      cur_state = chk.data.get("state")
      cur_psc = chk.data.get("pscServiceAttachment")
      if cur_state == "ACTIVE" and cur_psc:
        _log_info(ctx, f"✓ SGP Engine reached ACTIVE state ({cur_psc})")
        return cur_psc, reprovisioned
      if cur_state == "FAILED":
        raise SetupError(
            "SGP Engine provisioning transitioned to FAILED state."
        )
    time.sleep(_ENGINE_POLL_INTERVAL_SECS)

  raise SetupError(
      "SGP Engine did not reach ACTIVE state within"
      f" {_ENGINE_POLL_TIMEOUT_SECS}s."
  )


def _resolve_regional_subnet_cidrs(
    ctx: ctx_mod.Context,
    proj_compute: str,
    cfg: SetupConfig,
    start_octet: int = 12,
) -> tuple[str, str]:
  """Returns (subnet_cidr, proxy_subnet_cidr) for ctx.region on cfg.network."""
  sub_url = f"{proj_compute}/regions/{ctx.region}/subnetworks/{cfg.subnet}"
  prx_url = (
      f"{proj_compute}/regions/{ctx.region}/subnetworks/{cfg.proxy_subnet}"
  )
  sub_get = ctx.client.get(sub_url, user_project=True)
  prx_get = ctx.client.get(prx_url, user_project=True)
  existing_sub_cidr = (
      (sub_get.data or {}).get("ipCidrRange")
      if _exists(ctx, sub_get, f"subnet '{cfg.subnet}'")
      else None
  )
  existing_prx_cidr = (
      (prx_get.data or {}).get("ipCidrRange")
      if _exists(ctx, prx_get, f"proxy subnet '{cfg.proxy_subnet}'")
      else None
  )
  wanted_sub = existing_sub_cidr or cfg.subnet_cidr
  wanted_prx = existing_prx_cidr or cfg.proxy_subnet_cidr
  if wanted_sub and wanted_prx:
    return wanted_sub, wanted_prx

  used_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
  agg_resp = ctx.client.get(
      f"{proj_compute}/aggregated/subnetworks", user_project=True
  )
  if agg_resp.ok and agg_resp.data:
    items = agg_resp.data.get("items", {}) or {}
    for scope_val in items.values():
      for sub in (scope_val or {}).get("subnetworks", []) or []:
        if gcp.basename(sub.get("network")) == cfg.network:
          cidr = sub.get("ipCidrRange")
          if cidr:
            try:
              used_nets.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
              pass

  for cidr in (wanted_sub, wanted_prx):
    if cidr:
      try:
        used_nets.append(ipaddress.ip_network(cidr, strict=False))
      except ValueError:
        pass

  for octet in range(start_octet, 254, 2):
    cand_sub = ipaddress.ip_network(f"10.11.{octet}.0/24")
    cand_prx = ipaddress.ip_network(f"10.11.{octet + 1}.0/24")
    sub_conflict = any(cand_sub.overlaps(u) for u in used_nets)
    prx_conflict = any(cand_prx.overlaps(u) for u in used_nets)
    if (wanted_sub or not sub_conflict) and (wanted_prx or not prx_conflict):
      return (
          wanted_sub or str(cand_sub),
          wanted_prx or str(cand_prx),
      )

  raise SetupError(
      f"No available /24 CIDR pairs in 10.11.0.0/16 on VPC '{cfg.network}'."
  )


def _ensure_regional_firewalls(
    ctx: ctx_mod.Context,
    proj_compute: str,
    net_url: str,
    subnet_cidr: str,
    proxy_cidr: str,
) -> None:
  """Creates global firewall rules for this region, or updates source ranges."""
  specs = (
      (
          defaults.regional_firewall_name(
              defaults.FIREWALL_PROXY_TO_BACKENDS, ctx.region
          ),
          [{"IPProtocol": "tcp", "ports": ["8080", "443", "80"]}],
          [proxy_cidr],
      ),
      (
          defaults.regional_firewall_name(
              defaults.FIREWALL_HEALTH_CHECKS, ctx.region
          ),
          [{"IPProtocol": "tcp", "ports": ["8080", "443", "80"]}],
          list(defaults.HEALTH_CHECK_RANGES),
      ),
      (
          defaults.regional_firewall_name(
              defaults.FIREWALL_INTERNAL, ctx.region
          ),
          [{"IPProtocol": "all"}],
          [subnet_cidr, proxy_cidr],
      ),
  )
  for reg_name, allowed, req_ranges in specs:
    reg_url = f"{proj_compute}/global/firewalls/{reg_name}"
    reg_resp = ctx.client.get(reg_url, user_project=True)
    if _exists(ctx, reg_resp, f"firewall rule '{reg_name}'") and (
        (reg_resp.data or {}).get("name") == reg_name
    ):
      cur_ranges = list((reg_resp.data or {}).get("sourceRanges", []) or [])
      if not all(r in cur_ranges for r in req_ranges):
        merged = list(dict.fromkeys(cur_ranges + req_ranges))
        patch_resp = _mutate_with_ready_retry(
            ctx, "PATCH", reg_url, {"sourceRanges": merged}
        )
        if not patch_resp.ok:
          raise SetupError(
              f"Failed to update firewall rule '{reg_name}'"
              f" (HTTP {patch_resp.status}): {patch_resp.text}"
          )
      continue

    _log_info(ctx, f"Creating firewall rule '{reg_name}'...")
    body = {
        "name": reg_name,
        "network": net_url,
        "direction": "INGRESS",
        "allowed": allowed,
        "sourceRanges": req_ranges,
    }
    post_resp = _mutate_with_ready_retry(
        ctx, "POST", f"{proj_compute}/global/firewalls", body
    )
    if not post_resp.ok and post_resp.status != 409:
      raise SetupError(
          f"Failed to create firewall rule '{reg_name}'"
          f" (HTTP {post_resp.status}): {post_resp.text}"
      )


def _regional_dns_config(
    ctx: ctx_mod.Context, cfg: SetupConfig
) -> tuple[str, str, str]:
  """Returns (zone_name, dns_domain, service_hostname) for ctx.region."""
  return (
      f"{cfg.dns_zone}-{ctx.region}",
      f"{ctx.region}.{defaults.DNS_DOMAIN}",
      f"sgp-service.{ctx.region}.{defaults.DNS_DOMAIN}",
  )


def _ensure_vpc_network(
    ctx: ctx_mod.Context, proj_compute: str, net_url: str, cfg: SetupConfig
) -> None:
  """Creates the VPC network if it doesn't exist."""
  net_get = ctx.client.get(net_url, user_project=True)
  if _exists(ctx, net_get, f"VPC network '{cfg.network}'"):
    _log_info(ctx, f"✓ VPC network '{cfg.network}' exists")
    return
  _log_info(ctx, f"Creating VPC network '{cfg.network}'...")
  resp = _mutate_with_ready_retry(
      ctx,
      "POST",
      f"{proj_compute}/global/networks",
      {"name": cfg.network, "autoCreateSubnetworks": False},
  )
  if not resp.ok and resp.status != 409:
    raise SetupError(f"Failed to create VPC network: {resp.text}")


def _ensure_subnets(
    ctx: ctx_mod.Context, proj_compute: str, net_url: str, cfg: SetupConfig
) -> tuple[str, str]:
  """Creates both subnets, skipping past CIDR conflicts; returns their CIDRs."""
  subnet_url = f"{proj_compute}/regions/{ctx.region}/subnetworks/{cfg.subnet}"
  proxy_url = (
      f"{proj_compute}/regions/{ctx.region}/subnetworks/{cfg.proxy_subnet}"
  )

  start_octet = 12
  subnet_cidr = _SUBNET_CIDR
  proxy_cidr = _PROXY_SUBNET_CIDR
  for _ in range(15):
    subnet_cidr, proxy_cidr = _resolve_regional_subnet_cidrs(
        ctx, proj_compute, cfg, start_octet=start_octet
    )
    sub_resp = ctx.client.get(subnet_url, user_project=True)
    if not _exists(ctx, sub_resp, f"subnet '{cfg.subnet}'"):
      _log_info(ctx, f"Creating subnet '{cfg.subnet}' ({subnet_cidr})...")
      resp = _mutate_with_ready_retry(
          ctx,
          "POST",
          f"{proj_compute}/regions/{ctx.region}/subnetworks",
          {
              "name": cfg.subnet,
              "network": net_url,
              "ipCidrRange": subnet_cidr,
              "region": ctx.region,
          },
          region=ctx.region,
      )
      if compute.is_cidr_conflict(resp):
        if cfg.subnet_cidr:
          raise SetupError(
              f"Configured --subnet-cidr '{cfg.subnet_cidr}' for subnet"
              f" '{cfg.subnet}' conflicts with an existing subnet: {resp.text}"
          )
        start_octet = int(subnet_cidr.split(".")[2]) + 2
        continue
      if not resp.ok and resp.status != 409:
        raise SetupError(f"Failed to create subnet '{cfg.subnet}': {resp.text}")

    prx_resp = ctx.client.get(proxy_url, user_project=True)
    if not _exists(ctx, prx_resp, f"proxy subnet '{cfg.proxy_subnet}'"):
      _log_info(
          ctx,
          f"Creating proxy subnet '{cfg.proxy_subnet}' ({proxy_cidr})...",
      )
      resp = _mutate_with_ready_retry(
          ctx,
          "POST",
          f"{proj_compute}/regions/{ctx.region}/subnetworks",
          {
              "name": cfg.proxy_subnet,
              "network": net_url,
              "ipCidrRange": proxy_cidr,
              "purpose": "REGIONAL_MANAGED_PROXY",
              "role": "ACTIVE",
              "region": ctx.region,
          },
          region=ctx.region,
      )
      if compute.is_cidr_conflict(resp):
        if cfg.proxy_subnet_cidr or cfg.subnet_cidr:
          raise SetupError(
              f"Configured CIDR for proxy subnet '{cfg.proxy_subnet}'"
              f" ({proxy_cidr}) conflicts with an existing subnet: {resp.text}"
          )
        start_octet = int(subnet_cidr.split(".")[2]) + 2
        continue
      if not resp.ok and resp.status != 409:
        raise SetupError(
            f"Failed to create proxy subnet '{cfg.proxy_subnet}': {resp.text}"
        )
    break
  else:
    raise SetupError(
        "Unable to allocate non-conflicting CIDR ranges for subnets on"
        f" network '{cfg.network}' after 15 attempts. Pass --subnet-cidr"
        " and --proxy-subnet-cidr to specify free ranges manually."
    )
  return subnet_cidr, proxy_cidr


def _ensure_network_attachment(
    ctx: ctx_mod.Context, proj_compute: str, subnet_url: str, cfg: SetupConfig
) -> None:
  """Creates the network attachment, or switches it to ACCEPT_AUTOMATIC."""
  nwa_url = (
      f"{proj_compute}/regions/{ctx.region}/networkAttachments/"
      f"{cfg.nw_attachment}"
  )
  nwa_get = ctx.client.get(nwa_url, user_project=True)
  if not _exists(ctx, nwa_get, f"network attachment '{cfg.nw_attachment}'"):
    _log_info(ctx, f"Creating network attachment '{cfg.nw_attachment}'...")
    resp = _mutate_with_ready_retry(
        ctx,
        "POST",
        f"{proj_compute}/regions/{ctx.region}/networkAttachments",
        {
            "name": cfg.nw_attachment,
            "connectionPreference": "ACCEPT_AUTOMATIC",
            "subnetworks": [subnet_url],
        },
        region=ctx.region,
    )
    if not resp.ok and resp.status != 409:
      raise SetupError(f"Failed to create network attachment: {resp.text}")
  elif (nwa_get.data or {}).get("connectionPreference") != "ACCEPT_AUTOMATIC":
    _log_info(
        ctx,
        f"Updating network attachment '{cfg.nw_attachment}' to"
        " ACCEPT_AUTOMATIC...",
    )
    patch_body = {"connectionPreference": "ACCEPT_AUTOMATIC"}
    if fp := (nwa_get.data or {}).get("fingerprint"):
      patch_body["fingerprint"] = fp
    resp = _mutate_with_ready_retry(
        ctx,
        "PATCH",
        nwa_url,
        patch_body,
        region=ctx.region,
    )
    if not resp.ok:
      raise SetupError(
          f"Failed to update network attachment '{cfg.nw_attachment}':"
          f" {resp.text}"
      )


def _ensure_psc_ip(
    ctx: ctx_mod.Context, proj_compute: str, subnet_url: str, cfg: SetupConfig
) -> tuple[str, str]:
  """Reserves the PSC static IP if needed; returns its URL and address."""
  ip_url = f"{proj_compute}/regions/{ctx.region}/addresses/{cfg.psc_ip_name}"
  ip_get = ctx.client.get(ip_url, user_project=True)
  if not _exists(ctx, ip_get, f"static IP '{cfg.psc_ip_name}'"):
    _log_info(ctx, f"Reserving static IP '{cfg.psc_ip_name}'...")
    resp = _mutate_with_ready_retry(
        ctx,
        "POST",
        f"{proj_compute}/regions/{ctx.region}/addresses",
        {
            "name": cfg.psc_ip_name,
            "addressType": "INTERNAL",
            "purpose": "GCE_ENDPOINT",
            "subnetwork": subnet_url,
        },
        region=ctx.region,
    )
    if not resp.ok and resp.status != 409:
      raise SetupError(f"Failed to reserve static IP: {resp.text}")
    ip_get = ctx.client.get(ip_url, user_project=True)
    if not _exists(ctx, ip_get, f"static IP '{cfg.psc_ip_name}'"):
      raise SetupError(
          f"Could not read static IP '{cfg.psc_ip_name}' after reserving."
      )

  psc_ip = (ip_get.data or {}).get("address", "")
  if not psc_ip:
    raise SetupError(
        f"Could not read reserved IP address from '{cfg.psc_ip_name}'."
    )
  return ip_url, psc_ip


def _ensure_psc_forwarding_rule(
    ctx: ctx_mod.Context,
    proj_compute: str,
    net_url: str,
    ip_url: str,
    psc_attachment: str,
    cfg: SetupConfig,
) -> bool:
  """Creates the PSC forwarding rule, recreating it if its target drifted.

  Args:
    ctx: The execution context.
    proj_compute: Compute API base URL for the project.
    net_url: VPC network URL.
    ip_url: Reserved PSC static IP address URL.
    psc_attachment: Active pscServiceAttachment URI from the SGP Engine.
    cfg: Setup configuration.

  Returns:
    True if the forwarding rule was created or recreated.
  """
  fr_url = (
      f"{proj_compute}/regions/{ctx.region}/forwardingRules/{cfg.psc_endpoint}"
  )
  fr_get = ctx.client.get(fr_url, user_project=True)
  fr_exists = _exists(ctx, fr_get, f"PSC forwarding rule '{cfg.psc_endpoint}'")
  psc_recreated = False

  if fr_exists and fr_get.data:
    existing_target = gcp.normalize_service_attachment(
        fr_get.data.get("target")
    )
    wanted_target = gcp.normalize_service_attachment(psc_attachment)
    if existing_target != wanted_target:
      _log_info(
          ctx,
          f"PSC drift detected on '{cfg.psc_endpoint}' "
          f"(target={existing_target} != engine={wanted_target});"
          " recreating...",
      )
      del_fr = ctx.client.delete(fr_url, user_project=True)
      if not del_fr.ok and del_fr.status != 404:
        raise SetupError(
            f"Failed to delete drifted PSC forwarding rule '{cfg.psc_endpoint}'"
            f" (HTTP {del_fr.status}): {del_fr.text}"
        )
      if del_fr.ok:
        _wait_for_compute_op(ctx, del_fr, region=ctx.region)
      fr_exists = False
      psc_recreated = True
    else:
      _log_info(
          ctx,
          f"✓ PSC forwarding rule '{cfg.psc_endpoint}' points to active engine",
      )

  if not fr_exists:
    _log_info(
        ctx,
        f"Creating PSC forwarding rule '{cfg.psc_endpoint}' ->"
        f" {psc_attachment}...",
    )
    resp = _mutate_with_ready_retry(
        ctx,
        "POST",
        f"{proj_compute}/regions/{ctx.region}/forwardingRules",
        {
            "name": cfg.psc_endpoint,
            "network": net_url,
            "IPAddress": ip_url,
            "target": psc_attachment,
        },
        region=ctx.region,
    )
    if not resp.ok and resp.status != 409:
      raise SetupError(f"Failed to create PSC forwarding rule: {resp.text}")
    psc_recreated = True
  return psc_recreated


def _ensure_dns_zone(
    ctx: ctx_mod.Context,
    zone_url: str,
    zone_name: str,
    dns_domain: str,
    net_url: str,
) -> None:
  """Creates the private DNS zone if it doesn't exist."""
  zone_get = ctx.client.get(zone_url, user_project=True)
  if _exists(ctx, zone_get, f"DNS zone '{zone_name}'") and (
      (zone_get.data or {}).get("name") == zone_name
  ):
    return
  _log_info(
      ctx,
      f"Creating private DNS zone '{zone_name}' ({dns_domain})...",
  )
  resp = _mutate_with_ready_retry(
      ctx,
      "POST",
      f"{_DNS_V1}/projects/{ctx.project}/managedZones",
      {
          "name": zone_name,
          "dnsName": dns_domain,
          "description": f"Private zone for SGP ({ctx.region})",
          "visibility": "private",
          "privateVisibilityConfig": {"networks": [{"networkUrl": net_url}]},
      },
      wait_compute=False,
  )
  if not resp.ok and resp.status != 409:
    raise SetupError(f"Failed to create private DNS zone: {resp.text}")


def _ensure_dns_a_record(
    ctx: ctx_mod.Context, zone_url: str, dns_host: str, psc_ip: str
) -> None:
  """Creates the service A record, or repoints it if it drifted."""
  rr_url = f"{zone_url}/rrsets?name={dns_host}&type=A"
  rr_get = ctx.client.get(rr_url, user_project=True)
  rrsets = (
      (rr_get.data or {}).get("rrsets", [])
      if _exists(ctx, rr_get, f"DNS record '{dns_host}'")
      else []
  )
  if rrsets:
    existing_ips = rrsets[0].get("rrdatas", [])
    if existing_ips == [psc_ip]:
      _log_info(ctx, f"✓ DNS record '{dns_host}' -> {psc_ip} is up to date")
    else:
      _log_info(
          ctx,
          f"Updating drifted DNS record '{dns_host}' -> {psc_ip}...",
      )
      resp = ctx.client.post(
          f"{zone_url}/changes",
          {
              "deletions": rrsets,
              "additions": [{
                  "name": dns_host,
                  "type": "A",
                  "ttl": _DNS_TTL_SECS,
                  "rrdatas": [psc_ip],
              }],
          },
          user_project=True,
      )
      if not resp.ok:
        raise SetupError(f"Failed to update DNS A record: {resp.text}")
  else:
    _log_info(ctx, f"Creating DNS record '{dns_host}' -> {psc_ip}...")
    resp = ctx.client.post(
        f"{zone_url}/rrsets",
        {
            "name": dns_host,
            "type": "A",
            "ttl": _DNS_TTL_SECS,
            "rrdatas": [psc_ip],
        },
        user_project=True,
    )
    if not resp.ok and resp.status != 409:
      raise SetupError(f"Failed to create DNS A record: {resp.text}")


def ensure_networking_dns_psc(
    ctx: ctx_mod.Context, psc_attachment: str, cfg: SetupConfig
) -> tuple[str, bool]:
  """Provisions VPC, subnets, firewalls, DNS zone, static IP and PSC endpoint.

  Performs active drift detection on both the PSC forwarding rule target and the
  private DNS A-record so that an SGP Engine rebuild automatically repoints the
  consumer PSC endpoint.

  Args:
    ctx: The execution context.
    psc_attachment: Active pscServiceAttachment URI from the SGP Engine.
    cfg: Setup configuration.

  Returns:
    (psc_ip_address, psc_endpoint_was_recreated)
  """
  proj_compute = f"{compute.COMPUTE_V1}/projects/{ctx.project}"
  net_url = f"{proj_compute}/global/networks/{cfg.network}"
  subnet_url = f"{proj_compute}/regions/{ctx.region}/subnetworks/{cfg.subnet}"

  _ensure_vpc_network(ctx, proj_compute, net_url, cfg)
  subnet_cidr, proxy_cidr = _ensure_subnets(ctx, proj_compute, net_url, cfg)
  _ensure_regional_firewalls(
      ctx, proj_compute, net_url, subnet_cidr, proxy_cidr
  )
  _ensure_network_attachment(ctx, proj_compute, subnet_url, cfg)
  ip_url, psc_ip = _ensure_psc_ip(ctx, proj_compute, subnet_url, cfg)
  psc_recreated = _ensure_psc_forwarding_rule(
      ctx, proj_compute, net_url, ip_url, psc_attachment, cfg
  )

  zone_name, dns_domain, dns_host = _regional_dns_config(ctx, cfg)
  zone_url = f"{_DNS_V1}/projects/{ctx.project}/managedZones/{zone_name}"
  _ensure_dns_zone(ctx, zone_url, zone_name, dns_domain, net_url)
  _ensure_dns_a_record(ctx, zone_url, dns_host, psc_ip)

  return psc_ip, psc_recreated


def _patch_gateway(
    ctx: ctx_mod.Context,
    gw_url: str,
    update_mask: str,
    body: dict[str, Any],
    what: str,
) -> None:
  """PATCHes one field group of the Agent Gateway and waits for the LRO."""

  def _patch() -> None:
    resp = ctx.client.patch(
        f"{gw_url}?updateMask={update_mask}", body, user_project=True
    )
    if not resp.ok:
      raise SetupError(f"Failed to update {what}: {resp.text}")
    _wait_lro(ctx, resp, _NETSERVICES_V1, f"Updating {what}")

  _call_with_agw_retry(_patch, what)


def _wire_gateway(
    ctx: ctx_mod.Context, gateway_name: str, cfg: SetupConfig
) -> None:
  """Points the gateway's egress, DNS peering, and registry at SGP."""
  loc = _location_path(ctx)
  gw_url = f"{_NETSERVICES_V1}/{loc}/agentGateways/{gateway_name}"
  gw_resp = ctx.client.get(gw_url, user_project=True)
  if not gw_resp.ok or not gw_resp.data:
    raise SetupError(f"Could not read Agent Gateway '{gateway_name}'.")
  gw = gw_resp.data

  wanted_nwa = (
      f"projects/{ctx.project}/regions/{ctx.region}"
      f"/networkAttachments/{cfg.nw_attachment}"
  )
  cur_nwa = util.dig(gw, "networkConfig", "egress", "networkAttachment")
  if cur_nwa != wanted_nwa:
    _log_info(ctx, f"Registering network attachment on '{gateway_name}'...")
    _patch_gateway(
        ctx,
        gw_url,
        "networkConfig.egress",
        {"networkConfig": {"egress": {"networkAttachment": wanted_nwa}}},
        "gateway egress",
    )

  _, dns_domain, _ = _regional_dns_config(ctx, cfg)
  cur_domains = (
      util.dig(gw, "networkConfig", "dnsPeeringConfig", "domains") or []
  )
  if dns_domain not in cur_domains:
    _log_info(ctx, f"Registering DNS peering on '{gateway_name}'...")
    dns_peering = {
        "domains": list(dict.fromkeys(cur_domains + [dns_domain])),
        "targetProject": ctx.project,
        "targetNetwork": (
            f"projects/{ctx.project}/global/networks/{cfg.network}"
        ),
    }
    _patch_gateway(
        ctx,
        gw_url,
        "networkConfig.dnsPeeringConfig",
        {"networkConfig": {"dnsPeeringConfig": dns_peering}},
        "gateway DNS peering",
    )

  wanted_reg = f"//agentregistry.googleapis.com/{loc}"
  cur_registries = list(gw.get("registries") or [])
  if wanted_reg not in cur_registries:
    _log_info(ctx, f"Binding Agent Registry to '{gateway_name}'...")
    _patch_gateway(
        ctx,
        gw_url,
        "registries",
        {"registries": list(dict.fromkeys(cur_registries + [wanted_reg]))},
        "gateway Agent Registry binding",
    )


def _delete_authz_for_refresh(
    ctx: ctx_mod.Context,
    ext_url: str,
    pol_url: str,
    ext_exists: bool,
    pol_exists: bool,
) -> None:
  """Deletes the SGP AuthZ policy, then its extension, for a clean rebuild."""
  _log_info(
      ctx,
      "Refreshing SGP AuthZ policy & extension to ensure clean dataplane"
      " binding...",
  )

  def _delete(url: str, base_url: str, label: str) -> None:
    resp = ctx.client.delete(url, user_project=True)
    if not resp.ok and resp.status != 404:
      raise SetupError(
          f"Failed to delete the {label} (HTTP {resp.status}): {resp.text}"
      )
    _wait_lro(ctx, resp, base_url, f"Deleting the {label}")

  if pol_exists:
    _delete(pol_url, _NETSECURITY_V1, "SGP AuthZ policy")

  if ext_exists:
    _delete(ext_url, _NETSERVICES_V1, "AuthZ extension")
    for _ in range(_AUTHZ_DELETE_POLL_ATTEMPTS):
      chk = ctx.client.get(ext_url, user_project=True)
      if chk.status == 404:
        break
      time.sleep(_AUTHZ_DELETE_POLL_SECS)
    else:
      raise SetupError(
          "Timed out waiting for AuthZ extension deletion to complete."
      )


def _create_authz_extension(
    ctx: ctx_mod.Context, cfg: SetupConfig, allow_exist: bool = True
) -> None:
  """Creates the failOpen=false extension that calls the SGP Engine."""
  _log_info(ctx, f"Creating AuthZ extension '{cfg.authz_ext}'...")
  loc = _location_path(ctx)
  ext_post_url = (
      f"{_NETSERVICES_V1}/{loc}"
      f"/authzExtensions?authzExtensionId={cfg.authz_ext}"
  )
  _, _, service_hostname = _regional_dns_config(ctx, cfg)
  host = service_hostname.rstrip(".")
  ext_body = {
      "name": f"{loc}/authzExtensions/{cfg.authz_ext}",
      "service": host,
      "authority": host,
      "failOpen": False,
      "loadBalancingScheme": _LB_SCHEME_UNSPECIFIED,
  }
  ext_resp = ctx.client.post(ext_post_url, ext_body, user_project=True)
  if not ext_resp.ok and (ext_resp.status != 409 or not allow_exist):
    raise SetupError(f"Failed to create AuthZ extension: {ext_resp.text}")
  if ext_resp.ok:
    _wait_lro(ctx, ext_resp, _NETSERVICES_V1, "Creating the AuthZ extension")
  if _AUTHZ_SETTLE_SECS > 0:
    time.sleep(_AUTHZ_SETTLE_SECS)


def _create_sgp_authz_policy(
    ctx: ctx_mod.Context, gateway_name: str, cfg: SetupConfig
) -> None:
  """Creates the CONTENT_AUTHZ policy that sends gateway traffic to SGP."""
  _log_info(ctx, f"Creating SGP AuthZ policy '{cfg.authz_policy}'...")
  loc = _location_path(ctx)
  pol_post_url = (
      f"{_NETSECURITY_V1}/{loc}/authzPolicies?authzPolicyId={cfg.authz_policy}"
  )
  body = {
      "name": f"{loc}/authzPolicies/{cfg.authz_policy}",
      "target": {
          "loadBalancingScheme": _LB_SCHEME_UNSPECIFIED,
          "resources": [f"{loc}/agentGateways/{gateway_name}"],
      },
      "action": "CUSTOM",
      "policyProfile": "CONTENT_AUTHZ",
      "httpRules": [{
          "to": {"operations": [{"paths": [{"prefix": "/"}]}]},
          "when": assessment_remediation.MODEL_INVOCATION_WHEN,
      }],
      "customProvider": {
          "authzExtension": {
              "resources": [f"{loc}/authzExtensions/{cfg.authz_ext}"]
          }
      },
  }

  def _create() -> None:
    resp = ctx.client.post(pol_post_url, body, user_project=True)
    if resp.status == 409:
      return
    if not resp.ok:
      raise SetupError(
          f"Failed to create SGP AuthZ policy (HTTP {resp.status}): {resp.text}"
      )
    _wait_lro(ctx, resp, _NETSECURITY_V1, "Creating the SGP AuthZ policy")

  _call_with_agw_retry(_create, "SGP AuthZ policy")
  _log_info(ctx, f"✓ Created SGP AuthZ policy '{cfg.authz_policy}'")


def wire_gateway_and_authz(
    ctx: ctx_mod.Context,
    gateway_name: str,
    cfg: SetupConfig,
    refresh_authz: bool,
) -> None:
  """Patches Agent Gateway networking/registry and creates/refreshes AuthZ.

  When refresh_authz is True (e.g. after an SGP Engine rebuild, PSC endpoint
  recreation, or --recreate-authz), deletes the existing SGP AuthZ policy and
  extension in strict order before recreating them so Envoy sidecars do not
  hold stale failOpen=false bindings.

  Args:
    ctx: The execution context.
    gateway_name: Active Agent Gateway short name.
    cfg: Setup configuration.
    refresh_authz: Whether to force delete-and-recreate of AuthZ
      extension/policy.
  """
  _wire_gateway(ctx, gateway_name, cfg)

  loc = _location_path(ctx)
  ext_url = f"{_NETSERVICES_V1}/{loc}/authzExtensions/{cfg.authz_ext}"
  pol_url = f"{_NETSECURITY_V1}/{loc}/authzPolicies/{cfg.authz_policy}"
  ext_exists = _exists(
      ctx,
      ctx.client.get(ext_url, user_project=True),
      f"AuthZ extension '{cfg.authz_ext}'",
  )
  pol_exists = _exists(
      ctx,
      ctx.client.get(pol_url, user_project=True),
      f"SGP AuthZ policy '{cfg.authz_policy}'",
  )

  if refresh_authz and (ext_exists or pol_exists):
    _delete_authz_for_refresh(ctx, ext_url, pol_url, ext_exists, pol_exists)
    ext_exists = pol_exists = False

  if ext_exists:
    _log_info(ctx, f"✓ AuthZ extension '{cfg.authz_ext}' exists")
  else:
    _create_authz_extension(ctx, cfg, allow_exist=not refresh_authz)

  if pol_exists:
    _log_info(ctx, f"✓ SGP AuthZ policy '{cfg.authz_policy}' exists")
  else:
    _create_sgp_authz_policy(ctx, gateway_name, cfg)


def verify_with_assess(
    ctx: ctx_mod.Context,
) -> tuple[bool, report_mod.Report]:
  """Runs the `assess` check suite to verify the newly provisioned topology.

  On a fresh Day-0 project with zero deployed agents, `check_agents` reports a
  FAIL finding in section 'Agents'. This function treats all non-'Agents'
  infrastructure sections as authoritative for setup success.

  Args:
    ctx: The execution context.

  Returns:
    (infrastructure_passed, report)
  """
  proj, gateways, rep = assess.run_all_checks(ctx)

  infra_failures = []
  for sec in rep.to_dict().get("sections", []):
    if sec.get("name") == "Agents":
      continue
    for res in sec.get("results", []):
      if res.get("status") == Status.FAIL.value:
        infra_failures.append(res)

  # A check skipped because its input couldn't be read verified nothing.
  unverified = (proj.unreadable - {"agents", "reasoning_engines"}) or any(
      gw.unreadable for gw in gateways
  )
  return not infra_failures and not unverified, rep


def _list_enabled_apis_for_plan(
    ctx: ctx_mod.Context,
) -> tuple[set[str] | None, bool]:
  """Reads enabled APIs for `setup --plan` without mutating or bootstrapping.

  Returns:
    `(enabled_apis, service_usage_disabled)`:
    - `(set[str], False)` when Service Usage returned the full enabled list.
    - `(None, True)` when `serviceusage.googleapis.com` itself is disabled.
    - `(None, False)` when Service Usage could not be read.
  """
  base_url = (
      f"{_SERVICEUSAGE_V1}/projects/{ctx.project}/services"
      "?filter=state:ENABLED&pageSize=200"
  )
  enabled: set[str] = set()
  url = base_url
  for page in range(1, 51):
    resp = ctx.client.get(url, user_project=True)
    if not resp.ok or not isinstance(resp.data, dict):
      return None, (page == 1 and gcp.is_service_disabled(resp))
    for svc_obj in resp.data.get("services", []) or []:
      cfg_name = util.dig(svc_obj, "config", "name")
      if cfg_name:
        enabled.add(cfg_name)
      elif svc_obj.get("name"):
        enabled.add(str(svc_obj["name"]).rsplit("/", 1)[-1])
    token = resp.data.get("nextPageToken")
    if not token:
      return enabled, False
    url = f"{base_url}&pageToken={urllib.parse.quote(token, safe='')}"
  return None, False


def compute_setup_plan(
    ctx: ctx_mod.Context, cfg: SetupConfig
) -> dict[str, Any]:
  """Inspects live GCP state and computes a deterministic setup plan."""
  loc = _location_path(ctx)
  proj_compute = f"{compute.COMPUTE_V1}/projects/{ctx.project}"

  enabled_apis, su_disabled = _list_enabled_apis_for_plan(ctx)
  disabled_apis: set[str] = set()
  if su_disabled:
    apis_to_enable = ["serviceusage.googleapis.com", *_required_apis()]
    disabled_apis.update(_required_apis())
  elif enabled_apis is not None:
    apis_to_enable = [
        api for api in _required_apis() if api not in enabled_apis
    ]
    disabled_apis.update(apis_to_enable)
  else:
    apis_to_enable = []

  def _mark_disabled(api: str) -> None:
    disabled_apis.add(api)
    if api not in apis_to_enable:
      apis_to_enable.append(api)

  def _can_call(api: str) -> bool:
    return api not in disabled_apis

  # 1. Agent Gateway
  if _can_call("networkservices.googleapis.com"):
    gateway = _choose_gateway(
        ctx,
        cfg,
        check_engines=_can_call("aiplatform.googleapis.com"),
        allow_disabled=True,
    )
    if gateway.service_disabled:
      _mark_disabled("networkservices.googleapis.com")
  else:
    gateway = GatewayChoice(
        ctx.gateway_name or cfg.gateway_name, False, service_disabled=True
    )

  # 2. Base Allow Policy
  if _can_call("networksecurity.googleapis.com"):
    allow_url = f"{_NETSECURITY_V1}/{loc}/authzPolicies/{defaults.ALLOW_POLICY}"
    allow_resp = ctx.client.get(allow_url, user_project=True)
    if gcp.is_service_disabled(allow_resp):
      _mark_disabled("networksecurity.googleapis.com")
      allow_action = "CREATE"
    else:
      allow_label = f"base allow policy '{defaults.ALLOW_POLICY}'"
      allow_action = (
          "REUSE" if _exists(ctx, allow_resp, allow_label) else "CREATE"
      )
  else:
    allow_action = "CREATE"

  # 3. SGP Engine
  if _can_call("aiplatform.googleapis.com"):
    base = disc.sgp_aiplatform_base_url(ctx)
    eng_url = f"{base}/v1/{loc}/semanticGovernancePolicyEngine"
    eng_resp = ctx.client.get(eng_url, user_project=True)
    if gcp.is_service_disabled(eng_resp):
      _mark_disabled("aiplatform.googleapis.com")
      eng_state = "ABSENT"
    else:
      eng_exists = _exists(ctx, eng_resp, "the SGP Engine")
      eng_state = (
          (eng_resp.data or {}).get("state")
          if (eng_exists and eng_resp.data)
          else "ABSENT"
      )
  else:
    eng_state = "ABSENT"
  eng_action = "REUSE" if eng_state == "ACTIVE" else "PROVISION"

  # 4 & 5. VPC Network, Subnets, Network Attachment, Static IP & PSC Endpoint
  net_action = "CREATE"
  sub_action = "CREATE"
  prx_action = "CREATE"
  sub_cidr = cfg.subnet_cidr or _SUBNET_CIDR
  prx_cidr = cfg.proxy_subnet_cidr or _PROXY_SUBNET_CIDR
  nwa_action = "CREATE"
  psc_ip_val = ""
  ip_action = "RESERVE"
  fr_action = "CREATE"

  if _can_call("compute.googleapis.com"):
    net_url = f"{proj_compute}/global/networks/{cfg.network}"
    net_resp = ctx.client.get(net_url, user_project=True)
    if gcp.is_service_disabled(net_resp):
      _mark_disabled("compute.googleapis.com")
    else:
      net_action = (
          "REUSE"
          if _exists(ctx, net_resp, f"VPC network '{cfg.network}'")
          else "CREATE"
      )

      sub_url = f"{proj_compute}/regions/{ctx.region}/subnetworks/{cfg.subnet}"
      prx_url = (
          f"{proj_compute}/regions/{ctx.region}/subnetworks/{cfg.proxy_subnet}"
      )
      sub_resp = ctx.client.get(sub_url, user_project=True)
      prx_resp = ctx.client.get(prx_url, user_project=True)
      sub_action = (
          "REUSE"
          if _exists(ctx, sub_resp, f"subnet '{cfg.subnet}'")
          else "CREATE"
      )
      prx_action = (
          "REUSE"
          if _exists(ctx, prx_resp, f"proxy subnet '{cfg.proxy_subnet}'")
          else "CREATE"
      )

      try:
        sub_cidr, prx_cidr = _resolve_regional_subnet_cidrs(
            ctx, proj_compute, cfg
        )
      except SetupError:
        sub_cidr = cfg.subnet_cidr or _SUBNET_CIDR
        prx_cidr = cfg.proxy_subnet_cidr or _PROXY_SUBNET_CIDR

      nwa_url = (
          f"{proj_compute}/regions/{ctx.region}"
          f"/networkAttachments/{cfg.nw_attachment}"
      )
      nwa_resp = ctx.client.get(nwa_url, user_project=True)
      nwa_action = (
          "REUSE"
          if _exists(ctx, nwa_resp, f"network attachment '{cfg.nw_attachment}'")
          else "CREATE"
      )

      ip_url = (
          f"{proj_compute}/regions/{ctx.region}/addresses/{cfg.psc_ip_name}"
      )
      ip_resp = ctx.client.get(ip_url, user_project=True)
      ip_exists = _exists(ctx, ip_resp, f"static IP '{cfg.psc_ip_name}'")
      psc_ip_val = (ip_resp.data or {}).get("address", "") if ip_exists else ""
      ip_action = "REUSE" if ip_exists else "RESERVE"

      fr_url = (
          f"{proj_compute}/regions/{ctx.region}/forwardingRules/"
          f"{cfg.psc_endpoint}"
      )
      fr_resp = ctx.client.get(fr_url, user_project=True)
      fr_action = (
          "REUSE"
          if _exists(ctx, fr_resp, f"PSC forwarding rule '{cfg.psc_endpoint}'")
          else "CREATE"
      )

  # 6. Private DNS Zone & Hostname
  zone_name, dns_domain, dns_host = _regional_dns_config(ctx, cfg)
  if _can_call("dns.googleapis.com"):
    zone_url = f"{_DNS_V1}/projects/{ctx.project}/managedZones/{zone_name}"
    zone_resp = ctx.client.get(zone_url, user_project=True)
    if gcp.is_service_disabled(zone_resp):
      _mark_disabled("dns.googleapis.com")
      zone_action = "CREATE"
    else:
      zone_exists = (
          _exists(ctx, zone_resp, f"DNS zone '{zone_name}'")
          and (zone_resp.data or {}).get("name") == zone_name
      )
      zone_action = "REUSE" if zone_exists else "CREATE"
  else:
    zone_action = "CREATE"

  # 7. AuthZ Extension & Policy
  if _can_call("networkservices.googleapis.com"):
    ext_url = f"{_NETSERVICES_V1}/{loc}/authzExtensions/{cfg.authz_ext}"
    ext_resp = ctx.client.get(ext_url, user_project=True)
    if gcp.is_service_disabled(ext_resp):
      _mark_disabled("networkservices.googleapis.com")
      ext_exists = False
    else:
      ext_exists = _exists(ctx, ext_resp, f"AuthZ extension '{cfg.authz_ext}'")
  else:
    ext_exists = False
  ext_action = (
      "RECREATE"
      if (cfg.recreate_authz and ext_exists)
      else ("REUSE" if ext_exists else "CREATE")
  )

  if _can_call("networksecurity.googleapis.com"):
    pol_url = f"{_NETSECURITY_V1}/{loc}/authzPolicies/{cfg.authz_policy}"
    pol_resp = ctx.client.get(pol_url, user_project=True)
    if gcp.is_service_disabled(pol_resp):
      _mark_disabled("networksecurity.googleapis.com")
      pol_exists = False
    else:
      pol_exists = _exists(
          ctx, pol_resp, f"SGP AuthZ policy '{cfg.authz_policy}'"
      )
  else:
    pol_exists = False
  pol_action = (
      "RECREATE"
      if (cfg.recreate_authz and pol_exists)
      else ("REUSE" if pol_exists else "CREATE")
  )

  resources = [
      {
          "resource": "Agent Gateway",
          "name": gateway.name,
          "action": "REUSE" if gateway.exists else "CREATE",
      },
      {
          "resource": "Base Allow Policy",
          "name": defaults.ALLOW_POLICY,
          "action": allow_action,
      },
      {
          "resource": "SGP Engine",
          "name": f"semanticGovernancePolicyEngine ({eng_state})",
          "action": eng_action,
      },
      {
          "resource": "VPC Network",
          "name": cfg.network,
          "action": net_action,
      },
      {
          "resource": "Agent Subnet",
          "name": f"{cfg.subnet} ({sub_cidr})",
          "action": sub_action,
      },
      {
          "resource": "Proxy Subnet",
          "name": f"{cfg.proxy_subnet} ({prx_cidr})",
          "action": prx_action,
      },
      {
          "resource": "Network Attachment",
          "name": cfg.nw_attachment,
          "action": nwa_action,
      },
      {
          "resource": "PSC Static IP",
          "name": (
              f"{cfg.psc_ip_name} ({psc_ip_val})"
              if psc_ip_val
              else cfg.psc_ip_name
          ),
          "action": ip_action,
      },
      {
          "resource": "PSC Forwarding Rule",
          "name": cfg.psc_endpoint,
          "action": fr_action,
      },
      {
          "resource": "Private DNS Zone",
          "name": f"{zone_name} ({dns_domain})",
          "action": zone_action,
      },
      {
          "resource": "Service Hostname",
          "name": dns_host.rstrip("."),
          "action": "CONFIGURE",
      },
      {
          "resource": "AuthZ Extension",
          "name": cfg.authz_ext,
          "action": ext_action,
      },
      {
          "resource": "SGP AuthZ Policy",
          "name": cfg.authz_policy,
          "action": pol_action,
      },
  ]

  return {
      "project": ctx.project,
      "region": ctx.region,
      "apis_to_enable": apis_to_enable,
      "resources": resources,
      "warnings": [gateway.warning] if gateway.warning else [],
  }


def render_setup_plan(plan: dict[str, Any]) -> None:
  """Prints a formatted human-readable SGP setup execution plan."""
  apis_to_enable = plan.get("apis_to_enable") or []
  details = (
      [
          f"  APIs to enable ({len(apis_to_enable)}):",
          *(f"    - {api}" for api in apis_to_enable),
      ]
      if apis_to_enable
      else []
  )
  plan_mod.print_plan("SGP Setup Execution Plan", plan, details=details)
  for warning in plan.get("warnings", []):
    print(f"\n  ⚠️  {warning}")


def _add_setup_args(parser: argparse.ArgumentParser) -> None:
  """Registers CLI flags for `agents-cli sgp setup`."""
  ctx_mod.add_common_args(parser)
  ctx_mod.add_gateway_name_arg(
      parser,
      "Agent Gateway to use, created if it doesn't exist. If omitted, setup"
      " adopts the region's only egress (AGENT_TO_ANYWHERE) gateway, or the"
      " one the region's reasoning engines are bound to, or creates"
      f" '{defaults.GATEWAY}' if there is none.",
  )
  ctx_mod.add_confirmation_args(parser)
  parser.add_argument(
      "--plan",
      dest="plan",
      action="store_true",
      default=False,
      help=(
          "Inspect live state, display the resolved resource plan, and exit "
          "without making changes."
      ),
  )
  parser.add_argument(
      "--network",
      default=defaults.NETWORK,
      help=f"VPC network name (default: {defaults.NETWORK}).",
  )
  parser.add_argument(
      "--subnet",
      default=defaults.SUBNET,
      help=f"Agent subnetwork name (default: {defaults.SUBNET}).",
  )
  parser.add_argument(
      "--proxy-subnet",
      default=defaults.PROXY_SUBNET,
      help=(
          "Regional managed proxy subnetwork name "
          f"(default: {defaults.PROXY_SUBNET})."
      ),
  )
  parser.add_argument(
      "--subnet-cidr",
      default="",
      help=(
          "Explicit IPv4 CIDR override for the agent subnet (e.g."
          " 10.11.12.0/24)."
      ),
  )
  parser.add_argument(
      "--proxy-subnet-cidr",
      default="",
      help=(
          "Explicit IPv4 CIDR override for the regional managed proxy subnet "
          "(e.g. 10.11.13.0/24)."
      ),
  )
  parser.add_argument(
      "--dns-zone",
      default=defaults.DNS_ZONE,
      help=f"Private Cloud DNS zone base name (default: {defaults.DNS_ZONE}).",
  )
  parser.add_argument(
      "--nw-attachment",
      default=defaults.NW_ATTACHMENT,
      help=f"PSC network attachment name (default: {defaults.NW_ATTACHMENT}).",
  )
  parser.add_argument(
      "--psc-ip-name",
      default=defaults.PSC_IP,
      help=f"Reserved internal static IP name (default: {defaults.PSC_IP}).",
  )
  parser.add_argument(
      "--psc-endpoint",
      default=defaults.PSC_ENDPOINT,
      help=(
          "PSC forwarding rule endpoint name (default:"
          f" {defaults.PSC_ENDPOINT})."
      ),
  )
  parser.add_argument(
      "--authz-ext",
      default=defaults.AUTHZ_EXTENSION,
      help=f"AuthZ extension name (default: {defaults.AUTHZ_EXTENSION}).",
  )
  parser.add_argument(
      "--authz-policy",
      default=defaults.AUTHZ_POLICY,
      help=f"SGP AuthZ policy name (default: {defaults.AUTHZ_POLICY}).",
  )
  parser.add_argument(
      "--recreate-authz",
      action="store_true",
      default=False,
      help=(
          "Force ordered deletion and recreation of the SGP AuthZ policy and "
          "extension to clear stale Envoy ext-proc bindings."
      ),
  )
  parser.add_argument(
      "--skip-assess",
      action="store_true",
      default=False,
      help="Skip running the post-setup `assess` verification pass.",
  )


def register(subparsers: argparse._SubParsersAction) -> None:
  """Registers the `setup` namespace on the root parser."""
  parser = subparsers.add_parser(
      "setup",
      help=_HELP,
      description=__doc__,
      formatter_class=argparse.RawDescriptionHelpFormatter,
  )
  _add_setup_args(parser)
  parser.set_defaults(func=run)


def _report_setup_error(ctx: ctx_mod.Context, e: SetupError) -> int:
  return ctx_mod.print_error(ctx.as_json, str(e))


def _show_setup_plan(ctx: ctx_mod.Context, plan: dict[str, Any]) -> None:
  if ctx.as_json:
    ctx_mod.print_status("PLAN", plan=plan)
  else:
    render_setup_plan(plan)


def _confirm_setup_plan(ctx: ctx_mod.Context, plan: dict[str, Any]) -> bool:
  """Shows the plan and asks to apply it; under --json, refuses instead."""
  if not ctx.as_json:
    render_setup_plan(plan)
  return ctx_mod.confirm_significant(
      "applying the setup plan",
      "agents-cli sgp setup",
      as_json=ctx.as_json,
      plan=plan,
  )


def run(args: argparse.Namespace) -> int:
  """Executes the Day-0/Day-1 SGP provisioning workflow.

  Args:
    args: Parsed command-line arguments.

  Returns:
    Exit code (0 on success, non-zero on failure).
  """
  ctx = ctx_mod.context_from_args(args)
  cfg = SetupConfig(
      gateway_name=ctx.gateway_name or defaults.GATEWAY,
      network=args.network,
      subnet=args.subnet,
      proxy_subnet=args.proxy_subnet,
      subnet_cidr=args.subnet_cidr or "",
      proxy_subnet_cidr=args.proxy_subnet_cidr or "",
      dns_zone=args.dns_zone,
      nw_attachment=args.nw_attachment,
      psc_ip_name=args.psc_ip_name,
      psc_endpoint=args.psc_endpoint,
      authz_ext=args.authz_ext,
      authz_policy=args.authz_policy,
      recreate_authz=args.recreate_authz,
      skip_assess=args.skip_assess,
  )

  plan_mode = args.plan
  yes_flag = args.yes

  if plan_mode or not yes_flag:
    try:
      plan = compute_setup_plan(ctx, cfg)
    except SetupError as e:
      return _report_setup_error(ctx, e)
    if plan_mode:
      _show_setup_plan(ctx, plan)
      return 0
    if not _confirm_setup_plan(ctx, plan):
      return 1

  try:
    _log_step(ctx, 1, "Checking project prerequisites")
    project_number = check_prerequisites(ctx)

    _log_step(ctx, 2, "Enabling APIs and materializing service identities")
    enable_apis_and_identities(ctx)

    _log_step(ctx, 3, "Configuring GCP IAM bindings (check-then-grant)")
    pre_gateway_grants, agw_grants = _split_setup_grants(project_number)
    configure_iam(ctx, project_number, wanted=pre_gateway_grants)

    _log_step(ctx, 4, "Ensuring Agent Gateway and base allow policy")
    active_gw = ensure_agent_gateway_and_allow_policy(ctx, cfg)
    configure_iam(
        ctx,
        project_number,
        wanted=agw_grants,
        label="Agent Gateway Service Agent IAM",
    )

    _log_step(ctx, 5, "Ensuring SGP Engine is ACTIVE")
    psc_attachment, engine_reprovisioned = ensure_sgp_engine(ctx)

    _log_step(
        ctx,
        6,
        "Ensuring VPC, subnets, firewall, private DNS, and PSC forwarding rule",
    )
    psc_ip, psc_recreated = ensure_networking_dns_psc(ctx, psc_attachment, cfg)

    _log_step(
        ctx,
        7,
        "Wiring Agent Gateway egress/DNS/registry and SGP AuthZ extension &"
        " policy",
    )
    refresh_authz = cfg.recreate_authz or engine_reprovisioned or psc_recreated
    wire_gateway_and_authz(ctx, active_gw, cfg, refresh_authz=refresh_authz)

    infra_ok = True
    rep = None
    if not cfg.skip_assess:
      _log_step(ctx, 8, "Verifying provisioned topology with `sgp assess`")
      infra_ok, rep = verify_with_assess(ctx)
  except SetupError as e:
    return _report_setup_error(ctx, e)

  summary: dict[str, Any] = {
      "project": ctx.project,
      "project_number": project_number,
      "region": ctx.region,
      "agent_gateway": f"{_location_path(ctx)}/agentGateways/{active_gw}",
      "sgp_engine_psc_attachment": psc_attachment,
      "psc_ip": psc_ip,
      "dns_hostname": _regional_dns_config(ctx, cfg)[2].rstrip("."),
      "authz_extension": cfg.authz_ext,
      "authz_policy": cfg.authz_policy,
      "infrastructure_verified": infra_ok,
  }
  if rep is not None:
    summary["assessment"] = rep.to_dict()

  if ctx.as_json:
    # FAIL is a finished setup whose verification found problems; ERROR is
    # a setup that stopped.
    ctx_mod.print_status("OK" if infra_ok else "FAIL", **summary)
    return 0 if infra_ok else 1

  if rep is not None:
    print("")
    runner.emit(ctx, rep)

  plan_mod.print_framed(
      "SGP Infrastructure Setup Complete",
      [
          [
              f"  Project        : {ctx.project} (#{project_number})",
              f"  Region         : {ctx.region}",
              f"  Agent Gateway  : {summary['agent_gateway']}",
              f"  SGP PSC IP     : {psc_ip} ({summary['dns_hostname']})",
              f"  AuthZ Extension: {cfg.authz_ext} (failOpen=false)",
              f"  AuthZ Policy   : {cfg.authz_policy}",
          ],
          [
              "  Next Steps:",
              (
                  "  1. Deploy or attach an agent with agent_gateway_config"
                  " pointing"
              ),
              f"     to: {summary['agent_gateway']}",
              "  2. Create SGP governance policies using:",
              (
                  f"     agents-cli sgp policy create --project={ctx.project}"
                  f" --region={ctx.region} ..."
              ),
          ],
      ],
  )
  print("")

  return 0 if infra_ok else 1
