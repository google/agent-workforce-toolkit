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

"""Discovers the live SGP / Agent Gateway topology from a project+region.

Discovery is split in two:

  * Project-level (singletons): enabled APIs, the SGP Engine, governance
    policies, Agent Registry agents, reasoning engines, and the quickstart
    metrics dashboard.
  * Per-gateway: for EACH Agent Gateway in the region, follow its references --
    egress network attachment -> subnet -> VPC -> firewalls/PSC/DNS -- plus the
    authz policies targeting it and the Agent Registry it is bound to.

The checks then assert these pieces are mutually consistent, independent of
whatever names a particular setup script chose.
"""

from __future__ import annotations

import dataclasses
from typing import Any
import urllib.parse

from . import context as ctx_mod
from . import dashboard as dashboard_mod
from . import endpoints
from . import gcp
from . import util

_COMPUTE = "https://compute.googleapis.com/compute/v1"
NETSERVICES_V1 = "https://networkservices.googleapis.com/v1"
_NETSECURITY_V1 = "https://networksecurity.googleapis.com/v1"
_DNS = "https://dns.googleapis.com/dns/v1"
_AGENTREGISTRY = "https://agentregistry.googleapis.com"

# Engine-backed registry agents carry an agentId like
# 'urn:agent:...:reasoningEngines:12345'; global agents (e.g. Workspace) do not.
_RE_MARKER = "reasoningEngines:"
# Separates the fields of an agentId URN.
_URN_SEPARATOR = ":"
# The governedAccessPath of an egress Agent Gateway, the kind SGP governs.
EGRESS_ACCESS_PATH = "AGENT_TO_ANYWHERE"


def engine_id_from_agent(agent: dict[str, Any]) -> str | None:
  """Returns the reasoningEngine ID behind a registry agent, if any.

  The ID is the URN field that follows `reasoningEngines:`. For example:

    urn:agent:projects-123:projects:123:locations:us-central1:aiplatform:
        reasoningEngines:4567890123   (one string, wrapped here)
      -> "4567890123"
    urn:agent:googleapis.com:locations:global:workspaceagent:workspaceagent--a2a
      -> None (not engine-backed)

  Args:
    agent: An Agent Registry agent resource.

  Returns:
    The reasoning engine ID, or None if the agent is not engine-backed.
  """
  agent_id = agent.get("agentId", "") or ""
  if _RE_MARKER not in agent_id:
    return None
  return agent_id.split(_RE_MARKER)[-1].split(_URN_SEPARATOR)[0]


def engine_id_from_identity(identity: str | None) -> str | None:
  """Returns the reasoning engine id at the end of a verdict's agentIdentity."""
  if not identity or "/reasoningEngines/" not in identity:
    return None
  return identity.rsplit("/", 1)[-1]


def agent_name(identity: str, engine_names: dict[str, str]) -> str:
  """Names the agent behind an agentIdentity, or returns the identity."""
  return engine_names.get(engine_id_from_identity(identity) or "") or identity


def display_names_by_basename(entries: list[dict[str, Any]]) -> dict[str, str]:
  """Maps each resource's last name segment to its displayName."""
  out = {}
  for entry in entries:
    key = gcp.basename(entry.get("name"))
    if key:
      out[key] = entry.get("displayName") or key
  return out


def gateway_ref_from_engine(engine: dict[str, Any]) -> str | None:
  """Returns the Agent Gateway a reasoning engine egresses through, if any.

  This is the binding `agents-cli deploy --agent-gateway-egress` sets. An engine
  without it cannot be governed by SGP at all, which is a materially different
  state from "governed by zero policies".

  Args:
    engine: A reasoningEngine resource.

  Returns:
    The full agentGateway resource name, or None if unbound.
  """
  return util.dig(
      engine,
      "spec",
      "deploymentSpec",
      "agentGatewayConfig",
      "agentToAnywhereConfig",
      "agentGateway",
  )


def is_egress_gateway(gateway: dict[str, Any]) -> bool:
  """Returns whether `gateway` is an egress (AGENT_TO_ANYWHERE) gateway."""
  return (
      util.dig(gateway, "googleManaged", "governedAccessPath")
      == EGRESS_ACCESS_PATH
  )


def find_egress_gateway(
    gateways: list[dict[str, Any]],
) -> dict[str, Any] | None:
  """Returns the first egress (AGENT_TO_ANYWHERE) gateway, or None."""
  return next((gw for gw in gateways if is_egress_gateway(gw)), None)


def uses_google_managed_binding(engine: dict[str, Any] | None) -> bool:
  """Returns whether an SGP Engine uses Google-managed gateway binding."""
  if not isinstance(engine, dict) or engine.get("state") == "INACTIVE":
    return False
  configs = engine.get("gatewayConfigs")
  return isinstance(configs, dict) and bool(configs)


@dataclasses.dataclass
class RegionTopology:
  """A snapshot of the gateway-independent SGP resources in one project+region.

  `discover_project()` builds this by querying the enabled APIs
  (`enabled_services` is project-wide), the SGP Engine, governance policies,
  Agent Registry agents, and reasoning engines; `discover_dashboard()` adds the
  quickstart metrics dashboard for assess. Checks receive it read-only:
  project-scoped checks get it alone, and gateway-scoped checks get it
  alongside one `GatewayTopology` per Agent Gateway in the region.

  Fields hold the raw REST resources plus a few values extracted from them
  (e.g. `engine_state`), so checks don't re-fetch or re-parse. Each list field
  holds either the complete list or, if any page couldn't be read, its empty
  default with the field's name added to `unreadable` and the HTTP error
  recorded in `notes`. Checks consult `unreadable` so they can SKIP rather
  than report an unreadable list as "none exist". A 404 is treated as "none
  exist" and isn't noted, except for a missing SGP Engine. `assess` prints
  `notes` as "Discovery notes" rather than as failures.

  The region's Agent Gateways are listed separately, by `resolve_gateways`;
  when that list can't be read, `runner.discover_all` adds "agent_gateways" to
  `unreadable`.
  """

  enabled_services: set[str] = dataclasses.field(default_factory=set)

  # SGP Engine + its governance policies.
  engine: dict[str, Any] | None = None
  engine_state: str | None = None
  engine_psc_attachment: str | None = None
  engine_endpoint: str | None = None
  sgp_policies: list[dict[str, Any]] = dataclasses.field(default_factory=list)

  # Agent Registry agents and their backing reasoning engines.
  agents: list[dict[str, Any]] = dataclasses.field(default_factory=list)
  reasoning_engines: list[dict[str, Any]] = dataclasses.field(
      default_factory=list
  )
  # The Agent Registry the assessor itself queries agents from.
  registry_ref: str | None = None
  # The region's quickstart metrics dashboard, or None if it doesn't exist.
  # "dashboard" in `unreadable` (and `disabled`) when it couldn't be read.
  dashboard: dict[str, Any] | None = None
  # The project number and IAM policy, for assess's IAM check. "iam_policy" in
  # `unreadable` when either couldn't be read.
  project_number: str | None = None
  iam_policy: dict[str, Any] | None = None

  # Names of the list fields above, or "agent_gateways", that couldn't be read
  # completely.
  unreadable: set[str] = dataclasses.field(default_factory=set)
  # The subset of `unreadable` whose API is disabled (HTTP 403
  # SERVICE_DISABLED), so none of those resources can exist.
  disabled: set[str] = dataclasses.field(default_factory=set)
  notes: list[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class GatewayTopology:
  """Everything discovered for a single Agent Gateway.

  List fields follow the same rule as in `RegionTopology`: complete, or empty
  with the field's name in `unreadable` and the cause in `notes`. `psc_ip` and
  `psc_target` are derived from `psc_rules`, so they are None when it is
  unreadable. `a_records` is unreadable whenever `private_zones` is. A
  `network_attachment` or `subnet` that can't be read (other than a 404) is
  also recorded in `unreadable`. `disabled` is the subset of `unreadable` whose
  API is disabled, as in `RegionTopology`.
  """

  gateway: dict[str, Any] | None = None
  gateway_name: str | None = None
  gateway_path: str | None = None
  governed_access_path: str | None = None
  egress_attachment_ref: str | None = None
  dns_peering: dict[str, Any] | None = None
  registries: list[str] = dataclasses.field(default_factory=list)

  # Network attachment -> subnet -> VPC.
  network_attachment: dict[str, Any] | None = None
  na_connection_preference: str | None = None
  na_region: str | None = None
  subnet: dict[str, Any] | None = None
  subnet_region: str | None = None
  subnet_range: str | None = None
  vpc_name: str | None = None
  proxy_subnets: list[dict[str, Any]] = dataclasses.field(default_factory=list)

  # Firewalls on the VPC.
  firewalls: list[dict[str, Any]] = dataclasses.field(default_factory=list)

  # PSC endpoint + reserved addresses.
  psc_rules: list[dict[str, Any]] = dataclasses.field(default_factory=list)
  psc_ip: str | None = None
  psc_target: str | None = None
  addresses: list[dict[str, Any]] = dataclasses.field(default_factory=list)

  # Private DNS.
  private_zones: list[dict[str, Any]] = dataclasses.field(default_factory=list)
  a_records: list[dict[str, Any]] = dataclasses.field(default_factory=list)

  # AuthZ.
  authz_extensions: list[dict[str, Any]] = dataclasses.field(
      default_factory=list
  )
  authz_policies: list[dict[str, Any]] = dataclasses.field(default_factory=list)

  unreadable: set[str] = dataclasses.field(default_factory=set)
  disabled: set[str] = dataclasses.field(default_factory=set)
  notes: list[str] = dataclasses.field(default_factory=list)

  @property
  def label(self) -> str:
    """A short label for report section headers."""
    return self.gateway_name or "gateway"


# ---------------------------------------------------------------------------
# Project-level discovery
# ---------------------------------------------------------------------------


# Bounds pagination so a misbehaving API can't loop forever.
_MAX_PAGES = 50


@dataclasses.dataclass(frozen=True)
class Listing:
  """The result of reading every page of a list.

  `items` is every item; or [] if the list returned 404 (none exist); or None
  if a page failed or there were more than `_MAX_PAGES` pages. When `items`
  is None, `note` says why, and `service_disabled` is set if the API is
  disabled (so none of its resources can exist).
  """

  items: list[dict[str, Any]] | None
  note: str | None = None
  service_disabled: bool = False


def list_pages(
    ctx: ctx_mod.Context,
    url: str,
    items_key: str,
    what: str,
    user_project: bool,
) -> Listing:
  """Reads every page of a list.

  Never returns a partial list: callers treat these lists as complete, so
  missing pages would read as resources that don't exist.

  Args:
    ctx: The run context.
    url: The list endpoint, optionally with a query.
    items_key: The response field that holds each page's items.
    what: A plural noun for the note, e.g. "reasoning engines".
    user_project: Whether to send the x-goog-user-project billing header.

  Returns:
    The listing.
  """
  resp = ctx.client.get(url, user_project=user_project)
  if resp.status == 404:
    return Listing([])
  return _read_remaining_pages(ctx, url, resp, items_key, what, user_project)


def _read_remaining_pages(
    ctx: ctx_mod.Context,
    url: str,
    first: gcp.Response,
    items_key: str,
    what: str,
    user_project: bool,
) -> Listing:
  """Collects `first` and the pages after it; see `list_pages`."""
  items: list[dict[str, Any]] = []
  resp = first
  for page in range(1, _MAX_PAGES + 1):
    if not resp.ok:
      return _failed_listing(ctx, resp, what)
    data = resp.data or {}
    items.extend(data.get(items_key) or [])
    token = data.get("nextPageToken")
    if not token:
      return Listing(items)
    if page == _MAX_PAGES:
      break
    separator = "&" if "?" in url else "?"
    page_url = f"{url}{separator}pageToken={urllib.parse.quote(token, safe='')}"
    resp = ctx.client.get(page_url, user_project=user_project)
  return Listing(
      None,
      f"Could not list {what}: exceeded safety limit of {_MAX_PAGES} pages."
      " Results were omitted to avoid treating an incomplete list as complete.",
  )


def _failed_listing(
    ctx: ctx_mod.Context, resp: gcp.Response, what: str
) -> Listing:
  note = gcp.format_http_error(
      resp, f"Could not list {what}", client=ctx.client
  )
  return Listing(None, note, gcp.is_service_disabled(resp))


def _record_read_failure(
    topo: RegionTopology | GatewayTopology,
    field: str,
    note: str | None,
    service_disabled: bool,
) -> None:
  topo.unreadable.add(field)
  if note:
    topo.notes.append(note)
  if service_disabled:
    topo.disabled.add(field)


def _record_read_failure_unless_404(
    topo: RegionTopology | GatewayTopology,
    field: str,
    resp: gcp.Response,
    note: str,
) -> None:
  """Records a failed single-resource GET; a 404 is only noted."""
  if resp.status == 404:
    topo.notes.append(note)
    return
  _record_read_failure(topo, field, note, gcp.is_service_disabled(resp))


def _list_field(
    ctx: ctx_mod.Context,
    topo: RegionTopology | GatewayTopology,
    field: str,
    url: str,
    items_key: str,
    what: str,
    user_project: bool = True,
) -> list[dict[str, Any]] | None:
  """Lists the items for one topology field, or marks the field unreadable.

  Args:
    ctx: The run context.
    topo: The topology whose `unreadable` and `notes` record a failure.
    field: The field's name, as recorded in `unreadable`.
    url: The list endpoint.
    items_key: The response field that holds each page's items.
    what: A plural noun for the note, e.g. "reasoning engines".
    user_project: Whether to send the x-goog-user-project billing header.

  Returns:
    Every item (see `list_pages`), or None if the list couldn't be read.
  """
  listing = list_pages(ctx, url, items_key, what, user_project)
  if listing.items is None:
    _record_read_failure(topo, field, listing.note, listing.service_disabled)
  return listing.items


def discover_project(ctx: ctx_mod.Context) -> RegionTopology:
  """Discovers gateway-independent, project+region-level SGP resources."""
  proj = RegionTopology()
  proj.registry_ref = (
      f"//agentregistry.googleapis.com/projects/{ctx.project}"
      f"/locations/{ctx.region}"
  )
  _discover_enabled_services(ctx, proj)
  _discover_engine(ctx, proj)
  _discover_sgp_policies(ctx, proj)
  _discover_agents(ctx, proj)
  _discover_reasoning_engines(ctx, proj)
  return proj


def _discover_enabled_services(
    ctx: ctx_mod.Context, proj: RegionTopology
) -> None:
  """Populates the set of enabled service names via Service Usage REST API."""
  url = (
      f"https://serviceusage.googleapis.com/v1/projects/{ctx.project}/services"
      "?filter=state:ENABLED&pageSize=200"
  )
  services = _list_field(
      ctx, proj, "enabled_services", url, "services", "enabled services"
  )
  if services is None:
    return
  for svc_obj in services:
    cfg_name = util.dig(svc_obj, "config", "name")
    if cfg_name:
      proj.enabled_services.add(cfg_name)
    elif svc_obj.get("name"):
      proj.enabled_services.add(str(svc_obj["name"]).rsplit("/", 1)[-1])


def discover_dashboard(ctx: ctx_mod.Context, proj: RegionTopology) -> None:
  """Reads the region's quickstart metrics dashboard into `proj`.

  Only assess needs it, so discover_project doesn't call it; other commands
  that use discover_project shouldn't make the request or report its failure.
  """
  lookup = dashboard_mod.get(ctx.client, ctx.project, ctx.region)
  if lookup.error:
    _record_read_failure(
        proj, "dashboard", lookup.error, lookup.service_disabled
    )
    return
  proj.dashboard = lookup.dashboard


_RESOURCE_MANAGER_V1 = "https://cloudresourcemanager.googleapis.com/v1"


def discover_iam(ctx: ctx_mod.Context, proj: RegionTopology) -> None:
  """Reads the project number and IAM policy into `proj`.

  Only assess needs them, so discover_project doesn't call this.
  """
  project_url = f"{_RESOURCE_MANAGER_V1}/projects/{ctx.project}"
  resp = ctx.client.get(project_url, user_project=True)
  number = (resp.data or {}).get("projectNumber") if resp.ok else None
  if not number:
    note = gcp.format_http_error(
        resp, f"Could not read project '{ctx.project}'", client=ctx.client
    )
    _record_read_failure(
        proj, "iam_policy", note, gcp.is_service_disabled(resp)
    )
    return
  resp = ctx.client.post(
      f"{project_url}:getIamPolicy",
      {"options": {"requestedPolicyVersion": 3}},
      user_project=True,
  )
  if not resp.ok or resp.data is None:
    note = gcp.format_http_error(
        resp,
        f"Could not read the IAM policy of project '{ctx.project}' (needs"
        " resourcemanager.projects.getIamPolicy, for example in"
        " roles/iam.securityReviewer)",
        client=ctx.client,
    )
    _record_read_failure(
        proj, "iam_policy", note, gcp.is_service_disabled(resp)
    )
    return
  proj.project_number = str(number)
  proj.iam_policy = resp.data


def sgp_aiplatform_base_url(ctx: ctx_mod.Context) -> str:
  """Returns the base URL for the SGP Engine and semanticGovernancePolicies."""
  return endpoints.aiplatform_base_url(ctx.region)


def _discover_engine(ctx: ctx_mod.Context, proj: RegionTopology) -> None:
  """Reads the SGP Engine resource (state + pscServiceAttachment)."""
  base = sgp_aiplatform_base_url(ctx)
  url = (
      f"{base}/v1/projects/{ctx.project}/locations/{ctx.region}"
      "/semanticGovernancePolicyEngine"
  )
  resp = ctx.client.get(url, user_project=True)
  if resp.ok and resp.data:
    proj.engine = resp.data
    proj.engine_state = resp.data.get("state")
    proj.engine_psc_attachment = resp.data.get("pscServiceAttachment")
    proj.engine_endpoint = base
    return
  if resp.status == 404:
    proj.notes.append(f"SGP Engine not found at {base} (HTTP 404).")
  else:
    proj.unreadable.add("engine")
    proj.notes.append(
        gcp.format_http_error(
            resp, f"Could not read SGP Engine at {base}", client=ctx.client
        )
    )


def _sgp_policies_url(ctx: ctx_mod.Context) -> str:
  return (
      f"{sgp_aiplatform_base_url(ctx)}/v1/projects/{ctx.project}"
      f"/locations/{ctx.region}/semanticGovernancePolicies"
  )


def list_sgp_policy_pages(ctx: ctx_mod.Context) -> Listing:
  """Reads every page of the region's SGP policies; never a partial list."""
  return list_pages(
      ctx,
      _sgp_policies_url(ctx),
      "semanticGovernancePolicies",
      "SGP governance policies",
      True,
  )


def _discover_sgp_policies(ctx: ctx_mod.Context, proj: RegionTopology) -> None:
  """Lists semanticGovernancePolicies from the SGP aiplatform endpoint."""
  policies = _list_field(
      ctx,
      proj,
      "sgp_policies",
      _sgp_policies_url(ctx),
      "semanticGovernancePolicies",
      "SGP policies",
  )
  if policies is not None:
    proj.sgp_policies = policies


def _discover_agents(ctx: ctx_mod.Context, proj: RegionTopology) -> None:
  """Lists agents registered in the Agent Registry for this project/region."""
  agents = _list_field(
      ctx, proj, "agents", registry_url(ctx, "agents"), "agents", "agents"
  )
  if agents is not None:
    proj.agents = agents


@dataclasses.dataclass
class McpParam:
  """One input parameter of an MCP tool, from its JSON Schema."""

  name: str
  type: str | None = None
  required: bool = False
  description: str | None = None

  def summary(self) -> str:
    parts = self.name
    if self.type:
      parts += f": {self.type}"
    return parts + (" (required)" if self.required else "")

  def detail(self) -> str:
    """Returns `name (type, required): description`, omitting what is unset."""
    attrs = [a for a in (self.type, "required" if self.required else "") if a]
    line = f"{self.name} ({', '.join(attrs)})" if attrs else self.name
    return f"{line}: {self.description}" if self.description else line


@dataclasses.dataclass
class McpTool:
  """One tool exposed by an MCP server."""

  name: str
  description: str | None = None
  params: list[McpParam] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class McpServer:
  """An MCP server in the Agent Registry, joined across its two views."""

  display_name: str
  # The `mcpServers/{uuid}` resource name, which is what a policy references.
  resource: str
  description: str | None = None
  url: str | None = None
  tools: list[McpTool] = dataclasses.field(default_factory=list)
  service_id: str | None = None

  @property
  def tool_names(self) -> list[str]:
    return [t.name for t in self.tools]


def registry_base_url() -> str:
  """Returns the base endpoint for Agent Registry v1alpha."""
  return f"{_AGENTREGISTRY}/v1alpha"


def registry_url(ctx: ctx_mod.Context, collection: str) -> str:
  """Returns the URL for a regional Agent Registry collection."""
  return (
      f"{registry_base_url()}/projects/{ctx.project}/locations/"
      f"{ctx.region}/{collection}"
  )


def list_sgp_policies(
    ctx: ctx_mod.Context,
) -> tuple[list[dict[str, Any]] | None, str | None]:
  """Lists semanticGovernancePolicies from the SGP aiplatform endpoint."""
  proj = RegionTopology()
  _discover_sgp_policies(ctx, proj)
  if "sgp_policies" in proj.unreadable:
    return None, "; ".join(proj.notes)
  return proj.sgp_policies, None


def list_agents(
    ctx: ctx_mod.Context,
) -> tuple[list[dict[str, Any]] | None, str | None]:
  """Lists agents registered in Agent Registry for this project/region."""
  proj = RegionTopology()
  _discover_agents(ctx, proj)
  if "agents" in proj.unreadable:
    return None, "; ".join(proj.notes)
  return proj.agents, None


def list_mcp_servers(
    ctx: ctx_mod.Context,
) -> tuple[list[McpServer], str | None]:
  """Lists MCP servers with both their policy resource name and their tools.

  The Agent Registry exposes MCP servers through two views, each carrying only
  half of what a policy needs, so this joins them on displayName:

    * `mcpServers/` -- the `mcpServers/{uuid}` resource name a policy must
      reference, but no tool list.
    * `services/`   -- the `mcpServerSpec.content.tools` list, under a
      human-named `services/{name}` id that the policy API rejects.

  Args:
    ctx: The project/region to query.

  Returns:
    The MCP servers found, and an error note when either view couldn't be
    read. On error the list is empty: a server shown without its tools would
    read as a server that has none.
  """
  listing = list_pages(
      ctx, registry_url(ctx, "mcpServers"), "mcpServers", "MCP servers", True
  )
  if listing.items is None:
    return [], listing.note
  entries = listing.items
  tools_by_display, service_ids, note = _mcp_tools_by_display_name(ctx)
  if tools_by_display is None:
    return [], note

  servers = []
  for entry in entries:
    display = entry.get("displayName") or gcp.basename(entry.get("name")) or "?"
    interfaces = entry.get("interfaces") or [{}]
    svc_id = (service_ids or {}).get(display)
    servers.append(
        McpServer(
            display_name=display,
            resource=entry.get("name") or "",
            description=entry.get("description"),
            url=interfaces[0].get("url"),
            tools=tools_by_display.get(display, []),
            service_id=svc_id,
        )
    )
  return sorted(servers, key=lambda s: s.display_name), None


def list_registry_services(
    ctx: ctx_mod.Context,
) -> tuple[list[dict[str, Any]] | None, str | None]:
  """Lists every Agent Registry service, MCP or not.

  Args:
    ctx: The project/region to query.

  Returns:
    (services, None), or (None, note) if the list couldn't be read.
  """
  return list_registry_collection(ctx, "services")


def list_registry_collection(
    ctx: ctx_mod.Context, collection: str
) -> tuple[list[dict[str, Any]] | None, str | None]:
  """Lists one Agent Registry collection, such as `endpoints` or `bindings`.

  Args:
    ctx: The project/region to query.
    collection: The collection name, which is also the response's items key.

  Returns:
    (items, None), or (None, note) if the list couldn't be read.
  """
  listing = list_pages(
      ctx,
      registry_url(ctx, collection),
      collection,
      f"Agent Registry {collection}",
      True,
  )
  return listing.items, listing.note


def _mcp_tools_by_display_name(
    ctx: ctx_mod.Context,
) -> tuple[dict[str, list[McpTool]] | None, dict[str, str] | None, str | None]:
  """Reads tools and service IDs from the `services` view, keyed by displayName.

  Args:
    ctx: The project/region to query.

  Returns:
    (tools by display name, service IDs by display name, None), or
    (None, None, note) if the view couldn't be read.
  """
  services, note = list_registry_services(ctx)
  if services is None:
    return None, None, note
  out: dict[str, list[McpTool]] = {}
  service_ids: dict[str, str] = {}
  for svc in services:
    spec = svc.get("mcpServerSpec")
    if not spec:
      continue
    svc_id = gcp.basename(svc.get("name")) or ""
    display = svc.get("displayName") or svc_id
    if not display:
      continue
    service_ids[display] = svc_id
    out[display] = [
        _parse_tool(t)
        for t in (spec.get("content") or {}).get("tools", []) or []
        if t.get("name")
    ]
  return out, service_ids, None


def _parse_tool(raw: dict[str, Any]) -> McpTool:
  """Builds an McpTool from a registry tool entry and its input schema.

  The parameters matter as much as the name: a constraint like "refunds above
  $250" is only groundable if the tool actually takes an amount, and that is
  only visible in the JSON Schema.

  Args:
    raw: One entry from `mcpServerSpec.content.tools`.

  Returns:
    The tool, with required parameters sorted ahead of optional ones.
  """
  schema = raw.get("inputSchema") or {}
  required = set(schema.get("required") or [])
  params = [
      McpParam(
          name=key,
          type=spec.get("type"),
          required=key in required,
          description=spec.get("description"),
      )
      for key, spec in (schema.get("properties") or {}).items()
  ]
  return McpTool(
      name=raw.get("name") or "?",
      description=raw.get("description"),
      params=sorted(params, key=lambda p: (not p.required, p.name)),
  )


def _reasoning_engines_url(ctx: ctx_mod.Context) -> str:
  base = f"https://{ctx.region}-aiplatform.googleapis.com"
  return (
      f"{base}/v1/projects/{ctx.project}/locations/{ctx.region}"
      "/reasoningEngines"
  )


def list_reasoning_engines(ctx: ctx_mod.Context) -> Listing:
  """Lists every reasoning engine in the region."""
  return list_pages(
      ctx,
      _reasoning_engines_url(ctx),
      "reasoningEngines",
      "reasoning engines",
      True,
  )


def _discover_reasoning_engines(
    ctx: ctx_mod.Context, proj: RegionTopology
) -> None:
  """Lists reasoning engines from the regional aiplatform endpoint."""
  engines = _list_field(
      ctx,
      proj,
      "reasoning_engines",
      _reasoning_engines_url(ctx),
      "reasoningEngines",
      "reasoning engines",
  )
  if engines is not None:
    proj.reasoning_engines = engines


# ---------------------------------------------------------------------------
# Gateway enumeration + per-gateway discovery
# ---------------------------------------------------------------------------


def _gateways_url(ctx: ctx_mod.Context) -> str:
  return (
      f"{NETSERVICES_V1}/projects/{ctx.project}/locations/{ctx.region}"
      "/agentGateways"
  )


def list_agent_gateways(ctx: ctx_mod.Context) -> Listing:
  """Lists every Agent Gateway in the region."""
  return list_pages(
      ctx, _gateways_url(ctx), "agentGateways", "Agent Gateways", True
  )


def resolve_gateways(ctx: ctx_mod.Context) -> Listing:
  """Returns the gateways to assess.

  If --gateway-name is set, only that gateway is returned; otherwise every
  gateway in the region is enumerated and returned. `items` is None when they
  couldn't be read, as distinct from [] when there are none; `note` also
  explains an empty result.

  Args:
    ctx: The run context.

  Returns:
    The gateways, as a listing.
  """
  if ctx.gateway_name:
    resp = ctx.client.get(
        f"{_gateways_url(ctx)}/{ctx.gateway_name}", user_project=True
    )
    if resp.ok and resp.data:
      return Listing([resp.data])
    if resp.status == 404:
      return Listing(
          [], f"Agent Gateway '{ctx.gateway_name}' not found (HTTP 404)."
      )
    note = gcp.format_http_error(
        resp,
        f"Could not get Agent Gateway '{ctx.gateway_name}'",
        client=ctx.client,
    )
    return Listing(None, note, gcp.is_service_disabled(resp))

  # Only a non-2xx is a failure. A 2xx with an empty body means the call
  # succeeded and there simply are no gateways -- reporting that as "could not
  # list" sends people hunting for a permissions problem that isn't there.
  listing = list_agent_gateways(ctx)
  if listing.items is not None and not listing.items:
    return Listing([], "No Agent Gateways exist in this project/region.")
  return listing


def discover_gateway(
    ctx: ctx_mod.Context, gateway: dict[str, Any]
) -> GatewayTopology:
  """Discovers everything reachable from a single Agent Gateway."""
  gw = GatewayTopology(gateway=gateway)
  gw.gateway_path = gateway.get("name")
  gw.gateway_name = gcp.basename(gateway.get("name"))
  gw.governed_access_path = util.dig(
      gateway, "googleManaged", "governedAccessPath"
  )
  gw.egress_attachment_ref = util.dig(
      gateway, "networkConfig", "egress", "networkAttachment"
  )
  peering = util.dig(gateway, "networkConfig", "dnsPeeringConfig")
  gw.dns_peering = peering if isinstance(peering, dict) else None
  registries = gateway.get("registries")
  if isinstance(registries, list):
    gw.registries = registries

  _discover_network_attachment(ctx, gw)
  _discover_subnet_and_vpc(ctx, gw)
  _discover_proxy_subnets(ctx, gw)
  _discover_firewalls(ctx, gw)
  _discover_psc_and_addresses(ctx, gw)
  _discover_dns(ctx, gw)
  _discover_authz(ctx, gw)
  return gw


def _discover_network_attachment(
    ctx: ctx_mod.Context, gw: GatewayTopology
) -> None:
  """Follows the gateway's egress ref to the network attachment resource."""
  ref = gw.egress_attachment_ref
  if not ref:
    return
  url = ref if ref.startswith("http") else f"{_COMPUTE}/{ref.lstrip('/')}"
  resp = ctx.client.get(url)
  if not resp.ok or not resp.data:
    note = gcp.format_http_error(
        resp,
        f"Egress network attachment '{ref}' could not be read",
        client=ctx.client,
    )
    _record_read_failure_unless_404(gw, "network_attachment", resp, note)
    return
  gw.network_attachment = resp.data
  gw.na_connection_preference = resp.data.get("connectionPreference")
  gw.na_region = gcp.basename(resp.data.get("region"))


def _discover_subnet_and_vpc(ctx: ctx_mod.Context, gw: GatewayTopology) -> None:
  """Reads the attachment's subnet, then that subnet's VPC."""
  attachment = gw.network_attachment
  if not attachment:
    return
  subnets = attachment.get("subnetworks") or []
  if not subnets:
    gw.notes.append("Network attachment has no subnetworks.")
    return
  resp = ctx.client.get(subnets[0])
  if not resp.ok or not resp.data:
    note = gcp.format_http_error(
        resp, f"Subnet '{subnets[0]}' could not be read", client=ctx.client
    )
    _record_read_failure_unless_404(gw, "subnet", resp, note)
    return
  gw.subnet = resp.data
  gw.subnet_region = gcp.basename(resp.data.get("region"))
  gw.subnet_range = resp.data.get("ipCidrRange")
  gw.vpc_name = gcp.basename(resp.data.get("network"))


def _discover_proxy_subnets(ctx: ctx_mod.Context, gw: GatewayTopology) -> None:
  """Finds REGIONAL_MANAGED_PROXY subnets on the discovered VPC."""
  if not gw.vpc_name:
    return
  subnets = _list_field(
      ctx,
      gw,
      "proxy_subnets",
      f"{_COMPUTE}/projects/{ctx.project}/regions/{ctx.region}/subnetworks",
      "items",
      "subnetworks",
      user_project=False,
  )
  gw.proxy_subnets = [
      s
      for s in subnets or []
      if gcp.basename(s.get("network")) == gw.vpc_name
      and s.get("purpose") == "REGIONAL_MANAGED_PROXY"
  ]


def _discover_firewalls(ctx: ctx_mod.Context, gw: GatewayTopology) -> None:
  """Collects firewall rules attached to the discovered VPC."""
  if not gw.vpc_name:
    return
  rules = _list_field(
      ctx,
      gw,
      "firewalls",
      f"{_COMPUTE}/projects/{ctx.project}/global/firewalls",
      "items",
      "firewall rules",
      user_project=False,
  )
  gw.firewalls = [
      r for r in rules or [] if gcp.basename(r.get("network")) == gw.vpc_name
  ]


def _discover_psc_and_addresses(
    ctx: ctx_mod.Context, gw: GatewayTopology
) -> None:
  """Finds the PSC forwarding rule (to a service attachment) and its IP."""
  regional = f"{_COMPUTE}/projects/{ctx.project}/regions/{ctx.region}"
  rules = _list_field(
      ctx,
      gw,
      "psc_rules",
      f"{regional}/forwardingRules",
      "items",
      "forwarding rules",
      user_project=False,
  )
  gw.psc_rules = [
      r
      for r in rules or []
      if "/serviceAttachments/" in r.get("target", "")
      and (not gw.vpc_name or gcp.basename(r.get("network")) == gw.vpc_name)
  ]
  if gw.psc_rules:
    gw.psc_ip = gw.psc_rules[0].get("IPAddress")
    gw.psc_target = gw.psc_rules[0].get("target")

  addresses = _list_field(
      ctx,
      gw,
      "addresses",
      f"{regional}/addresses",
      "items",
      "reserved addresses",
      user_project=False,
  )
  gw.addresses = addresses or []


def _discover_dns(ctx: ctx_mod.Context, gw: GatewayTopology) -> None:
  """Finds private DNS zones on the VPC and collects their A records."""
  zones = _list_field(
      ctx,
      gw,
      "private_zones",
      f"{_DNS}/projects/{ctx.project}/managedZones",
      "managedZones",
      "DNS managed zones",
      user_project=False,
  )
  if zones is None:
    gw.unreadable.add("a_records")
    if "private_zones" in gw.disabled:
      gw.disabled.add("a_records")
    return
  for zone in zones:
    if zone.get("visibility") != "private":
      continue
    networks = util.dig(zone, "privateVisibilityConfig", "networks") or []
    zone_vpcs = {gcp.basename(n.get("networkUrl")) for n in networks}
    if gw.vpc_name and gw.vpc_name not in zone_vpcs:
      continue
    gw.private_zones.append(zone)
  _discover_a_records(ctx, gw)


def _discover_a_records(ctx: ctx_mod.Context, gw: GatewayTopology) -> None:
  """Collects the A records of every private zone, or none if any fails."""
  records = []
  for zone in gw.private_zones:
    zone_name = zone.get("name")
    if not zone_name:
      continue
    rrsets = _list_field(
        ctx,
        gw,
        "a_records",
        f"{_DNS}/projects/{ctx.project}/managedZones/{zone_name}/rrsets",
        "rrsets",
        f"DNS records in zone '{zone_name}'",
        user_project=False,
    )
    if rrsets is None:
      return
    records.extend(
        {
            "zone": zone_name,
            "zone_dns_name": zone.get("dnsName"),
            "name": rrset.get("name"),
            "rrdatas": rrset.get("rrdatas", []),
        }
        for rrset in rrsets
        if rrset.get("type") == "A"
    )
  gw.a_records = records


def _authz_extensions_url(ctx: ctx_mod.Context) -> str:
  return (
      f"{NETSERVICES_V1}/projects/{ctx.project}/locations/{ctx.region}"
      "/authzExtensions"
  )


def list_authz_extensions(
    ctx: ctx_mod.Context,
) -> tuple[list[dict[str, Any]], str | None]:
  """Lists authz extensions in the region.

  Args:
    ctx: The project/region to query.

  Returns:
    (extensions, note) where note is set when the listing failed.
  """
  listing = list_pages(
      ctx,
      _authz_extensions_url(ctx),
      "authzExtensions",
      f"authz extensions in {ctx.project}/{ctx.region}",
      True,
  )
  return listing.items or [], listing.note


def _discover_authz(ctx: ctx_mod.Context, gw: GatewayTopology) -> None:
  """Lists authz extensions and this gateway's targeted authz policies."""
  extensions = _list_field(
      ctx,
      gw,
      "authz_extensions",
      _authz_extensions_url(ctx),
      "authzExtensions",
      "authz extensions",
  )
  gw.authz_extensions = extensions or []

  policies_url = (
      f"{_NETSECURITY_V1}/projects/{ctx.project}/locations/{ctx.region}"
      "/authzPolicies"
  )
  policies = _list_field(
      ctx,
      gw,
      "authz_policies",
      policies_url,
      "authzPolicies",
      "authz policies",
  )
  gw.authz_policies = [
      p for p in policies or [] if _policy_targets_gateway(p, gw)
  ]


def _policy_targets_gateway(
    policy: dict[str, Any], gw: GatewayTopology
) -> bool:
  """Returns True if the policy's target resources include this gateway."""
  resources = util.dig(policy, "target", "resources") or []
  if not gw.gateway_name:
    return bool(resources)
  return any(gcp.basename(res) == gw.gateway_name for res in resources)
