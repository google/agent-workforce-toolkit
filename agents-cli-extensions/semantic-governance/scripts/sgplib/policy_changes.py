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

"""Reads SGP policy changes from the Admin Activity audit log.

Every create, update and delete of a policy writes one audit entry, whether
it was made with this tool, gcloud, the console, or the API, and whether it
succeeded or failed. An entry records only the request: a create or update
carries the fields that were sent, and a delete carries the policy id alone.
"""

from __future__ import annotations

import dataclasses
from typing import Any

from . import context as ctx_mod
from . import discovery as disc
from . import gcp
from . import logread
from . import timespec

AUDIT_LOG_ID = "cloudaudit.googleapis.com%2Factivity"
MAX_CHANGES_READ = 1000

# Calls through the API and through the console are logged under different
# services, so match on the service name that both share.
_METHOD_MARKER = "SemanticGovernancePolicyService."
_ACTIONS = {"Create": "CREATED", "Update": "UPDATED", "Delete": "DELETED"}
_STATUS_NAMES = (
    "OK",
    "CANCELLED",
    "UNKNOWN",
    "INVALID_ARGUMENT",
    "DEADLINE_EXCEEDED",
    "NOT_FOUND",
    "ALREADY_EXISTS",
    "PERMISSION_DENIED",
    "RESOURCE_EXHAUSTED",
    "FAILED_PRECONDITION",
    "ABORTED",
    "OUT_OF_RANGE",
    "UNIMPLEMENTED",
    "INTERNAL",
    "UNAVAILABLE",
    "DATA_LOSS",
    "UNAUTHENTICATED",
)


@dataclasses.dataclass
class PolicyChange:
  """One create, update or delete call on a policy, as the audit log has it."""

  timestamp: str
  verb: str
  policy_id: str
  account: str | None = None
  agent_resource: str | None = None
  mcp_tools: list[dict[str, Any]] = dataclasses.field(default_factory=list)
  constraint: str | None = None
  display_name: str | None = None
  # Set when the call returned an error, so nothing changed.
  status: str | None = None
  agent: str | None = None
  scope: list[str] = dataclasses.field(default_factory=list)

  @property
  def failed(self) -> bool:
    return self.status is not None

  @property
  def action(self) -> str:
    return _ACTIONS[self.verb]

  def as_dict(self) -> dict[str, Any]:
    return {
        "timestamp": self.timestamp,
        "action": self.action,
        "policyId": self.policy_id,
        "account": self.account,
        "agent": self.agent,
        "agentResource": self.agent_resource,
        "scope": self.scope,
        "naturalLanguageConstraint": self.constraint,
        "displayName": self.display_name,
        "failed": self.failed,
        "status": self.status,
    }


def build_filter(
    project: str,
    region: str,
    since: str,
    until: str | None = None,
    policy_id: str | None = None,
) -> str:
  """Builds the Cloud Logging filter for policy change entries.

  Args:
    project: Project id.
    region: Region of the policies.
    since: RFC3339 lower bound on timestamp, inclusive.
    until: Optional RFC3339 upper bound on timestamp, inclusive.
    policy_id: Optional policy id. The match is narrowed exactly afterwards.

  Returns:
    The filter expression.
  """
  parts = [
      f'logName="projects/{project}/logs/{AUDIT_LOG_ID}"',
      'protoPayload.serviceName="aiplatform.googleapis.com"',
      f'protoPayload.methodName:"{_METHOD_MARKER}"',
      # A create names the parent location; the others name the policy.
      f'protoPayload.resourceName:"/locations/{region}"',
      f'timestamp>="{since}"',
  ]
  if until:
    parts.append(f'timestamp<="{until}"')
  if policy_id:
    parts.append(
        f'(protoPayload.request.semanticGovernancePolicyId="{policy_id}"'
        " OR protoPayload.resourceName:"
        f'"/semanticGovernancePolicies/{policy_id}")'
    )
  return " AND ".join(parts)


def _status(proto: dict[str, Any]) -> str | None:
  status = proto.get("status") or {}
  code = status.get("code") or 0
  if not code:
    return None
  name = _STATUS_NAMES[code] if 0 < code < len(_STATUS_NAMES) else str(code)
  message = status.get("message")
  return f"{name}: {message}" if message else name


def decode_entry(raw: dict[str, Any]) -> PolicyChange | None:
  """Decodes one audit entry; returns None if it is not a policy change."""
  proto = raw.get("protoPayload") or {}
  verb = (proto.get("methodName") or "").rsplit(".", 1)[-1]
  verb = verb.removesuffix("SemanticGovernancePolicy")
  if verb not in _ACTIONS:
    return None
  request = proto.get("request") or {}
  body = request.get("semanticGovernancePolicy") or {}
  policy_id = request.get("semanticGovernancePolicyId") or gcp.basename(
      body.get("name") or proto.get("resourceName")
  )
  auth = proto.get("authenticationInfo") or {}
  change = PolicyChange(
      timestamp=raw.get("timestamp") or "",
      verb=verb,
      policy_id=policy_id or "(unknown)",
      account=auth.get("principalEmail") or auth.get("principalSubject"),
      agent_resource=body.get("agent"),
      mcp_tools=body.get("mcpTools") or [],
      constraint=body.get("naturalLanguageConstraint"),
      display_name=body.get("displayName"),
      status=_status(proto),
  )
  _label(change, {}, {})
  return change


def _label(
    change: PolicyChange,
    agent_names: dict[str, str],
    server_names: dict[str, str],
) -> None:
  """Fills `agent` and `scope`, using display names where they are known."""
  agent_id = gcp.basename(change.agent_resource)
  change.agent = agent_names.get(agent_id or "", agent_id)
  change.scope = []
  if change.verb == "Create" and not change.mcp_tools:
    change.scope.append("all tools")
  for entry in change.mcp_tools:
    server_id = gcp.basename(entry.get("mcpServer")) or "?"
    server = server_names.get(server_id, server_id)
    tools = entry.get("tools") or ["(all tools)"]
    change.scope.extend(f"{server}/{tool}" for tool in tools)


def read_changes(
    ctx: ctx_mod.Context,
    since: str,
    until: str | None = None,
    policy_id: str | None = None,
) -> tuple[list[PolicyChange], dict[str, Any], str | None]:
  """Reads policy changes in the context's region, oldest first.

  Args:
    ctx: The run context.
    since: RFC3339 lower bound, inclusive.
    until: Optional RFC3339 upper bound, inclusive.
    policy_id: Optional policy id to keep.

  Returns:
    (changes, read report, error note). Failed calls are included and marked.
  """
  log_filter = build_filter(ctx.project, ctx.region, since, until, policy_id)
  entries, err = logread.read_log(ctx, log_filter, MAX_CHANGES_READ)
  if err:
    return [], {}, err
  changes = [c for c in map(decode_entry, entries) if c]
  if policy_id:
    changes = [c for c in changes if c.policy_id == policy_id]
  changes.sort(key=lambda c: timespec.sort_key(c.timestamp))
  return changes, logread.read_limit_report(entries, MAX_CHANGES_READ), None


def resolve_names(ctx: ctx_mod.Context, changes: list[PolicyChange]) -> None:
  """Replaces agent and MCP server ids with display names where it can.

  The audit log stores registry ids. When a list cannot be read, the ids
  stay, which is still correct, only harder to read.

  Args:
    ctx: The run context.
    changes: The changes to relabel in place.
  """
  agent_names: dict[str, str] = {}
  server_names: dict[str, str] = {}
  if any(c.agent_resource for c in changes):
    agents_list, _ = disc.list_agents(ctx)
    agent_names = disc.display_names_by_basename(agents_list or [])
  if any(c.mcp_tools for c in changes):
    servers, _ = disc.list_mcp_servers(ctx)
    server_names = {
        gcp.basename(s.resource) or "": s.display_name for s in servers
    }
  for change in changes:
    _label(change, agent_names, server_names)


def successful(changes: list[PolicyChange]) -> list[PolicyChange]:
  return [c for c in changes if not c.failed]


def render_change(change: PolicyChange, indent: str = "") -> list[str]:
  """Renders one change: a heading line, then the fields the entry carries."""
  when = timespec.to_seconds(change.timestamp)
  who = change.account or "(unknown account)"
  if change.failed:
    return [
        f"{indent}{when}  FAILED {change.verb.upper()} policy"
        f" {change.policy_id} by {who} ({change.status}); nothing changed"
    ]
  lines = [
      f"{indent}{when}  {change.action} policy {change.policy_id} by {who}"
  ]
  details = [
      ("displayName", change.display_name),
      ("agent", change.agent),
      ("scope", ", ".join(change.scope)),
      ("constraint", change.constraint),
  ]
  lines.extend(f"{indent}    {k}: {v}" for k, v in details if v)
  return lines
