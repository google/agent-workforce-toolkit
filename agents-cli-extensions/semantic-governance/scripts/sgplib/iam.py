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

"""The project IAM grants SGP relies on, shared by setup and assess."""

from __future__ import annotations

from collections.abc import Sequence
import dataclasses
from typing import Any

from . import endpoints

_AI_PLATFORM_AGENT = "AI Platform Service Agent"
_AGENT_GATEWAY_AGENT = "Agent Gateway Service Agent"
_COMPUTE_SA = "Compute Engine default service account"
_FOR_DNS_PEERING = (
    "Required so Agent Gateway can validate the target VPC network, network"
    " attachment, subnetwork, and private Cloud DNS zones when configuring"
    " DNS peering."
)
_FOR_GOOGLE_MANAGED_BINDING = (
    "Required when the SGP Engine uses Google-managed binding"
    " (gatewayConfigs) so Vertex AI can manage the PSC endpoint and"
    " private DNS record."
)
_FOR_TRACES = (
    "Recommended so the SGP Engine can export a trace to Cloud Trace for each"
    " request it evaluates."
)
_FOR_DEPLOYING = "Recommended for deploying agents in this project."


@dataclasses.dataclass(frozen=True)
class Grant:
  """One role a service account needs on the project."""

  member: str
  role: str
  principal: str
  # Required grants are ones SGP itself needs; the others support tracing and
  # deploying agents in this project. `purpose` explains recommended grants
  # and conditional required grants (such as Google-managed binding roles).
  required: bool
  purpose: str = ""


def compute_service_account(project_number: str) -> str:
  return f"{project_number}-compute@developer.gserviceaccount.com"


def grants(
    project_number: str, *, google_managed_binding: bool = False
) -> list[Grant]:
  """Returns the IAM grants SGP uses, in the order setup and assess list them.

  By default, returns the self-managed binding grants that `setup` applies,
  including `roles/compute.networkViewer` and `roles/dns.reader` on the Agent
  Gateway Service Agent for DNS peering validation. Pass
  `google_managed_binding=True` to also include `roles/compute.networkAdmin`
  and `roles/dns.admin` on the AI Platform Service Agent, which Vertex AI
  requires only when the SGP Engine uses Google-managed binding
  (`gatewayConfigs`).
  """
  ai_platform_agent = (
      f"serviceAccount:{endpoints.aiplatform_service_agent(project_number)}"
  )
  agentgateway_agent = (
      f"serviceAccount:{endpoints.agentgateway_service_agent(project_number)}"
  )
  compute = f"serviceAccount:{compute_service_account(project_number)}"
  result = [
      # Includes networkservices.agentGateways.get/.use and
      # networkservices.operations.get, which the Agent Runtime needs to bind a
      # reasoning engine to the gateway. A custom role is needed only when the
      # gateway is in a different project, which setup doesn't support.
      Grant(
          ai_platform_agent,
          "roles/aiplatform.serviceAgent",
          _AI_PLATFORM_AGENT,
          True,
      ),
  ]
  if google_managed_binding:
    result.extend([
        Grant(
            ai_platform_agent,
            "roles/compute.networkAdmin",
            _AI_PLATFORM_AGENT,
            True,
            _FOR_GOOGLE_MANAGED_BINDING,
        ),
        Grant(
            ai_platform_agent,
            "roles/dns.admin",
            _AI_PLATFORM_AGENT,
            True,
            _FOR_GOOGLE_MANAGED_BINDING,
        ),
    ])
  result.extend([
      Grant(
          agentgateway_agent,
          "roles/compute.networkViewer",
          _AGENT_GATEWAY_AGENT,
          True,
          _FOR_DNS_PEERING,
      ),
      Grant(
          agentgateway_agent,
          "roles/dns.reader",
          _AGENT_GATEWAY_AGENT,
          True,
          _FOR_DNS_PEERING,
      ),
      Grant(
          ai_platform_agent,
          "roles/cloudtrace.agent",
          _AI_PLATFORM_AGENT,
          False,
          _FOR_TRACES,
      ),
      *(
          Grant(compute, role, _COMPUTE_SA, False, _FOR_DEPLOYING)
          for role in (
              "roles/aiplatform.user",
              "roles/storage.objectViewer",
              "roles/artifactregistry.writer",
              "roles/artifactregistry.repoAdmin",
              "roles/agentregistry.viewer",
          )
      ),
  ])
  return result


def bound_members(policy: dict[str, Any]) -> dict[str, set[str]]:
  """Returns role -> members for the policy's unconditional bindings.

  A conditional binding doesn't always apply, so it doesn't count.
  """
  bound: dict[str, set[str]] = {}
  for binding in policy.get("bindings") or []:
    if binding.get("condition"):
      continue
    members = set(binding.get("members") or [])
    bound.setdefault(binding.get("role", ""), set()).update(members)
  return bound


def missing_grants(
    policy: dict[str, Any], wanted: Sequence[Grant]
) -> list[Grant]:
  bound = bound_members(policy)
  return [g for g in wanted if g.member not in bound.get(g.role, set())]
