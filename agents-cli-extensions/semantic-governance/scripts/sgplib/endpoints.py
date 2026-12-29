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

"""The Google Cloud endpoints and service identities this extension uses."""

from __future__ import annotations

# Each API maps to why the extension wants it; assess shows the reason when the
# API is disabled. setup enables both lists.

# SGP doesn't work without these; assess FAILs when one is disabled.
_REQUIRED_APIS = {
    "aiplatform.googleapis.com": "Runs the SGP Engine and governance policies.",
    "agentregistry.googleapis.com": (
        "Holds the Agent Registry the gateway is bound to."
    ),
    "networkservices.googleapis.com": (
        "Hosts the Agent Gateway and its authorization extension."
    ),
    "networksecurity.googleapis.com": (
        "Hosts the gateway's authorization policies."
    ),
    "compute.googleapis.com": (
        "Hosts the network, subnets, and private endpoint to the SGP Engine."
    ),
    "dns.googleapis.com": "Hosts the private DNS zone for the SGP Engine.",
}

_DEPLOYING_AGENTS = (
    "Needed to deploy agents in this project (not if they run elsewhere)."
)

# Useful but not needed for SGP to work; assess WARNs when one is disabled.
_RECOMMENDED_APIS = {
    "logging.googleapis.com": (
        "Needed by verdicts list, which reads SGP verdicts from Cloud Logging."
    ),
    "monitoring.googleapis.com": (
        "Needed by metrics get-summary and the quickstart metrics dashboard."
    ),
    "cloudtrace.googleapis.com": "Needed for traces from deployed agents.",
    "cloudresourcemanager.googleapis.com": (
        "Needed by setup, and by assess to check IAM roles."
    ),
    "run.googleapis.com": _DEPLOYING_AGENTS,
    "cloudbuild.googleapis.com": _DEPLOYING_AGENTS,
    "artifactregistry.googleapis.com": _DEPLOYING_AGENTS,
    "storage.googleapis.com": _DEPLOYING_AGENTS,
}


def aiplatform_base_url(region: str) -> str:
  """Returns the base URL for the SGP Engine and semanticGovernancePolicies."""
  return f"https://{region}-aiplatform.googleapis.com"


def required_apis() -> list[str]:
  """Returns the APIs that assess requires to be enabled."""
  return list(_REQUIRED_APIS)


def recommended_apis() -> list[str]:
  """Returns the APIs that assess recommends enabling."""
  return list(_RECOMMENDED_APIS)


def api_reason(api: str) -> str:
  """Returns why the extension wants an API, or "" if it isn't listed."""
  return _REQUIRED_APIS.get(api) or _RECOMMENDED_APIS.get(api, "")


def service_identity_apis() -> list[str]:
  """Returns the AI Platform APIs whose service identity setup generates."""
  return ["aiplatform.googleapis.com"]


def aiplatform_service_agent(project_number: str) -> str:
  """Returns the email of the project's AI Platform Service Agent."""
  return f"service-{project_number}@gcp-sa-aiplatform.iam.gserviceaccount.com"


def agentgateway_service_agent(project_number: str) -> str:
  """Returns the email of the project's Agent Gateway Service Agent."""
  return f"service-{project_number}@gcp-sa-agentgateway.iam.gserviceaccount.com"
