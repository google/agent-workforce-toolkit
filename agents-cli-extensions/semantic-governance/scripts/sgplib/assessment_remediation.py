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

"""Exact remediation commands for the checks that have one correct answer.

`assess` reports; it never mutates. But a finding that says only "this is
wrong" leaves the reader to work out the fix, so where the correct value is
*derivable from other resources* this module renders the literal command to
run.

Only derivable cases belong here. A check whose right answer depends on intent
-- which host the models are served from, say -- must present the options
rather than manufacture a command. See `authz_policy_scope` for the one
deliberate exception and why it is narrow.
"""

from __future__ import annotations

import json

# A scoping CEL condition: skip gRPC, and match only model-invocation methods.
# Suggested only when a CUSTOM policy has no `when` at all, i.e. it currently
# intercepts everything. It matches methods rather than a host, so it keeps
# governing a model whichever host the agent calls it through.
MODEL_INVOCATION_WHEN = (
    "!request.headers['content-type'].startsWith('application/grpc') && "
    "(request.path.endsWith(':generateContent') || "
    "request.path.endsWith(':streamGenerateContent'))"
)


def dns_record_set(
    project: str, zone: str, hostname: str, ip: str, exists: bool
) -> str:
  """Creates or updates the A record for the SGP service hostname.

  Args:
    project: Consumer project id.
    zone: Cloud DNS managed zone name.
    hostname: The extension's service hostname.
    ip: The PSC endpoint IP the record must resolve to.
    exists: True to emit `update`, False to emit `create`.

  Returns:
    The gcloud command.
  """
  verb = "update" if exists else "create"
  fqdn = hostname if hostname.endswith(".") else f"{hostname}."
  return (
      f"gcloud dns record-sets {verb} {fqdn} \\\n"
      f"    --project={project} --zone={zone} \\\n"
      f"    --type=A --ttl=300 --rrdatas={ip}"
  )


def network_attachment_accept_automatic(
    project: str, region: str, attachment: str
) -> str:
  """Sets a network attachment's connection preference to ACCEPT_AUTOMATIC.

  Args:
    project: Consumer project id.
    region: The attachment's region.
    attachment: Attachment name.

  Returns:
    The gcloud command.
  """
  return (
      f"gcloud compute network-attachments update {attachment} \\\n"
      f"    --project={project} --region={region} \\\n"
      "    --connection-preference=ACCEPT_AUTOMATIC"
  )


def authz_extension_fail_closed(
    project: str, region: str, extension: str
) -> str:
  """Turns off failOpen so an engine outage blocks traffic, not passes it.

  Args:
    project: Consumer project id.
    region: The extension's region.
    extension: Extension short name.

  Returns:
    A curl PATCH command.
  """
  path = f"projects/{project}/locations/{region}/authzExtensions/{extension}"
  return (
      "curl -s -X PATCH \\\n"
      f'    "https://networkservices.googleapis.com/v1/{path}'
      '?updateMask=failOpen" \\\n'
      '    -H "Authorization: Bearer $(gcloud auth print-access-token)" \\\n'
      f'    -H "x-goog-user-project: {project}" \\\n'
      '    -H "Content-Type: application/json" \\\n'
      "    -d '{\"failOpen\": false}'"
  )


def authz_policy_scope(project: str, region: str, policy: str) -> str:
  """Adds a scoping CEL to a CUSTOM policy that currently matches everything.

  Offered only for the unscoped case. An unscoped CUSTOM policy sends all
  gateway traffic to the engine, which breaks agent startup when gRPC calls
  (e.g. Cloud Resource Manager) are intercepted -- so *some* scoping is
  unambiguously required even though the ideal clause is not.

  The suggested CEL is MODEL_INVOCATION_WHEN. If the project's agents call
  their models through a known host, a host filter is a legitimate alternative;
  this command is a starting point, not the only correct answer.

  Args:
    project: Consumer project id.
    region: The policy's region.
    policy: Policy short name.

  Returns:
    A curl PATCH command.
  """
  path = f"projects/{project}/locations/{region}/authzPolicies/{policy}"
  payload = {
      "httpRules": [{
          "to": {"operations": [{"paths": [{"prefix": "/"}]}]},
          "when": MODEL_INVOCATION_WHEN,
      }]
  }
  # A here-document with a quoted delimiter: the CEL starts with "!", which an
  # interactive bash expands inside double quotes, and contains single quotes.
  return (
      "curl -s -X PATCH \\\n"
      f'    "https://networksecurity.googleapis.com/v1/{path}'
      '?updateMask=httpRules" \\\n'
      '    -H "Authorization: Bearer $(gcloud auth print-access-token)" \\\n'
      f'    -H "x-goog-user-project: {project}" \\\n'
      '    -H "Content-Type: application/json" \\\n'
      "    --data @- <<'EOF'\n"
      f"{json.dumps(payload)}\n"
      "EOF"
  )


def setup(project: str, region: str) -> str:
  """The command that provisions SGP in a region, or repairs it."""
  return f"agents-cli sgp setup --project={project} --region={region}"


def policy_create(project: str, region: str) -> str:
  """The command that creates a policy, with placeholders for its content."""
  return (
      f"agents-cli sgp policy create --project={project} --region={region}"
      " --agent=AGENT --name=NAME --constraint=TEXT"
  )
