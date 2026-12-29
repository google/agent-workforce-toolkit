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

"""Shared fakes and topology builders for the extension's tests.

Nothing here touches the network. The clients return canned `gcp.Response`
objects; the builders assemble the registry / engine / policy shapes the join
logic reads, copied from responses in a live test project.
"""

import io
from sgplib import discovery
from sgplib import gcp


class _FakeClientBase:
  """The identity attributes both fake clients expose."""

  project = "p"
  quota_project = "p"

  def caller_identity(self):
    return "test@example.com (source: fake)"

  def format_error(self, resp, prefix):
    return gcp.format_http_error(resp, prefix, client=self)


class FakeClient(_FakeClientBase):
  """Returns one canned Response for any URL, recording nothing."""

  def __init__(self, response):
    self._response = response

  def get(self, url, user_project=False):
    del url, user_project
    return self._response


class UrlFakeClient(_FakeClientBase):
  """Returns a canned Response chosen by substring match on the URL."""

  def __init__(self, by_substring):
    self._by_substring = by_substring

  def get(self, url, user_project=False):
    del user_project
    for needle, response in self._by_substring.items():
      if needle in url:
        return response
    return gcp.Response(404, None, "unmatched url")


class RecordingClient(_FakeClientBase):
  """Returns one canned Response per HTTP method and records every call.

  `calls` holds (method, url, body) tuples in order; a method without a
  canned Response gets a 404.
  """

  def __init__(self, get=None, post=None, delete=None):
    self._responses = {"GET": get, "POST": post, "DELETE": delete}
    self.calls = []

  def _respond(self, method, url, body=None):
    self.calls.append((method, url, body))
    return self._responses[method] or gcp.Response(404, None, "not found")

  def get(self, url, user_project=False):
    del user_project
    return self._respond("GET", url)

  def post(self, url, body, user_project=False):
    del user_project
    return self._respond("POST", url, body)

  def delete(self, url, user_project=False):
    del user_project
    return self._respond("DELETE", url)

  def methods(self):
    return [call[0] for call in self.calls]


class TtyInput(io.StringIO):
  """A stdin stand-in that reports itself as an interactive terminal."""

  def isatty(self):
    return True


class SequenceClient:
  """Returns queued responses in order, for LRO polling."""

  def __init__(self, responses):
    self._responses = list(responses)

  def get(self, url, user_project=False):
    del url, user_project
    return self._responses.pop(0)


# agentId shapes copied from the registry in a live test project.
URN = (
    "urn:agent:projects-123456789012:projects:123456789012:locations:"
    "us-central1:aiplatform:reasoningEngines:"
)
WORKSPACE_URN = (
    "urn:agent:googleapis.com:locations:global:workspaceagent"
    ":workspaceagent--a2a"
)


def agent(display, engine_id=None, agent_id=None):
  """Builds one Agent Registry entry."""
  out = {
      "name": f"projects/p/locations/r/agents/agentregistry-{display}",
      "displayName": display,
  }
  if agent_id is not None:
    out["agentId"] = agent_id
  elif engine_id:
    out["agentId"] = URN + engine_id
  return out


def engine(engine_id, gateway="sgp-agent-gateway"):
  """Builds one reasoningEngine, optionally bound to a gateway."""
  out = {"name": f"projects/p/locations/r/reasoningEngines/{engine_id}"}
  if gateway:
    out["spec"] = {
        "deploymentSpec": {
            "agentGatewayConfig": {
                "agentToAnywhereConfig": {
                    "agentGateway": (
                        f"projects/p/locations/r/agentGateways/{gateway}"
                    )
                }
            }
        }
    }
  return out


def topology(agents_list=(), engines=(), policies=()):
  """Assembles a RegionTopology from the three joined collections."""
  proj = discovery.RegionTopology()
  proj.agents = list(agents_list)
  proj.reasoning_engines = list(engines)
  proj.sgp_policies = list(policies)
  return proj
