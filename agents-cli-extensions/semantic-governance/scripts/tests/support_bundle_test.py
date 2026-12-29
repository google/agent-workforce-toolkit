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

"""Tests for support_bundle.py."""

# pylint: disable=protected-access

import subprocess
import sys
import types
import unittest
from unittest import mock

import support_bundle
from sgplib import discovery as disc
from sgplib import version


def _done(stdout, returncode=0):
  return subprocess.CompletedProcess([], returncode, stdout=stdout, stderr="")


class VersionsTest(unittest.TestCase):

  def test_agents_cli_version_is_parsed(self):
    with mock.patch(
        "subprocess.run", return_value=_done("agents-cli, version 1.9.0\n")
    ):
      self.assertEqual(support_bundle.agents_cli_version(), "1.9.0")

  def test_undecodable_output_does_not_raise(self):
    script = "import sys; sys.stdout.buffer.write(b'v\\xff1')"
    out = support_bundle._run_quietly([sys.executable, "-c", script])
    self.assertEqual(out, "v\ufffd1")

  def test_missing_agents_cli_gives_none(self):
    with mock.patch("subprocess.run", side_effect=OSError("not found")):
      self.assertIsNone(support_bundle.agents_cli_version())

  def test_gcloud_version_is_parsed(self):
    with mock.patch(
        "sgplib.gcp.gcloud",
        return_value=_done('{"Google Cloud SDK": "588.0.0"}'),
    ):
      self.assertEqual(support_bundle.gcloud_version(), "588.0.0")

  def test_failed_gcloud_gives_none(self):
    with mock.patch("sgplib.gcp.gcloud", return_value=_done("", returncode=1)):
      self.assertIsNone(support_bundle.gcloud_version())

  def test_environment_names_the_versions_and_caller(self):
    ctx = types.SimpleNamespace(
        client=types.SimpleNamespace(
            caller_identity=lambda: "me@example.com (source: adc)"
        )
    )
    with (
        mock.patch("support_bundle.agents_cli_version", return_value="1.9.0"),
        mock.patch("support_bundle.gcloud_version", return_value="588.0.0"),
    ):
      env = support_bundle.environment(ctx)
    self.assertEqual(env["extension_version"], version.VERSION)
    self.assertEqual(env["agents_cli_version"], "1.9.0")
    self.assertEqual(env["gcloud_version"], "588.0.0")
    self.assertEqual(env["caller"], "me@example.com (source: adc)")
    self.assertIn("python_version", env)
    self.assertIn("argv", env)


class RegistryTest(unittest.TestCase):

  def test_collects_mcp_servers_endpoints_and_bindings(self):
    server = disc.McpServer(
        display_name="refund-service",
        resource="projects/p/locations/r/mcpServers/agentregistry-1",
        tools=[disc.McpTool(name="process_refund")],
    )
    endpoints = [{"displayName": "All APIs", "interfaces": [{"url": "u"}]}]

    def collection(ctx, name):
      del ctx
      if name == "endpoints":
        return endpoints, None
      return None, "Could not list Agent Registry bindings (HTTP 403)"

    with (
        mock.patch(
            "sgplib.discovery.list_mcp_servers", return_value=([server], None)
        ),
        mock.patch(
            "sgplib.discovery.list_registry_collection", side_effect=collection
        ),
    ):
      data = support_bundle.registry(object())
    self.assertEqual(data["mcp_servers"][0]["resource"], server.resource)
    self.assertEqual(
        data["mcp_servers"][0]["tools"][0]["name"], "process_refund"
    )
    self.assertEqual(data["endpoints"], endpoints)
    self.assertIsNone(data["endpoints_note"])
    self.assertIsNone(data["bindings"])
    self.assertIn("HTTP 403", data["bindings_note"])


class ReduceReasoningEngineTest(unittest.TestCase):

  ENGINE = {
      "name": "projects/p/locations/r/reasoningEngines/111",
      "displayName": "novamart",
      "spec": {
          "agentFramework": "google-adk",
          "identityType": "AGENT_IDENTITY",
          "effectiveIdentity": "principal://x",
          "packageSpec": {
              "pythonVersion": "3.13",
              "pickleObjectGcsUri": "gs://b",
          },
          "classMethods": [{"name": "stream_query", "a2a_agent_card": "{}"}],
          "deploymentSpec": {
              "agentGatewayConfig": {
                  "agentToAnywhereConfig": {"agentGateway": "gw"}
              },
              "env": [{"name": "API_KEY", "value": "s3cret"}, {"name": "A"}],
              "secretEnv": [{"name": "DB_PASSWORD"}],
          },
      },
  }

  def test_env_values_are_left_out(self):
    reduced = support_bundle.reduce_reasoning_engine(self.ENGINE)
    self.assertEqual(reduced["envNames"], ["A", "API_KEY"])
    self.assertEqual(reduced["secretEnvNames"], ["DB_PASSWORD"])
    self.assertNotIn("s3cret", str(reduced))

  def test_keeps_identity_and_gateway_drops_class_methods(self):
    reduced = support_bundle.reduce_reasoning_engine(self.ENGINE)
    self.assertEqual(reduced["displayName"], "novamart")
    self.assertEqual(reduced["effectiveIdentity"], "principal://x")
    self.assertEqual(reduced["pythonVersion"], "3.13")
    self.assertEqual(
        reduced["agentGatewayConfig"],
        {"agentToAnywhereConfig": {"agentGateway": "gw"}},
    )
    self.assertNotIn("classMethods", reduced)
    self.assertNotIn("gs://b", str(reduced))


if __name__ == "__main__":
  unittest.main()
