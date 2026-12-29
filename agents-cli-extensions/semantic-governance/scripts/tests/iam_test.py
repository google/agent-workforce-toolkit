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

"""Tests for sgplib.iam: the grants setup makes and assess verifies."""

import unittest

from sgplib import iam

_AI_PLATFORM_AGENT = (
    "serviceAccount:service-42@gcp-sa-aiplatform.iam.gserviceaccount.com"
)
_AGENT_GATEWAY_AGENT = (
    "serviceAccount:service-42@gcp-sa-agentgateway.iam.gserviceaccount.com"
)
_COMPUTE = "serviceAccount:42-compute@developer.gserviceaccount.com"


class GrantsTest(unittest.TestCase):

  def test_default_self_managed_grants(self):
    grants = iam.grants("42")
    self.assertEqual(len(grants), 9)
    self.assertEqual(
        {g.member for g in grants},
        {_AI_PLATFORM_AGENT, _AGENT_GATEWAY_AGENT, _COMPUTE},
    )
    self.assertEqual(
        [(g.member, g.role) for g in grants if g.required],
        [
            (_AI_PLATFORM_AGENT, "roles/aiplatform.serviceAgent"),
            (_AGENT_GATEWAY_AGENT, "roles/compute.networkViewer"),
            (_AGENT_GATEWAY_AGENT, "roles/dns.reader"),
        ],
    )
    roles = [g.role for g in grants]
    self.assertNotIn("roles/compute.networkAdmin", roles)
    self.assertNotIn("roles/dns.admin", roles)
    self.assertIn("roles/cloudtrace.agent", roles)
    by_role = {g.role: g for g in grants}
    self.assertIn("DNS peering", by_role["roles/compute.networkViewer"].purpose)
    self.assertIn("DNS peering", by_role["roles/dns.reader"].purpose)
    compute_roles = [g.role for g in grants if g.member == _COMPUTE]
    self.assertEqual(
        compute_roles,
        [
            "roles/aiplatform.user",
            "roles/storage.objectViewer",
            "roles/artifactregistry.writer",
            "roles/artifactregistry.repoAdmin",
            "roles/agentregistry.viewer",
        ],
    )
    self.assertTrue(all(not g.required for g in grants if g.member == _COMPUTE))

  def test_google_managed_binding_includes_network_and_dns_roles(self):
    grants = iam.grants("42", google_managed_binding=True)
    self.assertEqual(len(grants), 11)
    self.assertEqual(
        {g.member for g in grants},
        {_AI_PLATFORM_AGENT, _AGENT_GATEWAY_AGENT, _COMPUTE},
    )
    self.assertEqual(
        [(g.member, g.role) for g in grants if g.required],
        [
            (_AI_PLATFORM_AGENT, "roles/aiplatform.serviceAgent"),
            (_AI_PLATFORM_AGENT, "roles/compute.networkAdmin"),
            (_AI_PLATFORM_AGENT, "roles/dns.admin"),
            (_AGENT_GATEWAY_AGENT, "roles/compute.networkViewer"),
            (_AGENT_GATEWAY_AGENT, "roles/dns.reader"),
        ],
    )
    by_role = {g.role: g for g in grants}
    self.assertIn(
        "Google-managed binding", by_role["roles/compute.networkAdmin"].purpose
    )
    self.assertIn("Google-managed binding", by_role["roles/dns.admin"].purpose)


class MissingGrantsTest(unittest.TestCase):

  def test_unconditional_binding_counts(self):
    policy = {
        "bindings": [{
            "role": "roles/aiplatform.serviceAgent",
            "members": [_AI_PLATFORM_AGENT],
        }]
    }
    missing = iam.missing_grants(policy, iam.grants("42"))
    self.assertNotIn("roles/aiplatform.serviceAgent", [g.role for g in missing])
    self.assertEqual(len(missing), len(iam.grants("42")) - 1)

  def test_conditional_binding_does_not_count(self):
    policy = {
        "bindings": [{
            "role": "roles/aiplatform.serviceAgent",
            "members": [_AI_PLATFORM_AGENT],
            "condition": {"expression": "request.time < timestamp('2000')"},
        }]
    }
    missing = iam.missing_grants(policy, iam.grants("42"))
    self.assertIn("roles/aiplatform.serviceAgent", [g.role for g in missing])

  def test_empty_policy_misses_everything(self):
    self.assertEqual(iam.missing_grants({}, iam.grants("42")), iam.grants("42"))

  def test_google_managed_binding_reports_missing_network_and_dns_roles(self):
    self_managed = iam.grants("42")
    policy = {
        "bindings": [
            {"role": g.role, "members": [g.member]} for g in self_managed
        ]
    }
    missing = iam.missing_grants(
        policy, iam.grants("42", google_managed_binding=True)
    )
    self.assertEqual(
        [g.role for g in missing],
        ["roles/compute.networkAdmin", "roles/dns.admin"],
    )


if __name__ == "__main__":
  unittest.main()
