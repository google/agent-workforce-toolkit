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
_COMPUTE = "serviceAccount:42-compute@developer.gserviceaccount.com"


class GrantsTest(unittest.TestCase):

  def test_members_and_required_roles(self):
    grants = iam.grants("42")
    self.assertEqual({g.member for g in grants}, {_AI_PLATFORM_AGENT, _COMPUTE})
    self.assertEqual(
        [g.role for g in grants if g.required],
        [
            "roles/aiplatform.serviceAgent",
            "roles/compute.networkAdmin",
            "roles/dns.admin",
        ],
    )
    self.assertTrue(
        all(g.member == _AI_PLATFORM_AGENT for g in grants if g.required)
    )


class MissingGrantsTest(unittest.TestCase):

  def test_unconditional_binding_counts(self):
    policy = {
        "bindings": [
            {"role": "roles/dns.admin", "members": [_AI_PLATFORM_AGENT]}
        ]
    }
    missing = iam.missing_grants(policy, iam.grants("42"))
    self.assertNotIn("roles/dns.admin", [g.role for g in missing])
    self.assertEqual(len(missing), len(iam.grants("42")) - 1)

  def test_conditional_binding_does_not_count(self):
    policy = {
        "bindings": [{
            "role": "roles/dns.admin",
            "members": [_AI_PLATFORM_AGENT],
            "condition": {"expression": "request.time < timestamp('2000')"},
        }]
    }
    missing = iam.missing_grants(policy, iam.grants("42"))
    self.assertIn("roles/dns.admin", [g.role for g in missing])

  def test_empty_policy_misses_everything(self):
    self.assertEqual(iam.missing_grants({}, iam.grants("42")), iam.grants("42"))


if __name__ == "__main__":
  unittest.main()
