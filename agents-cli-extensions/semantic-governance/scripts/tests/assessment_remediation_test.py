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

"""Tests for sgplib.assessment_remediation: the exact commands assess prints."""

import json
import unittest

from sgplib import assessment_remediation


class AssessmentRemediationTest(unittest.TestCase):
  """Remediations are exact commands, only where the value is derivable."""

  def test_dns_create_vs_update(self):
    create = assessment_remediation.dns_record_set(
        "p", "z", "h.local", "10.0.0.1", exists=False
    )
    update = assessment_remediation.dns_record_set(
        "p", "z", "h.local", "10.0.0.1", exists=True
    )
    self.assertIn("record-sets create", create)
    self.assertIn("record-sets update", update)

  def test_dns_name_is_fully_qualified(self):
    # gcloud requires the trailing dot; omitting it silently targets a
    # different name.
    cmd = assessment_remediation.dns_record_set(
        "p", "z", "h.local", "10.0.0.1", exists=True
    )
    self.assertIn(" h.local. ", cmd)
    cmd2 = assessment_remediation.dns_record_set(
        "p", "z", "h.local.", "10.0.0.1", exists=True
    )
    self.assertNotIn("h.local..", cmd2)

  def test_dns_carries_project_zone_and_target_ip(self):
    cmd = assessment_remediation.dns_record_set(
        "proj", "zone1", "h.", "10.11.12.2", exists=True
    )
    self.assertIn("--project=proj", cmd)
    self.assertIn("--zone=zone1", cmd)
    self.assertIn("--rrdatas=10.11.12.2", cmd)

  def test_network_attachment_fix(self):
    cmd = assessment_remediation.network_attachment_accept_automatic(
        "p", "r", "na"
    )
    self.assertIn("network-attachments update na", cmd)
    self.assertIn("--connection-preference=ACCEPT_AUTOMATIC", cmd)

  def test_fail_closed_patches_only_failopen(self):
    cmd = assessment_remediation.authz_extension_fail_closed("p", "r", "ext")
    self.assertIn("authzExtensions/ext?updateMask=failOpen", cmd)
    self.assertIn("failOpen", cmd)

  def test_unscoped_policy_gets_the_model_invocation_cel(self):
    cmd = assessment_remediation.authz_policy_scope("p", "r", "pol")
    self.assertIn("authzPolicies/pol?updateMask=httpRules", cmd)
    # Path scoping, not host scoping: works whichever host serves the model.
    self.assertIn(":generateContent", cmd)
    self.assertIn(":streamGenerateContent", cmd)
    self.assertIn("application/grpc", cmd)
    self.assertNotIn("aiplatform", cmd)

  def test_scope_body_is_a_quoted_heredoc_that_bash_passes_unchanged(self):
    cmd = assessment_remediation.authz_policy_scope("p", "r", "pol")
    head, body, end = cmd.rsplit("\n", 2)
    self.assertTrue(head.endswith("--data @- <<'EOF'"))
    self.assertEqual(end, "EOF")
    self.assertNotIn("!", head)
    self.assertEqual(
        json.loads(body)["httpRules"][0]["when"],
        assessment_remediation.MODEL_INVOCATION_WHEN,
    )

  def test_the_suggested_cel_skips_grpc_and_matches_generate_content(self):
    self.assertIn(
        "request.path.endsWith(':generateContent')",
        assessment_remediation.MODEL_INVOCATION_WHEN,
    )
    self.assertTrue(
        assessment_remediation.MODEL_INVOCATION_WHEN.startswith(
            "!request.headers['content-type']"
        )
    )


if __name__ == "__main__":
  unittest.main()
