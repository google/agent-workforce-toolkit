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

"""Tests for sgplib.endpoints."""

import unittest

from sgplib import endpoints


class EndpointsTest(unittest.TestCase):

  def test_aiplatform_base_url(self):
    self.assertEqual(
        endpoints.aiplatform_base_url("us-central1"),
        "https://us-central1-aiplatform.googleapis.com",
    )

  def test_required_apis(self):
    self.assertEqual(
        endpoints.required_apis(),
        [
            "aiplatform.googleapis.com",
            "agentregistry.googleapis.com",
            "networkservices.googleapis.com",
            "networksecurity.googleapis.com",
            "compute.googleapis.com",
            "dns.googleapis.com",
        ],
    )

  def test_recommended_apis(self):
    self.assertEqual(
        endpoints.recommended_apis(),
        [
            "logging.googleapis.com",
            "monitoring.googleapis.com",
            "cloudtrace.googleapis.com",
            "cloudresourcemanager.googleapis.com",
            "run.googleapis.com",
            "cloudbuild.googleapis.com",
            "artifactregistry.googleapis.com",
            "storage.googleapis.com",
        ],
    )

  def test_every_listed_api_has_a_reason(self):
    for api in endpoints.required_apis() + endpoints.recommended_apis():
      with self.subTest(api=api):
        self.assertTrue(endpoints.api_reason(api))

  def test_unlisted_api_has_no_reason(self):
    self.assertEqual(endpoints.api_reason("iam.googleapis.com"), "")

  def test_service_identity_apis(self):
    self.assertEqual(
        endpoints.service_identity_apis(), ["aiplatform.googleapis.com"]
    )

  def test_aiplatform_service_agent(self):
    self.assertEqual(
        endpoints.aiplatform_service_agent("12345"),
        "service-12345@gcp-sa-aiplatform.iam.gserviceaccount.com",
    )

  def test_agentgateway_service_agent(self):
    self.assertEqual(
        endpoints.agentgateway_service_agent("12345"),
        "service-12345@gcp-sa-agentgateway.iam.gserviceaccount.com",
    )


if __name__ == "__main__":
  unittest.main()
