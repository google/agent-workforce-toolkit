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

"""Tests for check_apis: required APIs FAIL, recommended ones WARN."""

import types
import unittest

import check_apis
from sgplib import discovery
from sgplib import endpoints
from sgplib import report as report_mod


def _results(proj):
  rep = report_mod.Report()
  check_apis.check_apis(types.SimpleNamespace(project="p"), proj, rep)
  return rep.to_dict()["sections"][0]["results"]


def _enabled_except(*apis):
  every = endpoints.required_apis() + endpoints.recommended_apis()
  return discovery.RegionTopology(
      enabled_services={api for api in every if api not in apis}
  )


class CheckApisTest(unittest.TestCase):

  def test_everything_enabled_passes(self):
    results = _results(_enabled_except())
    self.assertTrue(all(r["status"] == "PASS" for r in results))

  def test_missing_required_api_fails_with_reason_and_command(self):
    (failure,) = [
        r
        for r in _results(_enabled_except("dns.googleapis.com"))
        if r["status"] != "PASS"
    ]
    self.assertEqual(failure["status"], "FAIL")
    self.assertEqual(failure["title"], "dns.googleapis.com is not enabled")
    self.assertEqual(
        failure["detail"], endpoints.api_reason("dns.googleapis.com")
    )
    self.assertEqual(
        failure["remediation"],
        "gcloud services enable dns.googleapis.com --project=p",
    )

  def test_each_missing_recommended_api_warns_separately(self):
    missing = ("storage.googleapis.com", "cloudresourcemanager.googleapis.com")
    warnings = [
        r for r in _results(_enabled_except(*missing)) if r["status"] == "WARN"
    ]
    self.assertEqual([r["status"] for r in warnings], ["WARN", "WARN"])
    self.assertEqual(
        sorted(r["title"].split()[0] for r in warnings), sorted(missing)
    )
    self.assertTrue(all(r["detail"] for r in warnings))

  def test_two_or_more_missing_adds_one_combined_command_last(self):
    missing = ("dns.googleapis.com", "storage.googleapis.com")
    last = _results(_enabled_except(*missing))[-1]
    self.assertEqual(last["status"], "INFO")
    self.assertEqual(last["title"], "To enable all 2 missing APIs at once:")
    self.assertEqual(
        last["detail"],
        "gcloud services enable dns.googleapis.com storage.googleapis.com"
        " --project=p",
    )

  def test_one_missing_api_has_no_combined_command(self):
    results = _results(_enabled_except("dns.googleapis.com"))
    self.assertNotIn("INFO", [r["status"] for r in results])

  def test_unreadable_service_list_skips(self):
    proj = discovery.RegionTopology(unreadable={"enabled_services"})
    (result,) = _results(proj)
    self.assertEqual(result["status"], "SKIP")


if __name__ == "__main__":
  unittest.main()
