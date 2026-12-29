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

"""Tests for check_iam and the discovery read it relies on."""

import json
import types
import unittest

import check_iam
import fakes
from sgplib import discovery
from sgplib import gcp
from sgplib import iam
from sgplib import report as report_mod
from sgplib.report import Status


def _ctx(client=None):
  return types.SimpleNamespace(project="p", region="r", client=client)


def _policy_with(grants):
  return {"bindings": [{"role": g.role, "members": [g.member]} for g in grants]}


def _results(proj):
  rep = report_mod.Report()
  check_iam.check_iam(_ctx(), proj, rep)
  return rep.to_dict()["sections"][0]["results"]


class CheckIamTest(unittest.TestCase):

  def _proj(self, policy, engine=None, unreadable=None):
    return discovery.RegionTopology(
        project_number="42",
        iam_policy=policy,
        engine=engine,
        unreadable=set(unreadable or ()),
    )

  def test_self_managed_all_grants_held_passes_without_network_or_dns_admin(
      self,
  ):
    proj = self._proj(
        _policy_with(iam.grants("42")),
        engine={"state": "ACTIVE"},
    )
    results = _results(proj)
    self.assertEqual(len(results), 9)
    self.assertTrue(all(r["status"] == "PASS" for r in results))
    titles = "\n".join(r["title"] for r in results)
    self.assertNotIn("roles/compute.networkAdmin", titles)
    self.assertNotIn("roles/dns.admin", titles)
    self.assertIn(
        "Agent Gateway Service Agent has roles/compute.networkViewer", titles
    )
    self.assertIn("Agent Gateway Service Agent has roles/dns.reader", titles)

  def test_no_engine_yet_does_not_require_network_or_dns_admin(self):
    results = _results(self._proj(_policy_with(iam.grants("42")), engine=None))
    self.assertEqual(len(results), 9)
    self.assertTrue(all(r["status"] == "PASS" for r in results))

  def test_unreadable_engine_checks_self_managed_grants_only(self):
    proj = self._proj(
        _policy_with(iam.grants("42")),
        engine=None,
        unreadable={"engine"},
    )
    results = _results(proj)
    self.assertEqual(len(results), 9)
    self.assertTrue(all(r["status"] == "PASS" for r in results))

  def test_inactive_engine_with_stale_gateway_configs_skips_managed_roles(
      self,
  ):
    proj = self._proj(
        _policy_with(iam.grants("42")),
        engine={
            "state": "INACTIVE",
            "gatewayConfigs": {"gw": {"network": "projects/p/networks/n"}},
        },
    )
    results = _results(proj)
    self.assertEqual(len(results), 9)
    self.assertTrue(all(r["status"] == "PASS" for r in results))

  def test_missing_agentgateway_dns_peering_roles_fail_with_command(self):
    held = [
        g
        for g in iam.grants("42")
        if g.role not in {"roles/compute.networkViewer", "roles/dns.reader"}
    ]
    results = _results(self._proj(_policy_with(held)))
    failures = [r for r in results if r["status"] != "PASS"]
    self.assertEqual(len(failures), 2)
    self.assertTrue(all(f["status"] == Status.FAIL.value for f in failures))
    for failure in failures:
      self.assertIn("Agent Gateway Service Agent is missing", failure["title"])
      self.assertIn("DNS peering", failure["detail"])
      self.assertIn(
          "--member=serviceAccount:"
          "service-42@gcp-sa-agentgateway.iam.gserviceaccount.com",
          failure["remediation"],
      )

  def test_missing_required_grant_fails_with_the_command(self):
    held = [
        g for g in iam.grants("42") if g.role != "roles/aiplatform.serviceAgent"
    ]
    results = _results(self._proj(_policy_with(held)))
    (failure,) = [r for r in results if r["status"] != "PASS"]
    self.assertEqual(failure["status"], Status.FAIL.value)
    self.assertIn("missing roles/aiplatform.serviceAgent", failure["title"])
    self.assertIn(
        "gcloud projects add-iam-policy-binding p", failure["remediation"]
    )
    self.assertIn(
        "--role=roles/aiplatform.serviceAgent", failure["remediation"]
    )

  def test_missing_recommended_grant_warns(self):
    held = [g for g in iam.grants("42") if g.role != "roles/aiplatform.user"]
    results = _results(self._proj(_policy_with(held)))
    (warning,) = [r for r in results if r["status"] != "PASS"]
    self.assertEqual(warning["status"], Status.WARN.value)
    self.assertEqual(
        warning["detail"], "Recommended for deploying agents in this project."
    )
    self.assertTrue(warning["remediation"].startswith("gcloud projects"))

  def test_google_managed_engine_requires_network_and_dns_admin(self):
    engine = {
        "state": "ACTIVE",
        "gatewayConfigs": {"gw": {"network": "projects/p/global/networks/n"}},
    }
    results = _results(
        self._proj(_policy_with(iam.grants("42")), engine=engine)
    )
    failures = [r for r in results if r["status"] != "PASS"]
    self.assertEqual(len(failures), 2)
    self.assertTrue(all(f["status"] == Status.FAIL.value for f in failures))
    titles = [f["title"] for f in failures]
    self.assertTrue(any("roles/compute.networkAdmin" in t for t in titles))
    self.assertTrue(any("roles/dns.admin" in t for t in titles))
    for failure in failures:
      self.assertIn("Google-managed binding", failure["detail"])
      self.assertIn("gatewayConfigs", failure["detail"])
      self.assertIn(
          "gcloud projects add-iam-policy-binding p", failure["remediation"]
      )

    full_results = _results(
        self._proj(
            _policy_with(iam.grants("42", google_managed_binding=True)),
            engine=engine,
        )
    )
    self.assertEqual(len(full_results), 11)
    self.assertTrue(all(r["status"] == "PASS" for r in full_results))

  def test_failed_google_managed_engine_still_checks_network_and_dns_admin(
      self,
  ):
    engine = {
        "state": "FAILED",
        "gatewayConfigs": {"gw": {"network": "projects/p/global/networks/n"}},
    }
    results = _results(
        self._proj(_policy_with(iam.grants("42")), engine=engine)
    )
    failures = [r for r in results if r["status"] == Status.FAIL.value]
    self.assertEqual(len(failures), 2)
    self.assertEqual(
        {f["remediation"].split("--role=")[-1] for f in failures},
        {"roles/compute.networkAdmin", "roles/dns.admin"},
    )

  def test_disabled_api_skips_and_says_how_to_enable_it(self):
    proj = discovery.RegionTopology(
        unreadable={"iam_policy"}, disabled={"iam_policy"}
    )
    (result,) = _results(proj)
    self.assertEqual(result["status"], Status.SKIP.value)
    self.assertIn("Cloud Resource Manager API is disabled", result["title"])
    self.assertIn(
        "gcloud services enable cloudresourcemanager.googleapis.com",
        result["detail"],
    )

  def test_unreadable_policy_skips(self):
    proj = discovery.RegionTopology(unreadable={"iam_policy"})
    (result,) = _results(proj)
    self.assertEqual(result["status"], Status.SKIP.value)


def _ok(data):
  return gcp.Response(200, data, json.dumps(data))


class DiscoverIamTest(unittest.TestCase):

  def test_reads_number_and_policy(self):
    policy = {"bindings": []}
    client = fakes.RecordingClient(
        get=_ok({"projectNumber": "42"}), post=_ok(policy)
    )
    proj = discovery.RegionTopology()
    discovery.discover_iam(_ctx(client), proj)
    self.assertEqual(proj.project_number, "42")
    self.assertEqual(proj.iam_policy, policy)
    self.assertEqual(client.methods(), ["GET", "POST"])
    self.assertTrue(client.calls[1][1].endswith("/projects/p:getIamPolicy"))

  def test_denied_policy_is_unreadable_and_names_the_permission(self):
    client = fakes.RecordingClient(
        get=_ok({"projectNumber": "42"}),
        post=gcp.Response(403, {"error": {"message": "denied"}}, "denied"),
    )
    proj = discovery.RegionTopology()
    discovery.discover_iam(_ctx(client), proj)
    self.assertIn("iam_policy", proj.unreadable)
    self.assertIsNone(proj.iam_policy)
    self.assertIn("resourcemanager.projects.getIamPolicy", proj.notes[0])

  def test_unreadable_project_stops_before_the_policy(self):
    client = fakes.RecordingClient(get=gcp.Response(403, None, "denied"))
    proj = discovery.RegionTopology()
    discovery.discover_iam(_ctx(client), proj)
    self.assertIn("iam_policy", proj.unreadable)
    self.assertEqual(client.methods(), ["GET"])


if __name__ == "__main__":
  unittest.main()
