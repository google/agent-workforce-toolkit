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

"""Tests for the metrics dashboard: its discovery and its assess check."""

import json
import types
import unittest

import check_dashboard
import fakes
from sgplib import dashboard
from sgplib import discovery
from sgplib import gcp
from sgplib import report as report_mod

_DENIED = gcp.Response(
    403, {"error": {"message": "Permission denied"}}, "Permission denied"
)
_DISABLED = gcp.Response(403, None, "SERVICE_DISABLED")


def _ctx(client=None):
  return types.SimpleNamespace(
      project="p", region="us-east1", client=client or fakes.RecordingClient()
  )


def _labels(**labels):
  return {"name": "x", "labels": labels}


def _managed(version=dashboard.VERSION):
  return _labels(**{
      dashboard.MANAGED_BY_LABEL: dashboard.MANAGED_BY_VALUE,
      dashboard.VERSION_LABEL: version,
  })


def _results(proj):
  """Runs the check and returns its results as dicts."""
  rep = report_mod.Report()
  check_dashboard.check_dashboard(_ctx(), proj, rep)
  sections = rep.to_dict()["sections"]
  return [result for section in sections for result in section["results"]]


def _only_result(proj):
  (result,) = _results(proj)
  return result


class DiscoverDashboardTest(unittest.TestCase):
  """Discovery records the dashboard, its absence, or why it is unreadable."""

  def _discover(self, response):
    """Reads only the dashboard into a fresh topology."""
    routes = {dashboard.MONITORING_V1: response} if response else {}
    proj = discovery.RegionTopology()
    discovery.discover_dashboard(_ctx(fakes.UrlFakeClient(routes)), proj)
    return proj

  def test_found(self):
    found = _managed()
    proj = self._discover(gcp.Response(200, found, json.dumps(found)))
    self.assertEqual(proj.dashboard, found)
    self.assertNotIn("dashboard", proj.unreadable)

  def test_absent(self):
    proj = self._discover(None)
    self.assertIsNone(proj.dashboard)
    self.assertNotIn("dashboard", proj.unreadable)
    self.assertFalse([n for n in proj.notes if "dashboard" in n])

  def test_unreadable(self):
    proj = self._discover(_DENIED)
    self.assertIn("dashboard", proj.unreadable)
    self.assertNotIn("dashboard", proj.disabled)
    self.assertTrue([n for n in proj.notes if dashboard.VIEWER_ROLE in n])

  def test_api_disabled(self):
    proj = self._discover(_DISABLED)
    self.assertIn("dashboard", proj.disabled)


class CheckDashboardTest(unittest.TestCase):
  """The check informs; it never WARNs or FAILs."""

  def test_current_version_passes_with_link(self):
    proj = discovery.RegionTopology(dashboard=_managed())
    result = _only_result(proj)
    self.assertEqual(result["status"], "PASS")
    self.assertIn(dashboard.console_url("p", "us-east1"), result["detail"])

  def test_missing_is_info_with_create_command(self):
    result = _only_result(discovery.RegionTopology())
    self.assertEqual(result["status"], "INFO")
    self.assertIn(
        "agents-cli sgp metrics create-dashboard --project=p --region=us-east1",
        result["detail"],
    )

  def test_older_version_is_info_with_delete_then_create(self):
    result = _only_result(discovery.RegionTopology(dashboard=_managed("1")))
    self.assertEqual(result["status"], "INFO")
    self.assertIn("older version (1; current 2)", result["title"])
    detail = result["detail"]
    self.assertLess(
        detail.index("delete-dashboard"), detail.index("create-dashboard")
    )

  def test_unlabelled_dashboard_is_info(self):
    result = _only_result(discovery.RegionTopology(dashboard=_labels()))
    self.assertEqual(result["status"], "INFO")
    self.assertIn("not created by agents-cli sgp", result["title"])

  def test_unreadable_is_skip(self):
    proj = discovery.RegionTopology(unreadable={"dashboard"})
    self.assertEqual(_only_result(proj)["status"], "SKIP")

  def test_api_disabled_says_so(self):
    proj = discovery.RegionTopology(
        unreadable={"dashboard"}, disabled={"dashboard"}
    )
    result = _only_result(proj)
    self.assertEqual(result["status"], "SKIP")
    self.assertIn("API is disabled", result["title"])
    self.assertNotIn("No SGP metrics dashboard", result["title"])


if __name__ == "__main__":
  unittest.main()
