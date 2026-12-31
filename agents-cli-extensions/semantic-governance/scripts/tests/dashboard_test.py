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

"""Tests for sgplib.dashboard: building, reading, creating, deleting."""

import json
import unittest

import fakes
from sgplib import dashboard
from sgplib import gcp

_DISABLED = gcp.Response(
    403,
    None,
    '{"error": {"status": "PERMISSION_DENIED", "details": [{"reason":'
    ' "SERVICE_DISABLED"}]}}',
)
_DENIED = gcp.Response(
    403, {"error": {"message": "Permission denied"}}, "Permission denied"
)


def managed_dashboard(version=dashboard.VERSION):
  return {
      "name": dashboard.resource_name("p", "us-east1"),
      "labels": {
          dashboard.MANAGED_BY_LABEL: dashboard.MANAGED_BY_VALUE,
          dashboard.VERSION_LABEL: version,
      },
  }


def _ok(data):
  return gcp.Response(200, data, json.dumps(data))


class BuildTest(unittest.TestCase):
  """The dashboard body built from the JSON file."""

  def setUp(self):
    super().setUp()
    self.body = dashboard.build("p", "europe-west4")

  def test_id_is_fixed_per_region(self):
    self.assertEqual(
        dashboard.dashboard_id("us-east1"), "sgp-quickstart-us-east1"
    )
    self.assertEqual(
        dashboard.resource_name("p", "us-east1"),
        "projects/p/dashboards/sgp-quickstart-us-east1",
    )

  def test_resource_name_pins_the_id(self):
    self.assertEqual(
        self.body["name"], "projects/p/dashboards/sgp-quickstart-europe-west4"
    )

  def test_region_replaced_everywhere(self):
    text = json.dumps(self.body)
    self.assertNotIn("{{REGION}}", text)
    self.assertNotIn("us-central1", text)
    self.assertIn('location=\\"europe-west4\\"', text)

  def test_default_display_name(self):
    self.assertEqual(
        self.body["displayName"], "Semantic Governance (europe-west4)"
    )

  def test_custom_display_name(self):
    body = dashboard.build("p", "europe-west4", display_name="Mine")
    self.assertEqual(body["displayName"], "Mine")

  def test_both_labels(self):
    self.assertEqual(dashboard.VERSION, "2")
    self.assertEqual(
        self.body["labels"],
        {"managed-by": "agents-cli-sgp", "sgp-dashboard-version": "2"},
    )

  def test_twelve_panels(self):
    self.assertEqual(dashboard.panel_count(self.body), 12)

  def test_panel_titles_follow_the_on_screen_layout(self):
    body = {
        "mosaicLayout": {
            "tiles": [
                {"yPos": 4, "widget": {"title": "second row"}},
                {"xPos": 6, "widget": {"title": "top right"}},
                {"widget": {"title": "top left"}},
            ]
        }
    }
    self.assertEqual(
        dashboard.panel_titles(body), ["top left", "top right", "second row"]
    )

  def test_chart_types(self):
    def tile(widget):
      return {"widget": {"title": "t", **widget}}

    def xy(*plot_types):
      return {"xyChart": {"dataSets": [{"plotType": p} for p in plot_types]}}

    body = {
        "mosaicLayout": {
            "tiles": [
                tile({"scorecard": {}}),
                tile({"pieChart": {}}),
                tile(xy("LINE", "LINE")),
                tile(xy("STACKED_BAR")),
                tile(xy("LINE", "STACKED_AREA")),
            ]
        }
    }
    self.assertEqual(
        [chart for _, chart in dashboard.panels(body)],
        ["scorecard", "pie", "line", "stacked bar", "chart"],
    )

  def test_shipped_panels_start_with_the_top_row(self):
    self.assertEqual(
        dashboard.panel_titles(self.body)[:4],
        [
            "Evaluations / min (total)",
            "Denied evaluations / min",
            "Requests / min (total)",
            "Verdict distribution",
        ],
    )

  def _widget_by_title(self, title):
    for tile in self.body["mosaicLayout"]["tiles"]:
      widget = tile["widget"]
      if widget.get("title") == title:
        return widget
    self.fail(f"widget {title!r} not found")

  def test_enforcing_evaluation_widgets_exclude_policy_dry_run(self):
    expected_titles = [
        "Evaluations / min (total)",
        "Denied evaluations / min",
        "Evaluations by verdict",
        "Verdict distribution",
    ]
    for title in expected_titles:
      widget = self._widget_by_title(title)
      if "scorecard" in widget:
        filters = [
            widget["scorecard"]["timeSeriesQuery"]["timeSeriesFilter"]["filter"]
        ]
      elif "xyChart" in widget:
        filters = [
            ds["timeSeriesQuery"]["timeSeriesFilter"]["filter"]
            for ds in widget["xyChart"]["dataSets"]
        ]
      else:
        filters = [
            ds["timeSeriesQuery"]["timeSeriesFilter"]["filter"]
            for ds in widget["pieChart"]["dataSets"]
        ]
      for flt in filters:
        self.assertIn(
            'metric.type="aiplatform.googleapis.com/semantic_governance/'
            'evaluation_count"',
            flt,
            title,
        )
        self.assertIn('metric.label."policy_dry_run"!=true', flt, title)
    for title in dashboard.panel_titles(self.body):
      self.assertNotIn("ALLOW vs DENY", title)

  def test_latency_buckets_use_30_seconds_not_30000(self):
    widget = self._widget_by_title("Evaluation latency distribution (buckets)")
    queries = {
        ds["legendTemplate"]: ds["timeSeriesQuery"]["prometheusQuery"]
        for ds in widget["xyChart"]["dataSets"]
    }
    self.assertNotIn("30000", json.dumps(self.body))
    self.assertIn('le="30"', queries[">30s"])
    self.assertIn('le="30"', queries["5-30s"])

  def test_requests_by_egress_type_groups_dynamically(self):
    widget = self._widget_by_title("Requests by intercepted egress type")
    data_sets = widget["xyChart"]["dataSets"]
    self.assertEqual(len(data_sets), 1)
    ds = data_sets[0]
    ts_filter = ds["timeSeriesQuery"]["timeSeriesFilter"]
    self.assertNotIn('"OTHER"', ts_filter["filter"])
    self.assertNotIn('"LLM"', ts_filter["filter"])
    self.assertEqual(
        ts_filter["aggregation"]["groupByFields"],
        ['metric.label."request_type"'],
    )
    self.assertEqual(ds["legendTemplate"], "${metric.labels.request_type}")

  def test_console_url(self):
    self.assertEqual(
        dashboard.console_url("p", "us-east1"),
        "https://console.cloud.google.com/monitoring/dashboards/builder/"
        "sgp-quickstart-us-east1?project=p",
    )


class LabelsTest(unittest.TestCase):
  """Reading the labels that mark and version the dashboard."""

  def test_managed(self):
    self.assertTrue(dashboard.is_managed(managed_dashboard()))

  def test_unlabelled_is_not_managed(self):
    self.assertFalse(dashboard.is_managed({"name": "x"}))

  def test_other_owner_is_not_managed(self):
    self.assertFalse(dashboard.is_managed({"labels": {"managed-by": "other"}}))

  def test_version(self):
    self.assertEqual(dashboard.version_of(managed_dashboard("7")), "7")
    self.assertIsNone(dashboard.version_of({}))


class GetTest(unittest.TestCase):
  """Reading the dashboard distinguishes found, absent, and unreadable."""

  def test_found(self):
    client = fakes.RecordingClient(get=_ok(managed_dashboard()))
    lookup = dashboard.get(client, "p", "us-east1")
    self.assertEqual(lookup.dashboard, managed_dashboard())
    self.assertIsNone(lookup.error)
    self.assertEqual(
        client.calls[0][1],
        "https://monitoring.googleapis.com/v1/projects/p/dashboards/"
        "sgp-quickstart-us-east1",
    )

  def test_404_is_absent_not_an_error(self):
    lookup = dashboard.get(fakes.RecordingClient(), "p", "us-east1")
    self.assertIsNone(lookup.dashboard)
    self.assertIsNone(lookup.error)

  def test_403_names_the_viewer_role(self):
    lookup = dashboard.get(fakes.RecordingClient(get=_DENIED), "p", "us-east1")
    self.assertIsNone(lookup.dashboard)
    self.assertIn(dashboard.VIEWER_ROLE, lookup.error)
    self.assertFalse(lookup.service_disabled)

  def test_disabled_api_is_named(self):
    lookup = dashboard.get(
        fakes.RecordingClient(get=_DISABLED), "p", "us-east1"
    )
    self.assertTrue(lookup.service_disabled)
    self.assertIn("monitoring.googleapis.com", lookup.error)
    self.assertIn("disabled", lookup.error)


class CreateTest(unittest.TestCase):
  """Creating posts the body to the collection; the body pins the id."""

  def test_request(self):
    client = fakes.RecordingClient(post=_ok({}))
    body = dashboard.build("p", "us-east1")
    self.assertTrue(dashboard.create(client, "p", body))
    method, url, sent = client.calls[0]
    self.assertEqual(method, "POST")
    self.assertEqual(
        url, "https://monitoring.googleapis.com/v1/projects/p/dashboards"
    )
    self.assertEqual(
        sent["name"], "projects/p/dashboards/sgp-quickstart-us-east1"
    )
    self.assertEqual(sent, body)

  def test_409_means_it_already_exists(self):
    client = fakes.RecordingClient(post=gcp.Response(409, None, "exists"))
    self.assertFalse(
        dashboard.create(client, "p", dashboard.build("p", "us-east1"))
    )

  def test_403_names_the_editor_role(self):
    client = fakes.RecordingClient(post=_DENIED)
    with self.assertRaises(dashboard.DashboardError) as cm:
      dashboard.create(client, "p", dashboard.build("p", "us-east1"))
    self.assertIn(dashboard.EDITOR_ROLE, str(cm.exception))


class DeleteManagedTest(unittest.TestCase):
  """Deleting honors the label rule."""

  def test_deletes_a_managed_dashboard(self):
    client = fakes.RecordingClient(get=_ok(managed_dashboard()), delete=_ok({}))
    outcome = dashboard.delete_managed(client, "p", "us-east1")
    self.assertEqual(outcome, dashboard.DELETED)
    self.assertEqual(client.methods(), ["GET", "DELETE"])
    self.assertTrue(client.calls[1][1].endswith("/sgp-quickstart-us-east1"))

  def test_absent(self):
    client = fakes.RecordingClient()
    outcome = dashboard.delete_managed(client, "p", "us-east1")
    self.assertEqual(outcome, dashboard.ABSENT)
    self.assertEqual(client.methods(), ["GET"])

  def test_id_without_the_label_is_left_alone(self):
    client = fakes.RecordingClient(get=_ok({"name": "x", "labels": {}}))
    outcome = dashboard.delete_managed(client, "p", "us-east1")
    self.assertEqual(outcome, dashboard.UNMANAGED)
    self.assertEqual(client.methods(), ["GET"])

  def test_delete_403_names_the_editor_role(self):
    client = fakes.RecordingClient(get=_ok(managed_dashboard()), delete=_DENIED)
    with self.assertRaises(dashboard.DashboardError) as cm:
      dashboard.delete_managed(client, "p", "us-east1")
    self.assertIn(dashboard.EDITOR_ROLE, str(cm.exception))

  def test_unreadable_raises(self):
    client = fakes.RecordingClient(get=_DENIED)
    with self.assertRaises(dashboard.DashboardError) as cm:
      dashboard.delete_managed(client, "p", "us-east1")
    self.assertIn(dashboard.VIEWER_ROLE, str(cm.exception))
    self.assertEqual(client.methods(), ["GET"])

  def test_unmanaged_note_names_the_label(self):
    note = dashboard.unmanaged_note("p", "us-east1")
    self.assertIn("managed-by=agents-cli-sgp", note)
    self.assertIn("sgp-quickstart-us-east1", note)


if __name__ == "__main__":
  unittest.main()
