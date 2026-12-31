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

"""The quickstart Cloud Monitoring dashboard for SGP metrics.

One dashboard per region, with a fixed id, so every command can find it
without a lookup by display name (which Cloud Monitoring doesn't keep unique).
The `managed-by` label marks a dashboard this extension created; delete and
teardown remove only a dashboard that carries it.
"""

from __future__ import annotations

import dataclasses
import json
import pathlib
from typing import Any

from . import gcp

MONITORING_V1 = "https://monitoring.googleapis.com/v1"
MANAGED_BY_LABEL = "managed-by"
MANAGED_BY_VALUE = "agents-cli-sgp"
VERSION_LABEL = "sgp-dashboard-version"
VERSION = "2"
EDITOR_ROLE = "roles/monitoring.dashboardEditor"
VIEWER_ROLE = "roles/monitoring.dashboardViewer"

_TEMPLATE = pathlib.Path(__file__).parent / "dashboards" / "quickstart.json"
_REGION_TOKEN = "{{REGION}}"

# Outcomes of delete_managed.
DELETED = "deleted"
ABSENT = "absent"
UNMANAGED = "unmanaged"


class DashboardError(Exception):
  """Raised when a Cloud Monitoring dashboard call fails."""


@dataclasses.dataclass(frozen=True)
class Lookup:
  """The result of reading the dashboard.

  `dashboard` is None when it doesn't exist or couldn't be read; `error` is
  set only in the second case, and `service_disabled` says whether the cause
  is a disabled Cloud Monitoring API.
  """

  dashboard: dict[str, Any] | None = None
  error: str | None = None
  service_disabled: bool = False


def dashboard_id(region: str) -> str:
  return f"sgp-quickstart-{region}"


def default_display_name(region: str) -> str:
  return f"Semantic Governance ({region})"


def resource_name(project: str, region: str) -> str:
  return f"projects/{project}/dashboards/{dashboard_id(region)}"


def console_url(project: str, region: str) -> str:
  return (
      "https://console.cloud.google.com/monitoring/dashboards/builder/"
      f"{dashboard_id(region)}?project={project}"
  )


def command(project: str, region: str, verb: str) -> str:
  """Returns the `metrics <verb>-dashboard` command line for the region."""
  return (
      f"agents-cli sgp metrics {verb}-dashboard --project={project}"
      f" --region={region}"
  )


def build(
    project: str, region: str, display_name: str | None = None
) -> dict[str, Any]:
  """Returns the dashboard resource for a region, ready to create."""
  template = _TEMPLATE.read_text(encoding="utf-8")
  body = json.loads(template.replace(_REGION_TOKEN, region))
  body["name"] = resource_name(project, region)
  body["displayName"] = display_name or default_display_name(region)
  body["labels"] = {MANAGED_BY_LABEL: MANAGED_BY_VALUE, VERSION_LABEL: VERSION}
  return body


def panel_count(body: dict[str, Any]) -> int:
  return len(panel_titles(body))


_PLOT_TYPE_NAMES = {
    "LINE": "line",
    "STACKED_AREA": "stacked area",
    "STACKED_BAR": "stacked bar",
    "HEATMAP": "heatmap",
}


def _chart_type(widget: dict[str, Any]) -> str:
  """Returns a readable name for the kind of chart a widget draws."""
  if "scorecard" in widget:
    return "scorecard"
  if "pieChart" in widget:
    return "pie"
  data_sets = (widget.get("xyChart") or {}).get("dataSets") or []
  plot_types = {data_set.get("plotType") for data_set in data_sets}
  if len(plot_types) == 1:
    return _PLOT_TYPE_NAMES.get(plot_types.pop(), "chart")
  return "chart"


def panels(body: dict[str, Any]) -> list[tuple[str, str]]:
  """Returns (title, chart type) for each panel, in on-screen order.

  On-screen order is row by row, top to bottom and left to right, which can
  differ from the order of the tiles in the JSON file.
  """
  tiles = (body.get("mosaicLayout") or {}).get("tiles") or []
  on_screen = sorted(tiles, key=lambda t: (t.get("yPos", 0), t.get("xPos", 0)))
  widgets = [tile.get("widget") or {} for tile in on_screen]
  return [(widget.get("title", ""), _chart_type(widget)) for widget in widgets]


def panel_titles(body: dict[str, Any]) -> list[str]:
  return [title for title, _ in panels(body)]


def is_managed(dashboard: dict[str, Any]) -> bool:
  """Returns whether this extension created the dashboard."""
  labels = dashboard.get("labels") or {}
  return labels.get(MANAGED_BY_LABEL) == MANAGED_BY_VALUE


def version_of(dashboard: dict[str, Any]) -> str | None:
  return (dashboard.get("labels") or {}).get(VERSION_LABEL)


def _url(project: str, region: str) -> str:
  return f"{MONITORING_V1}/{resource_name(project, region)}"


def _error(client: Any, resp: gcp.Response, prefix: str, role: str) -> str:
  """Formats a failed call, naming the role a 403 calls for."""
  if gcp.is_service_disabled(resp):
    return (
        f"{prefix}: the Cloud Monitoring API (monitoring.googleapis.com) is"
        " disabled in this project."
    )
  message = client.format_error(resp, prefix)
  if resp.status == 403:
    message += f"\n  Required role: {role} (or one that includes it)"
  return message


def get(client: Any, project: str, region: str) -> Lookup:
  """Reads the region's dashboard; a missing one is not an error."""
  resp = client.get(_url(project, region), user_project=True)
  if resp.ok:
    return Lookup(dashboard=resp.data or {})
  if resp.status == 404:
    return Lookup()
  return Lookup(
      error=_error(client, resp, "Could not read the dashboard", VIEWER_ROLE),
      service_disabled=gcp.is_service_disabled(resp),
  )


def create(client: Any, project: str, body: dict[str, Any]) -> bool:
  """Creates the dashboard.

  Args:
    client: The authenticated client.
    project: The project to create it in.
    body: The dashboard resource, from `build`.

  Returns:
    True if created, False if a dashboard with the same id already exists.

  Raises:
    DashboardError: The create call failed.
  """
  url = f"{MONITORING_V1}/projects/{project}/dashboards"
  resp = client.post(url, body, user_project=True)
  if resp.ok:
    return True
  if resp.status == 409:
    return False
  raise DashboardError(
      _error(client, resp, "Could not create the dashboard", EDITOR_ROLE)
  )


def delete_managed(client: Any, project: str, region: str) -> str:
  """Deletes the region's dashboard only if this extension created it.

  Reads the dashboard first, so the label rule holds even if the dashboard
  changed since the caller last looked.

  Args:
    client: The authenticated client.
    project: The project that holds the dashboard.
    region: The region the dashboard is for.

  Returns:
    DELETED, ABSENT (no dashboard has the id), or UNMANAGED (one does, but
    without the `managed-by` label, so it is left alone).

  Raises:
    DashboardError: The read or the delete failed.
  """
  lookup = get(client, project, region)
  if lookup.error:
    raise DashboardError(lookup.error)
  if lookup.dashboard is None:
    return ABSENT
  if not is_managed(lookup.dashboard):
    return UNMANAGED
  resp = client.delete(_url(project, region), user_project=True)
  if resp.ok:
    return DELETED
  if resp.status == 404:
    return ABSENT
  raise DashboardError(
      _error(client, resp, "Could not delete the dashboard", EDITOR_ROLE)
  )


def unmanaged_note(project: str, region: str) -> str:
  """Explains why a dashboard with the fixed id is left alone."""
  return (
      f"Dashboard {dashboard_id(region)} exists in project {project} but lacks"
      f" the label {MANAGED_BY_LABEL}={MANAGED_BY_VALUE}, so it was not created"
      " by this extension and is left alone."
  )
