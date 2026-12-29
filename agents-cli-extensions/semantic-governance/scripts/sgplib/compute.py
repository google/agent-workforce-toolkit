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

"""Compute Engine helpers shared by setup and teardown."""

from __future__ import annotations

import time
from typing import Any
import urllib.parse

from sgplib import gcp

COMPUTE_V1 = "https://compute.googleapis.com/compute/v1"


def _is_done(operation: dict[str, Any]) -> bool:
  return operation.get("status") == "DONE" or bool(operation.get("done"))


def wait_for_operation(
    client: gcp.GcpClient,
    project: str,
    op_resp: gcp.Response,
    region: str | None = None,
    timeout_s: int = 180,
    interval_s: int = 2,
) -> tuple[bool, str]:
  """Waits for the Compute Engine operation that a mutating call returned.

  Args:
    client: The authenticated client.
    project: The project that owns the operation.
    op_resp: The response to the mutating call.
    region: The operation's region, or None for a global operation.
    timeout_s: Give up after this long.
    interval_s: Seconds between polls.

  Returns:
    (True, "") once the operation is done without error, or when the response
    holds no operation to wait for. (False, message) if the call itself failed,
    the operation failed, or the wait timed out.
  """
  if not op_resp.ok:
    return False, gcp.format_http_error(op_resp, "request failed", client)
  operation = op_resp.data or {}
  op_name = operation.get("name")
  scope = f"regions/{region}" if region else "global"
  op_url = f"{COMPUTE_V1}/projects/{project}/{scope}/operations/{op_name}"
  deadline = time.monotonic() + timeout_s
  while not _is_done(operation):
    if not op_name:
      return True, ""
    if time.monotonic() >= deadline:
      return False, f"timed out waiting for operation {op_name}"
    if interval_s > 0:
      time.sleep(interval_s)
    poll = client.get(op_url, user_project=True)
    if poll.ok and poll.data:
      operation = poll.data
  if "error" in operation:
    return False, f"operation {op_name} failed: {operation['error']}"
  return True, ""


# The aggregated list pages a map, not a list, so discovery.list_pages does
# not fit it. A miss here is harmless: the network delete refuses anyway.
_MAX_AGGREGATED_PAGES = 50


def other_regions_have_subnets(
    client: gcp.GcpClient, project: str, region: str, network: str
) -> bool:
  """Returns True if the network has a subnetwork outside the region."""
  url = f"{COMPUTE_V1}/projects/{project}/aggregated/subnetworks"
  page_url = url
  for _ in range(_MAX_AGGREGATED_PAGES):
    resp = client.get(page_url, user_project=True)
    if not resp.ok or not resp.data:
      return False
    if _has_subnet_outside(resp.data.get("items") or {}, region, network):
      return True
    token = resp.data.get("nextPageToken")
    if not token:
      return False
    page_url = f"{url}?pageToken={urllib.parse.quote(token, safe='')}"
  return False


def _has_subnet_outside(
    items: dict[str, Any], region: str, network: str
) -> bool:
  for scope, scoped in items.items():
    if scope == f"regions/{region}":
      continue
    for subnet in (scoped or {}).get("subnetworks") or []:
      if gcp.basename(subnet.get("network")) == network:
        return True
  return False


def is_cidr_conflict(resp: gcp.Response) -> bool:
  """Returns True if Compute Engine rejected a subnet due to CIDR overlap."""
  if resp.status not in (400, 409):
    return False
  txt = (resp.text or "").lower()
  return (
      "overlap" in txt
      or "conflicts with" in txt
      or "reserved range" in txt
      or "ip_cidr_range_conflict" in txt
      or ("ipcidrrange" in txt and "conflict" in txt)
  )
