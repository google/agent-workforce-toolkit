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

"""Reads Cloud Logging entries through entries:list, newest first."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from sgplib import context as ctx_mod
from sgplib import timespec

LOGGING_URL = "https://logging.googleapis.com/v2/entries:list"

# The largest page entries:list accepts.
MAX_PAGE_SIZE = 1000
# A search that runs out of time returns an empty page with a token, so the
# number of pages is bounded rather than the number of entries alone.
MAX_PAGES = 100

# Policy-sync status and `policyData` rollout entries moved to the dedicated
# `semantic-governance-policy-status` log; older entries remain in the legacy
# `semantic-governance-policy` log until they expire.
SGP_STATUS_LOG_ID = "semantic-governance-policy-status"
SGP_LEGACY_LOG_ID = "semantic-governance-policy"


def sgp_status_log_filter(project: str) -> str:
  """Returns the Cloud Logging logName filter for SGP engine status logs.

  Queries both the dedicated `semantic-governance-policy-status` log and the
  legacy `semantic-governance-policy` log without restricting `resource.type`,
  so both post-migration and older entries remain readable.

  Args:
    project: Consumer project id.

  Returns:
    A parenthesized `logName` OR clause ready to combine with `AND`.
  """
  return (
      f'(logName="projects/{project}/logs/{SGP_STATUS_LOG_ID}"'
      f' OR logName="projects/{project}/logs/{SGP_LEGACY_LOG_ID}")'
  )


class LogReadError(Exception):
  """A page could not be read; the message is ready to show."""


def pages(
    ctx: ctx_mod.Context,
    log_filter: str,
    page_size: int,
    error_prefix: str = "Could not read the log",
) -> Iterator[list[dict[str, Any]]]:
  """Yields each page of matching entries, newest first.

  Args:
    ctx: The run context.
    log_filter: A Cloud Logging filter expression.
    page_size: Entries per page, capped at MAX_PAGE_SIZE.
    error_prefix: Leads the error message when a page fails.

  Yields:
    The entries of one page.

  Raises:
    LogReadError: If a page could not be read, or after MAX_PAGES pages.
  """
  page_token = None
  for _ in range(MAX_PAGES):
    body: dict[str, Any] = {
        "resourceNames": [f"projects/{ctx.project}"],
        "filter": log_filter,
        "orderBy": "timestamp desc",
        "pageSize": min(page_size, MAX_PAGE_SIZE),
    }
    if page_token:
      body["pageToken"] = page_token
    resp = ctx.client.post(LOGGING_URL, body, user_project=True)
    if not resp.ok:
      raise LogReadError(ctx.client.format_error(resp, error_prefix))
    data = resp.data or {}
    entries = data.get("entries") or []
    yield entries
    # Every page after the first must repeat the same body plus the token.
    page_token = data.get("nextPageToken")
    if not page_token:
      return
  raise LogReadError(
      f"{error_prefix}: stopped after {MAX_PAGES} pages; try a shorter --since."
  )


def read_log(
    ctx: ctx_mod.Context, log_filter: str, max_entries: int
) -> tuple[list[dict[str, Any]], str | None]:
  """Reads raw log entries, newest first, up to `max_entries`.

  Args:
    ctx: The run context.
    log_filter: A Cloud Logging filter expression.
    max_entries: The most entries to read.

  Returns:
    The entries, and an error note if a page failed (with the entries read
    before it).
  """
  entries: list[dict[str, Any]] = []
  try:
    for page in pages(ctx, log_filter, max_entries):
      entries.extend(page)
      if len(entries) >= max_entries:
        break
  except LogReadError as e:
    return entries, str(e)
  return entries[:max_entries], None


def read_limit_report(
    entries: list[dict[str, Any]], max_entries: int
) -> dict[str, Any]:
  """Says how much was read, so a capped read is not mistaken for complete."""
  return {
      "read": len(entries),
      "oldest_read": entries[-1].get("timestamp") if entries else None,
      "read_limit_reached": len(entries) >= max_entries,
  }


def read_limit_note(report: dict[str, Any], what: str) -> str | None:
  """Says where a capped read stopped, or None if the read was complete."""
  if not report.get("read_limit_reached"):
    return None
  return (
      f"Read limit of {report['read']} {what} reached; nothing older than"
      f" {timespec.to_seconds(report['oldest_read'])} was read."
  )
