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

"""Collects recent engine activity for the support bundle.

Four views over the last week: the policy changes made in the region (from
the audit log), how policy changes rolled out to the engine, the most recent
verdicts for each agent, and the metrics summary.
Each section reports its own error instead of failing the bundle.
"""

from __future__ import annotations

import datetime
from typing import Any

import metrics
import verdicts
from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import logread
from sgplib import policy_changes

WINDOW_DAYS = 7
# A project that changed nothing this week still gets some history.
MIN_POLICY_SETS = 7
_MAX_POLICY_SET_ENTRIES = 300
VERDICTS_PER_AGENT = 10


def _iso(when: datetime.datetime) -> str:
  return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def _log(project: str) -> str:
  # No resource.type: entries moved from "global" to "generic_node".
  return f'logName="projects/{project}/logs/{verdicts.LOG_ID}"'


def _status(entry: dict[str, Any]) -> dict[str, Any]:
  payload = entry.get("jsonPayload") or {}
  return {
      "timestamp": entry.get("timestamp"),
      "targetEtag": payload.get("targetEtag"),
      "podDistributionsPercentages": payload.get("podDistributionsPercentages"),
      "totalPods": payload.get("totalPods"),
  }


def policy_sets(
    entries: list[dict[str, Any]], since: str
) -> tuple[list[dict[str, Any]], int]:
  """Summarizes rollouts of new policy sets, oldest first.

  Args:
    entries: Rollout entries that carry `policyData`, newest first.
    since: The start of the window, RFC3339.

  Returns:
    (policy sets, changes): every set first rolled out since `since`, or the
    newest MIN_POLICY_SETS if that is more; and how many times the set
    changed within the window. A repeated entry for the same set is one set.
  """
  sets: list[dict[str, Any]] = []
  for entry in reversed(entries):
    data = (entry.get("jsonPayload") or {}).get("policyData") or {}
    if sets and sets[-1]["etag"] == data.get("etag"):
      continue
    sets.append({
        "timestamp": entry.get("timestamp"),
        "etag": data.get("etag"),
        "policies": len(data.get("semanticGovernancePolicies") or []),
    })
  in_window = [s for s in sets if (s["timestamp"] or "") >= since]
  changes = sum(1 for i, s in enumerate(sets) if i and s in in_window)
  return sets[-max(len(in_window), MIN_POLICY_SETS) :], changes


def _days_without_status(
    ctx: ctx_mod.Context, now: datetime.datetime
) -> list[str]:
  """Returns the UTC dates in the window with no rollout status entry."""
  missing = []
  today = now.replace(hour=0, minute=0, second=0, microsecond=0)
  for back in range(WINDOW_DAYS, -1, -1):
    start = today - datetime.timedelta(days=back)
    end = min(start + datetime.timedelta(days=1), now)
    found, err = logread.read_log(
        ctx,
        f"{_log(ctx.project)} AND NOT jsonPayload.verdict:*"
        f' AND timestamp>="{_iso(start)}" AND timestamp<"{_iso(end)}"',
        1,
    )
    if not found and not err:
      missing.append(start.date().isoformat())
  return missing


def rollouts(ctx: ctx_mod.Context, now: datetime.datetime) -> dict[str, Any]:
  """Reports the latest rollout status and the policy sets rolled out."""
  since = _iso(now - datetime.timedelta(days=WINDOW_DAYS))
  latest, err = logread.read_log(
      ctx, f"{_log(ctx.project)} AND NOT jsonPayload.verdict:*", 1
  )
  if err:
    return {"error": err}
  sets_filter = f"{_log(ctx.project)} AND jsonPayload.policyData:*"
  entries, err = logread.read_log(
      ctx, f'{sets_filter} AND timestamp>="{since}"', _MAX_POLICY_SET_ENTRIES
  )
  # Searching before the window scans the whole retention period, which is
  # slow, so do it only when the window alone is too short a history.
  if not err and len(entries) <= MIN_POLICY_SETS:
    older, err = logread.read_log(
        ctx, f'{sets_filter} AND timestamp<"{since}"', MIN_POLICY_SETS
    )
    entries += older
  if err:
    return {"error": err}
  sets, changes = policy_sets(entries, since)
  return {
      "since": since,
      "latest_status": _status(latest[0]) if latest else None,
      "policy_set_changes": changes,
      "policy_sets": sets,
      "days_without_rollout_status": _days_without_status(ctx, now),
  }


def group_verdicts(
    entries: list[dict[str, Any]], engines: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[str]]:
  """Keeps the newest VERDICTS_PER_AGENT verdicts for each agent.

  Args:
    entries: Verdict log entries, newest first.
    engines: Reasoning engines, to name each agent and to find the silent.

  Returns:
    (agents, silent): each agent with its verdicts, newest agent activity
    first; and the deployed agents with no verdict among `entries`.
  """
  names = disc.display_names_by_basename(engines)
  by_identity: dict[str, dict[str, Any]] = {}
  for entry in entries:
    identity = (entry.get("jsonPayload") or {}).get("agentIdentity") or ""
    group = by_identity.setdefault(
        identity,
        {
            "agent": disc.agent_name(identity, names) or None,
            "identity": identity or None,
            "verdicts": [],
        },
    )
    if len(group["verdicts"]) < VERDICTS_PER_AGENT:
      verdict = verdicts.decode_entry(entry).as_dict()
      verdict.pop("tokenBreakdown", None)
      group["verdicts"].append(verdict)
  seen = {disc.engine_id_from_identity(i) for i in by_identity}
  silent = sorted(n for engine_id, n in names.items() if engine_id not in seen)
  return list(by_identity.values()), silent


def recent_verdicts(
    ctx: ctx_mod.Context,
    now: datetime.datetime,
    engines: list[dict[str, Any]],
) -> dict[str, Any]:
  """Reports up to VERDICTS_PER_AGENT recent verdicts for each agent."""
  since = _iso(now - datetime.timedelta(days=WINDOW_DAYS))
  entries, err = logread.read_log(
      ctx, verdicts.build_filter(ctx.project, since), verdicts.MAX_VERDICTS_READ
  )
  if err:
    return {"error": err}
  agents, silent = group_verdicts(entries, engines)
  return {
      "since": since,
      "verdicts_read": len(entries),
      "oldest_read": entries[-1].get("timestamp") if entries else None,
      "read_limit_reached": len(entries) >= verdicts.MAX_VERDICTS_READ,
      "agents": agents,
      "agents_without_verdicts": silent,
  }


def recent_policy_changes(
    ctx: ctx_mod.Context, now: datetime.datetime
) -> dict[str, Any]:
  """Reports the policy changes in the region, oldest first, as recorded.

  Agent and MCP server ids are left as ids; registry.json names them.

  Args:
    ctx: The run context.
    now: The end of the window.

  Returns:
    The changes and how much of the audit log was read, or an error.
  """
  since = _iso(now - datetime.timedelta(days=WINDOW_DAYS))
  changes, report, err = policy_changes.read_changes(ctx, since)
  if err:
    return {"error": err}
  return {"since": since, "changes": [c.as_dict() for c in changes], **report}


def metrics_summary(
    ctx: ctx_mod.Context, now: datetime.datetime
) -> dict[str, Any]:
  since = _iso(now - datetime.timedelta(days=WINDOW_DAYS))
  summary, err = metrics.collect(ctx, since, _iso(now))
  if err:
    return {"error": err}
  return {"since": since, **summary.as_dict()}


def collect(
    ctx: ctx_mod.Context, engines: list[dict[str, Any]]
) -> dict[str, Any]:
  """Returns policy changes, rollouts, verdicts and metrics for the week."""
  now = datetime.datetime.now(datetime.timezone.utc)
  return {
      "window_days": WINDOW_DAYS,
      "policy_changes": recent_policy_changes(ctx, now),
      "rollouts": rollouts(ctx, now),
      "verdicts": recent_verdicts(ctx, now, engines),
      "metrics": metrics_summary(ctx, now),
  }
