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

"""Splits verdicts into periods at each policy change, and counts them.

A verdict entry does not say which policies the engine evaluated it against,
so the periods between policy changes are the closest the logs come to that.
The timeline shows each change as its audit entry records it, and no list of
the policies in effect: rebuilding that state from the audit log alone could
be wrong, for example when a change is older than the window.
"""

from __future__ import annotations

import bisect
import dataclasses
from typing import Any

from . import policy_changes
from . import timespec


@dataclasses.dataclass
class Row:
  """Verdict counts for one agent and tool within a period."""

  agent: str
  identity: str | None
  tool: str
  counts: dict[str, int] = dataclasses.field(default_factory=dict)
  # Outcome -> (timestamp, rationale) of the newest verdict with it.
  examples: dict[str, tuple[str, str]] = dataclasses.field(default_factory=dict)

  def as_dict(self) -> dict[str, Any]:
    return {
        "agent": self.agent,
        "agentIdentity": self.identity,
        "tool": self.tool,
        "counts": self.counts,
        "examples": {
            k: {"timestamp": t, "rationale": r}
            for k, (t, r) in self.examples.items()
        },
    }


@dataclasses.dataclass
class Period:
  """The verdicts between one policy change and the next."""

  start: str
  end: str
  change: policy_changes.PolicyChange | None
  rows: list[Row] = dataclasses.field(default_factory=list)

  def as_dict(self) -> dict[str, Any]:
    return {
        "start": self.start,
        "end": self.end,
        "change": self.change.as_dict() if self.change else None,
        "rows": [r.as_dict() for r in self.rows],
    }


def outcome(verdict: str, enforced: bool) -> str:
  """Names an outcome; dry-run verdicts are counted apart, as none blocked."""
  return verdict if enforced else f"{verdict} (DRY_RUN)"


def _empty_periods(
    changes: list[policy_changes.PolicyChange], start: str, end: str
) -> list[Period]:
  starts = [start] + [c.timestamp for c in changes]
  ends = starts[1:] + [end]
  return [Period(s, e, c) for s, e, c in zip(starts, ends, [None] + changes)]


def build_periods(
    verdicts: list[tuple[str, str | None, Any]],
    changes: list[policy_changes.PolicyChange],
    start: str,
    end: str,
    tool: str | None = None,
) -> list[Period]:
  """Splits the window at each change and counts verdicts in each period.

  Args:
    verdicts: (agent name, agent identity, decoded verdict), newest first.
    changes: Successful policy changes in the window, oldest first.
    start: Start of the window, RFC3339.
    end: End of the window, RFC3339.
    tool: Count only evaluations of this tool.

  Returns:
    One period for the start of the window, then one per change. A change
    without a readable time cannot be placed, so it does not split the window.
    A verdict without a readable time is counted in the first period.
  """
  changes = [c for c in changes if timespec.parse_or_none(c.timestamp)]
  periods = _empty_periods(changes, start, end)
  starts = [timespec.parse_timestamp(p.start) for p in periods]
  rows: list[dict[tuple[str, str], Row]] = [{} for _ in periods]
  for agent, identity, verdict in verdicts:
    when = timespec.sort_key(verdict.timestamp)
    index = max(bisect.bisect_right(starts, when) - 1, 0)
    for evaluation in verdict.evaluations:
      name = evaluation.tool or evaluation.action or "(no tool)"
      if tool and name != tool:
        continue
      row = rows[index].setdefault(
          (agent, name), Row(agent=agent, identity=identity, tool=name)
      )
      key = outcome(evaluation.verdict or verdict.verdict, verdict.was_enforced)
      row.counts[key] = row.counts.get(key, 0) + 1
      row.examples.setdefault(
          key, (verdict.timestamp, evaluation.rationale or "(no rationale)")
      )
  for period, by_key in zip(periods, rows):
    period.rows = [by_key[k] for k in sorted(by_key)]
  return periods


def format_counts(counts: dict[str, int]) -> str:
  """Formats outcome counts the same way everywhere: `2 ALLOW, 1 DENY`."""
  return ", ".join(f"{n} {k}" for k, n in sorted(counts.items()))


def totals(periods: list[Period]) -> dict[str, int]:
  """Sums the outcome counts of every row in every period."""
  out: dict[str, int] = {}
  for period in periods:
    for row in period.rows:
      for key, n in row.counts.items():
        out[key] = out.get(key, 0) + n
  return out


def _render_period(period: Period) -> list[str]:
  """Renders the change that starts a period, then its counts and examples."""
  if period.change:
    out = policy_changes.render_change(period.change)
  else:
    out = [f"{timespec.to_seconds(period.start)}  Start of the window"]
  if not period.rows:
    return out + ["  No verdicts.", ""]
  for row in period.rows:
    out.append(f"  {row.agent} / {row.tool}: {format_counts(row.counts)}")
    by_time = sorted(
        row.examples.items(), key=lambda item: timespec.sort_key(item[1][0])
    )
    for key, (when, rationale) in by_time:
      newest_of = f"newest of {row.counts[key]}"
      out.append(
          f"    {timespec.to_seconds(when)}  {key}, {newest_of}: {rationale}"
      )
  return out + [""]


def render(periods: list[Period]) -> list[str]:
  """Renders each period: its change, then a count line per agent and tool."""
  out = []
  for period in periods:
    out.extend(_render_period(period))
  return out
