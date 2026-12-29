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

"""Tests for sgplib/timeline.py."""

import unittest

import policy_changes_test as pct
from sgplib import policy_changes
from sgplib import timeline
import verdicts


def verdict_entry(
    ts,
    verdict,
    tool="process_refund",
    rationale="r",
    dry_run=False,
    engine="111",
):
  """Builds one verdict log entry, shaped like those in a live project."""
  payload = {
      "agentIdentity": (
          "principal://agents.global.org-1.system.id.goog/resources/"
          f"aiplatform/projects/1/locations/r/reasoningEngines/{engine}"
      ),
      "timestamp": ts,
      "verdict": verdict,
      "evaluations": [{
          "toolName": tool,
          "actionName": tool,
          "verdict": verdict,
          "rationale": rationale,
      }],
  }
  if dry_run:
    payload["sgpEnforcementMode"] = "DRY_RUN"
  return {"timestamp": ts, "jsonPayload": payload}


def _items(*entries):
  return [("shop", "id", verdicts.decode_entry(e)) for e in entries]


def _change(entry):
  return policy_changes.decode_entry(entry)


START = "2026-10-09T02:00:00Z"
END = "2026-10-09T06:00:00Z"
DELETED = _change(pct.delete_entry("2026-10-09T02:39:49.9Z", "cap"))
CREATED = _change(pct.create_entry("2026-10-09T03:10:24.3Z", "cap"))


class BuildPeriodsTest(unittest.TestCase):

  def test_one_period_per_change_plus_the_start(self):
    periods = timeline.build_periods([], [DELETED, CREATED], START, END)
    self.assertEqual(
        [(p.start, p.end) for p in periods],
        [
            (START, DELETED.timestamp),
            (DELETED.timestamp, CREATED.timestamp),
            (CREATED.timestamp, END),
        ],
    )
    self.assertEqual([p.change for p in periods], [None, DELETED, CREATED])
    self.assertTrue(all(not p.rows for p in periods))

  def test_verdicts_land_between_the_changes_around_them(self):
    items = _items(  # newest first
        verdict_entry("2026-10-09T03:12:19Z", "DENY", rationale="$249 over"),
        verdict_entry("2026-10-09T03:07:24Z", "ALLOW", rationale="$249 ok"),
        verdict_entry("2026-10-09T02:39:49.95Z", "ALLOW"),
        verdict_entry("2026-10-09T02:24:18Z", "DENY"),
    )
    periods = timeline.build_periods(items, [DELETED, CREATED], START, END)
    before, between, after = (p.rows for p in periods)
    self.assertEqual(before[0].counts, {"DENY": 1})
    # A verdict a fraction of a second after a change belongs after it.
    self.assertEqual(between[0].counts, {"ALLOW": 2})
    self.assertEqual(after[0].counts, {"DENY": 1})
    self.assertEqual(between[0].examples["ALLOW"][1], "$249 ok")

  def test_untimed_change_and_verdict_do_not_break_the_split(self):
    untimed_change = _change(pct.delete_entry("2026-10-09T02:30:00Z", "x"))
    untimed_change.timestamp = ""
    untimed = verdict_entry("2026-10-09T03:00:00Z", "ALLOW")
    untimed["timestamp"] = ""
    untimed["jsonPayload"]["timestamp"] = ""
    items = _items(verdict_entry("2026-10-09T03:12:19Z", "DENY"), untimed)
    periods = timeline.build_periods(
        items, [untimed_change, DELETED, CREATED], START, END
    )
    self.assertEqual([p.change for p in periods], [None, DELETED, CREATED])
    self.assertEqual(periods[0].rows[0].counts, {"ALLOW": 1})
    self.assertEqual(periods[2].rows[0].counts, {"DENY": 1})

  def test_one_example_per_outcome_the_newest(self):
    items = _items(
        verdict_entry("2026-10-09T02:30:00Z", "ALLOW", rationale="newest"),
        verdict_entry("2026-10-09T02:20:00Z", "ALLOW", rationale="older"),
        verdict_entry("2026-10-09T02:10:00Z", "DENY", rationale="denied"),
    )
    (period,) = timeline.build_periods(items, [], START, END)
    (row,) = period.rows
    self.assertEqual(row.counts, {"ALLOW": 2, "DENY": 1})
    self.assertEqual(
        row.examples,
        {
            "ALLOW": ("2026-10-09T02:30:00Z", "newest"),
            "DENY": ("2026-10-09T02:10:00Z", "denied"),
        },
    )

  def test_dry_run_is_counted_apart(self):
    items = _items(
        verdict_entry("2026-10-09T02:30:00Z", "DENY", dry_run=True),
        verdict_entry("2026-10-09T02:20:00Z", "DENY"),
    )
    (period,) = timeline.build_periods(items, [], START, END)
    self.assertEqual(period.rows[0].counts, {"DENY": 1, "DENY (DRY_RUN)": 1})

  def test_rows_per_agent_and_tool_and_the_tool_filter(self):
    items = _items(
        verdict_entry("2026-10-09T02:30:00Z", "ALLOW", tool="lookup_order"),
        verdict_entry("2026-10-09T02:20:00Z", "ALLOW"),
    )
    (period,) = timeline.build_periods(items, [], START, END)
    self.assertEqual(
        [r.tool for r in period.rows], ["lookup_order", "process_refund"]
    )
    (period,) = timeline.build_periods(
        items, [], START, END, tool="lookup_order"
    )
    self.assertEqual([r.tool for r in period.rows], ["lookup_order"])


class RenderTest(unittest.TestCase):

  def test_change_lines_counts_and_examples(self):
    items = _items(
        verdict_entry("2026-10-09T03:07:24Z", "ALLOW", rationale="$249 ok")
    )
    periods = timeline.build_periods(items, [DELETED, CREATED], START, END)
    lines = timeline.render(periods)
    self.assertEqual(
        lines,
        [
            "2026-10-09T02:00:00Z  Start of the window",
            "  No verdicts.",
            "",
            "2026-10-09T02:39:49Z  DELETED policy cap by a@example.com",
            "  shop / process_refund: 1 ALLOW",
            "    2026-10-09T03:07:24Z  ALLOW, newest of 1: $249 ok",
            "",
            "2026-10-09T03:10:24Z  CREATED policy cap by a@example.com",
            "    agent: agentregistry-00000000-0000-0000-8e84-638a630ccb7b",
            (
                "    scope: agentregistry-00000000-0000-0000-9018-47ece0d8e08c"
                "/process_refund"
            ),
            "    constraint: Deny refund requests over $100",
            "  No verdicts.",
            "",
        ],
    )

  def test_examples_are_in_time_order_with_the_time_first(self):
    items = _items(  # newest first, as the log returns them
        verdict_entry(
            "2026-10-09T05:00:53Z", "ALLOW", rationale="$54", dry_run=True
        ),
        verdict_entry(
            "2026-10-09T05:00:12.5Z", "DENY", rationale="$189", dry_run=True
        ),
        verdict_entry(
            "2026-10-09T04:58:31.123456789Z", "DENY", rationale="$189"
        ),
        verdict_entry("2026-10-09T04:15:39Z", "ALLOW", rationale="$20"),
    )
    periods = timeline.build_periods(items, [], START, END)
    lines = timeline.render(periods)
    self.assertEqual(
        lines[2:6],
        [
            "    2026-10-09T04:15:39Z  ALLOW, newest of 1: $20",
            "    2026-10-09T04:58:31Z  DENY, newest of 1: $189",
            "    2026-10-09T05:00:12Z  DENY (DRY_RUN), newest of 1: $189",
            "    2026-10-09T05:00:53Z  ALLOW (DRY_RUN), newest of 1: $54",
        ],
    )

  def test_example_says_how_many_it_stands_for(self):
    items = _items(
        verdict_entry("2026-10-09T05:00:00Z", "DENY", rationale="$189"),
        verdict_entry("2026-10-09T04:00:00Z", "DENY", rationale="$200"),
    )
    lines = timeline.render(timeline.build_periods(items, [], START, END))
    self.assertIn("  shop / process_refund: 2 DENY", lines)
    self.assertIn("    2026-10-09T05:00:00Z  DENY, newest of 2: $189", lines)
    self.assertFalse([line for line in lines if "$200" in line])

  def test_totals_add_up_every_row_by_outcome(self):
    items = _items(
        verdict_entry("2026-10-09T05:00:00Z", "DENY", dry_run=True),
        verdict_entry("2026-10-09T04:00:00Z", "ALLOW", tool="lookup_order"),
        verdict_entry("2026-10-09T03:00:00Z", "ALLOW"),
    )
    periods = timeline.build_periods(items, [DELETED, CREATED], START, END)
    self.assertEqual(
        timeline.totals(periods), {"ALLOW": 2, "DENY (DRY_RUN)": 1}
    )
    self.assertEqual(
        timeline.format_counts(timeline.totals(periods)),
        "2 ALLOW, 1 DENY (DRY_RUN)",
    )

  def test_json_shape(self):
    items = _items(verdict_entry("2026-10-09T03:07:24Z", "ALLOW"))
    periods = timeline.build_periods(items, [DELETED], START, END)
    data = periods[1].as_dict()
    self.assertEqual(data["start"], DELETED.timestamp)
    self.assertEqual(data["end"], END)
    self.assertEqual(data["change"]["action"], "DELETED")
    self.assertEqual(data["rows"][0]["counts"], {"ALLOW": 1})
    self.assertEqual(
        data["rows"][0]["examples"]["ALLOW"],
        {"timestamp": "2026-10-09T03:07:24Z", "rationale": "r"},
    )
    self.assertIsNone(periods[0].as_dict()["change"])


if __name__ == "__main__":
  unittest.main()
