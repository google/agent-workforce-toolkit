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

"""Tests for sgplib.plan: framed blocks and the --plan table."""

import io
import unittest
from unittest import mock

from sgplib import plan as plan_mod


def _capture(fn, *args):
  out = io.StringIO()
  with mock.patch("sys.stdout", out):
    fn(*args)
  return out.getvalue().splitlines()


class PrintFramedTest(unittest.TestCase):

  def test_layout_with_minimum_width(self):
    lines = _capture(plan_mod.print_framed, "T", [["  a"], [], ["  b"]])
    rule, thin = "=" * 64, "-" * 64
    self.assertEqual(lines, ["", rule, "  T", rule, "  a", thin, "  b", rule])

  def test_rules_widen_to_the_widest_line(self):
    long_line = "  " + "x" * 90
    lines = _capture(plan_mod.print_framed, "T", [["  a"], [long_line]])
    rules = [line for line in lines if line and set(line) <= {"=", "-"}]
    self.assertEqual({len(rule) for rule in rules}, {len(long_line)})


class PrintPlanTest(unittest.TestCase):

  def _plan(self, *resources):
    return {
        "project": "p",
        "region": "r",
        "resources": [
            {"resource": kind, "name": name, "action": action}
            for kind, name, action in resources
        ],
    }

  def test_layout(self):
    lines = _capture(
        plan_mod.print_plan,
        "Some Plan",
        self._plan(("Dashboard", "d-1", "CREATE")),
        ["  Note : n"],
    )
    row = f"  {'Dashboard':<24} {'d-1':<32} CREATE"
    # The row is the widest line (the columns' minimum widths exceed 64).
    rule, thin = "=" * len(row), "-" * len(row)
    self.assertEqual(
        lines,
        [
            "",
            rule,
            "  Some Plan",
            rule,
            "  Project : p",
            "  Region  : r",
            thin,
            f"  {'Resource Type':<24} {'Resolved Name':<32} Action",
            thin,
            row,
            thin,
            "  Note : n",
            rule,
        ],
    )

  def test_long_name_keeps_actions_aligned_and_rules_enclose_it(self):
    long_name = "sgp-private-zone-us-central1 (us-central1.internal.sgp.local.)"
    lines = _capture(
        plan_mod.print_plan,
        "P",
        self._plan(
            ("Private DNS Zone", long_name, "CREATE"),
            ("Dashboard", "d-1", "REUSE"),
        ),
    )
    heading = next(line for line in lines if "Resource Type" in line)
    action_col = heading.index("Action")
    long_row = next(line for line in lines if long_name in line)
    short_row = next(line for line in lines if "d-1" in line)
    self.assertEqual(long_row.index("CREATE"), action_col)
    self.assertEqual(short_row.index("REUSE"), action_col)
    rules = [line for line in lines if line and set(line) <= {"=", "-"}]
    self.assertEqual({len(rule) for rule in rules}, {len(long_row)})


if __name__ == "__main__":
  unittest.main()
