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

"""Framed text blocks: the --plan output and the setup summary."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

_MIN_WIDTH = 64
# Table columns grow past these minimums so a long name never pushes the
# Action column out of line.
_MIN_TYPE_WIDTH = 24
_MIN_NAME_WIDTH = 32


def print_framed(title: str, sections: Sequence[Sequence[str]]) -> None:
  """Prints a title and sections of lines inside rules that fit them.

  Every rule is as wide as the widest line in the block (at least
  `_MIN_WIDTH`), so the frame always encloses its contents. A thick rule opens
  the block, follows the title, and closes it; a thin rule separates sections.
  Empty sections are skipped.

  Args:
    title: The block's title.
    sections: Groups of lines; each line should start with a two-space indent.
  """
  sections = [list(section) for section in sections if section]
  lines = [f"  {title}"] + [line for section in sections for line in section]
  width = max([_MIN_WIDTH] + [len(line) for line in lines])
  rule, thin_rule = "=" * width, "-" * width
  print(f"\n{rule}")
  print(f"  {title}")
  print(rule)
  for index, section in enumerate(sections):
    if index:
      print(thin_rule)
    print("\n".join(section))
  print(rule)


def _table(resources: Sequence[dict[str, str]]) -> tuple[str, list[str]]:
  """Returns the heading and the rows of the resource table, aligned."""
  type_width = max([_MIN_TYPE_WIDTH] + [len(r["resource"]) for r in resources])
  name_width = max([_MIN_NAME_WIDTH] + [len(r["name"]) for r in resources])

  def row(kind: str, name: str, action: str) -> str:
    return f"  {kind:<{type_width}} {name:<{name_width}} {action}"

  heading = row("Resource Type", "Resolved Name", "Action")
  rows = [row(r["resource"], r["name"], r["action"]) for r in resources]
  return heading, rows


def print_plan(
    title: str, plan: dict[str, Any], details: Sequence[str] = ()
) -> None:
  """Prints a framed plan: project and region, resource table, details.

  Callers print prose (warnings, notes, next steps) after the frame.

  Args:
    title: The plan's title, for example "SGP Setup Execution Plan".
    plan: A dict with `project`, `region`, and `resources`, a list of dicts
      with `resource`, `name`, and `action`.
    details: Optional lines shown in their own section below the table.
  """
  heading, rows = _table(plan.get("resources", []))
  location = [
      f"  Project : {plan['project']}",
      f"  Region  : {plan['region']}",
  ]
  print_framed(title, [location, [heading], rows, details])
