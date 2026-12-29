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

"""A tiny PASS/FAIL/WARN reporting framework for the SGP setup assessor."""

from __future__ import annotations

import dataclasses
import enum
import json
import sys
from typing import Any


class Status(enum.Enum):
  """The outcome of a single check (or an informational line)."""

  PASS = "PASS"
  FAIL = "FAIL"
  WARN = "WARN"
  INFO = "INFO"
  SKIP = "SKIP"


_COLOR = {
    Status.PASS: "\033[32m",
    Status.FAIL: "\033[31m",
    Status.WARN: "\033[33m",
    Status.INFO: "\033[36m",
    Status.SKIP: "\033[90m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"


@dataclasses.dataclass
class Result:
  """One line of the report: a status, a title, and optional detail."""

  status: Status
  title: str
  detail: str = ""
  remediation: str | None = None


class Report:
  """Collects results into ordered, named sections and renders them."""

  def __init__(self) -> None:
    self._by_section: dict[str, list[Result]] = {}
    self._counts: dict[Status, int] | None = None

  def section(self, name: str) -> None:
    """Registers a section (idempotent), preserving first-seen order."""
    self._by_section.setdefault(name, [])

  def add(
      self,
      section: str,
      status: Status,
      title: str,
      detail: str = "",
      remediation: str | None = None,
  ) -> None:
    """Appends a result to a section."""
    self.section(section)
    self._by_section[section].append(Result(status, title, detail, remediation))
    self._counts = None

  def counts(self) -> dict[Status, int]:
    """Returns a tally of results by status."""
    if self._counts is not None:
      return dict(self._counts)
    tally = {status: 0 for status in Status}
    for results in self._by_section.values():
      for result in results:
        tally[result.status] += 1
    self._counts = tally
    return dict(self._counts)

  def exit_code(self) -> int:
    """Returns 1 if any check FAILed, else 0."""
    return 1 if self.counts()[Status.FAIL] else 0

  def render_text(self, color: bool | None = None) -> str:
    """Renders the whole report as human-readable text.

    Args:
      color: Force color on/off. When None, color is used only if stdout is a
        TTY.

    Returns:
      The rendered report.
    """
    use_color = sys.stdout.isatty() if color is None else color
    lines: list[str] = []
    for name, results in self._by_section.items():
      if not results:
        continue
      header = f"== {name} =="
      lines.append(_BOLD + header + _RESET if use_color else header)
      for result in results:
        lines.append(self._render_result(result, use_color))
      lines.append("")
    lines.append(self._render_summary(use_color))
    return "\n".join(lines)

  def _render_result(self, result: Result, use_color: bool) -> str:
    tag = f"[{result.status.value}]"
    if use_color:
      tag = _COLOR[result.status] + tag + _RESET
    line = f"  {tag} {result.title}"
    if result.detail:
      line += f"\n         {result.detail}"
    if result.remediation and result.status in (Status.FAIL, Status.WARN):
      line += f"\n         -> fix: {result.remediation}"
    return line

  def _render_summary(self, use_color: bool) -> str:
    """Renders the one-line verdict + status tally."""
    tally = self.counts()
    parts = []
    for status in (
        Status.PASS,
        Status.FAIL,
        Status.WARN,
        Status.INFO,
        Status.SKIP,
    ):
      label = f"{tally[status]} {status.value.lower()}"
      if use_color and tally[status]:
        label = _COLOR[status] + label + _RESET
      parts.append(label)
    verdict = "SETUP OK" if tally[Status.FAIL] == 0 else "PROBLEMS FOUND"
    if use_color:
      color = _COLOR[Status.PASS if tally[Status.FAIL] == 0 else Status.FAIL]
      verdict = _BOLD + color + verdict + _RESET
    return f"{verdict}   (" + ", ".join(parts) + ")"

  def to_dict(self) -> dict[str, Any]:
    """Returns a JSON-serializable representation of the report."""
    tally = {k.value: v for k, v in self.counts().items()}
    sections = []
    for name, results in self._by_section.items():
      sections.append({
          "name": name,
          "results": [
              {
                  "status": r.status.value,
                  "title": r.title,
                  "detail": r.detail,
                  "remediation": r.remediation,
              }
              for r in results
          ],
      })
    return {
        "summary": tally,
        "ok": self.counts()[Status.FAIL] == 0,
        "sections": sections,
    }

  def render_json(self) -> str:
    """Renders the report as indented JSON."""
    return json.dumps(self.to_dict(), indent=2)
