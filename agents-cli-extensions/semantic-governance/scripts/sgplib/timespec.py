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

"""Parsing for the `--since` flag, shared by the `verdicts` and `metrics`.

Both namespaces look backwards over a window and both default wide, because a
narrow window on a low-traffic project is indistinguishable from a broken
setup.
"""

from __future__ import annotations

import datetime
import re

_DURATION = re.compile(r"^(\d+)([mhd])$")
_UNIT_SECONDS = {"m": 60, "h": 3600, "d": 86400}


def parse_since(
    spec: str, now: datetime.datetime | None = None
) -> tuple[str, datetime.datetime]:
  """Turns `30m` / `2h` / `7d` into an RFC3339 start time.

  Args:
    spec: A duration like `90m`, `12h`, `7d`, or an RFC3339 timestamp.
    now: Reference time, for tests.

  Returns:
    (rfc3339_string, datetime) for the start of the window.

  Raises:
    ValueError: If the value is neither a duration nor RFC3339-looking.
  """
  spec = spec.strip()
  base = now or datetime.datetime.now(datetime.timezone.utc)
  if base.tzinfo is None:
    base = base.replace(tzinfo=datetime.timezone.utc)
  match = _DURATION.match(spec)
  if not match:
    if "T" in spec:
      iso_spec = spec[:-1] + "+00:00" if spec.endswith("Z") else spec
      try:
        parsed = datetime.datetime.fromisoformat(iso_spec)
      except ValueError as exc:
        raise ValueError(
            f"Cannot read '{spec}'. Use a duration like 30m, 12h or 7d, or an"
            " RFC3339 timestamp."
        ) from exc
      if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
      else:
        parsed = parsed.astimezone(datetime.timezone.utc)
      if spec.endswith("Z"):
        formatted = spec
      else:
        formatted = (
            parsed.strftime("%Y-%m-%dT%H:%M:%S.") + f"{parsed.microsecond:06d}Z"
            if parsed.microsecond
            else parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
        )
      return formatted, parsed
    raise ValueError(
        f"Cannot read '{spec}'. Use a duration like 30m, 12h or 7d, or an"
        " RFC3339 timestamp."
    )
  amount, unit = int(match.group(1)), match.group(2)
  start = base - datetime.timedelta(seconds=amount * _UNIT_SECONDS[unit])
  return start.strftime("%Y-%m-%dT%H:%M:%SZ"), start


def parse_timestamp(value: str) -> datetime.datetime:
  """Reads an RFC3339 log timestamp; digits past microseconds are dropped.

  Log timestamps carry from zero to nine fractional digits, so they do not
  sort correctly as strings.

  Args:
    value: An RFC3339 timestamp, for example `2026-10-09T02:15:24.405331522Z`.

  Returns:
    The time in UTC.

  Raises:
    ValueError: If the value is not an RFC3339 timestamp.
  """
  parsed = datetime.datetime.fromisoformat(value)
  if parsed.tzinfo is None:
    return parsed.replace(tzinfo=datetime.timezone.utc)
  return parsed.astimezone(datetime.timezone.utc)


def to_seconds(value: str | None) -> str:
  """Shortens an RFC3339 timestamp to whole seconds in UTC, for display."""
  try:
    return parse_timestamp(value or "").strftime("%Y-%m-%dT%H:%M:%SZ")
  except ValueError:
    return value or "(no time)"


def parse_or_none(value: str | None) -> datetime.datetime | None:
  """Reads an RFC3339 timestamp; returns None if it is missing or unreadable."""
  try:
    return parse_timestamp(value or "")
  except ValueError:
    return None


def sort_key(value: str | None) -> datetime.datetime:
  """Orders timestamps by time; an unreadable one sorts as the oldest."""
  return parse_or_none(value) or datetime.datetime.min.replace(
      tzinfo=datetime.timezone.utc
  )
