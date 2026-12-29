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

"""Tests for sgplib.timespec: the shared `--since` parser."""

import datetime
import unittest

from sgplib import timespec


class TimespecTest(unittest.TestCase):
  NOW = datetime.datetime(2026, 8, 21, 12, 0, 0, tzinfo=datetime.timezone.utc)

  def test_durations(self):
    self.assertEqual(
        timespec.parse_since("90m", self.NOW)[0], "2026-08-21T10:30:00Z"
    )
    self.assertEqual(
        timespec.parse_since("7d", self.NOW)[0], "2026-08-14T12:00:00Z"
    )

  def test_rfc3339_with_fractional_seconds_and_whitespace(self):
    ts = "2026-08-21T03:21:45.511664Z"
    raw, parsed = timespec.parse_since(f"  {ts}  ")
    self.assertEqual(raw, ts)
    self.assertEqual(parsed.year, 2026)
    self.assertEqual(parsed.microsecond, 511664)

  def test_rfc3339_with_offset(self):
    ts = "2026-08-21T05:21:45+02:00"
    formatted, parsed = timespec.parse_since(ts)
    self.assertEqual(formatted, "2026-08-21T03:21:45Z")
    self.assertEqual(parsed.year, 2026)
    self.assertEqual(parsed.hour, 3)
    self.assertEqual(parsed.tzinfo, datetime.timezone.utc)

  def test_naive_now_normalized_to_utc(self):
    naive_now = datetime.datetime(2026, 8, 21, 12, 0, 0)
    formatted, parsed = timespec.parse_since("2h", naive_now)
    self.assertEqual(formatted, "2026-08-21T10:00:00Z")
    self.assertEqual(parsed.tzinfo, datetime.timezone.utc)

  def test_bad_value_raises_valueerror(self):
    with self.assertRaises(ValueError):
      timespec.parse_since("lastweek")


class TimestampTest(unittest.TestCase):

  def test_nanoseconds_compare_by_time(self):
    earlier = timespec.parse_timestamp("2026-10-09T02:00:00Z")
    later = timespec.parse_timestamp("2026-10-09T02:00:00.405331522Z")
    self.assertLess(earlier, later)
    self.assertEqual(later.tzinfo, datetime.timezone.utc)

  def test_to_seconds(self):
    self.assertEqual(
        timespec.to_seconds("2026-10-09T02:15:24.405331522Z"),
        "2026-10-09T02:15:24Z",
    )
    self.assertEqual(timespec.to_seconds(None), "(no time)")
    self.assertEqual(timespec.to_seconds("soon"), "soon")


if __name__ == "__main__":
  unittest.main()
