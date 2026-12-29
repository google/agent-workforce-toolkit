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

"""Tests for sgplib/logread.py."""

import types
import unittest
from unittest import mock

from sgplib import gcp
from sgplib import logread


class _LogClient:
  """Answers entries:list POSTs with pages chosen by a function of the body."""

  def __init__(self, answer):
    self._answer = answer
    self.bodies = []

  def post(self, url, body, user_project=False):
    del user_project
    self.bodies.append((url, body))
    return self._answer(body)

  def format_error(self, resp, prefix):
    return f"{prefix}: HTTP {resp.status}"


def _ok(entries, token=None):
  data = {"entries": entries}
  if token:
    data["nextPageToken"] = token
  return gcp.Response(200, data, "{}")


def _ctx(client):
  return types.SimpleNamespace(project="p", region="r", client=client)


class ReadLogTest(unittest.TestCase):

  def test_follows_pages_until_the_limit(self):
    client = _LogClient(lambda body: _ok([{"n": 1}, {"n": 2}], token="next"))
    entries, err = logread.read_log(_ctx(client), "f", 3)
    self.assertIsNone(err)
    self.assertEqual(len(entries), 3)
    self.assertEqual(client.bodies[1][1]["pageToken"], "next")

  def test_request_body(self):
    client = _LogClient(lambda body: _ok([]))
    logread.read_log(_ctx(client), "f", 5000)
    url, body = client.bodies[0]
    self.assertEqual(url, logread.LOGGING_URL)
    self.assertEqual(
        body,
        {
            "resourceNames": ["projects/p"],
            "filter": "f",
            "orderBy": "timestamp desc",
            "pageSize": 1000,
        },
    )

  def test_error_is_reported_with_the_entries_read_before_it(self):
    pages = iter([_ok([{"n": 1}], token="t"), gcp.Response(403, None, "no")])
    client = _LogClient(lambda body: next(pages))
    entries, err = logread.read_log(_ctx(client), "f", 5)
    self.assertEqual(entries, [{"n": 1}])
    self.assertIn("Could not read the log: HTTP 403", err)

  def test_pages_raise_with_the_given_prefix(self):
    client = _LogClient(lambda body: gcp.Response(403, None, "denied"))
    with self.assertRaisesRegex(logread.LogReadError, "^Verdicts: HTTP 403"):
      list(logread.pages(_ctx(client), "f", 10, "Verdicts"))

  def test_an_empty_page_with_a_token_is_followed(self):
    pages = iter([_ok([], token="t"), _ok([{"n": 1}])])
    client = _LogClient(lambda body: next(pages))
    entries, err = logread.read_log(_ctx(client), "f", 5)
    self.assertIsNone(err)
    self.assertEqual(entries, [{"n": 1}])
    self.assertEqual(client.bodies[1][1]["pageSize"], 5)

  def test_page_count_is_bounded(self):
    client = _LogClient(lambda body: _ok([], token="t"))
    with mock.patch.object(logread, "MAX_PAGES", 3):
      entries, err = logread.read_log(_ctx(client), "f", 5)
    self.assertEqual(entries, [])
    self.assertIn("stopped after 3 pages", err)
    self.assertEqual(len(client.bodies), 3)


class ReadLimitReportTest(unittest.TestCase):

  def test_reports_the_oldest_entry_and_whether_the_limit_was_hit(self):
    entries = [{"timestamp": "b"}, {"timestamp": "a"}]
    self.assertEqual(
        logread.read_limit_report(entries, 2),
        {"read": 2, "oldest_read": "a", "read_limit_reached": True},
    )
    self.assertFalse(
        logread.read_limit_report(entries, 3)["read_limit_reached"]
    )
    self.assertIsNone(logread.read_limit_report([], 3)["oldest_read"])

  def test_note_only_when_the_limit_was_reached(self):
    report = logread.read_limit_report(
        [{"timestamp": "2026-10-09T02:15:24.4Z"}], 1
    )
    self.assertEqual(
        logread.read_limit_note(report, "verdicts"),
        "Read limit of 1 verdicts reached; nothing older than"
        " 2026-10-09T02:15:24Z was read.",
    )
    report = logread.read_limit_report([], 1)
    self.assertIsNone(logread.read_limit_note(report, "verdicts"))


class SgpStatusLogFilterTest(unittest.TestCase):

  def test_queries_status_and_legacy_logs_parenthesized(self):
    f = logread.sgp_status_log_filter("my-proj")
    self.assertEqual(
        f,
        '(logName="projects/my-proj/logs/semantic-governance-policy-status"'
        ' OR logName="projects/my-proj/logs/semantic-governance-policy")',
    )
    self.assertNotIn("resource.type", f)


if __name__ == "__main__":
  unittest.main()
