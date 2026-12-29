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


"""Tests for the shared --json output helpers in sgplib/context.py."""

import io
import json
import unittest
from unittest import mock

from sgplib import context as ctx_mod


class PrintStatusTest(unittest.TestCase):

  def test_status_document_on_stdout(self):
    out = io.StringIO()
    with mock.patch("sys.stdout", out):
      ctx_mod.print_status("DELETED", policyId="p1")
    self.assertEqual(
        json.loads(out.getvalue()), {"status": "DELETED", "policyId": "p1"}
    )

  def test_json_error_is_a_status_document_on_stdout(self):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
      rc = ctx_mod.print_error(True, "boom", deleted=["x"])
    self.assertEqual(rc, 1)
    self.assertEqual(err.getvalue(), "")
    self.assertEqual(
        json.loads(out.getvalue()),
        {"status": "ERROR", "error": "boom", "deleted": ["x"]},
    )

  def test_text_error_goes_to_stderr(self):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
      rc = ctx_mod.print_error(False, "boom")
    self.assertEqual(rc, 1)
    self.assertEqual(out.getvalue(), "")
    self.assertEqual(err.getvalue(), "ERROR: boom\n")

  def test_json_confirmation_refusal_carries_extra_fields(self):
    out = io.StringIO()
    with mock.patch("sys.stdout", out):
      approved = ctx_mod.confirm_significant(
          "do it", "agents-cli sgp x", as_json=True, plan={"steps": []}
      )
    self.assertFalse(approved)
    doc = json.loads(out.getvalue())
    self.assertEqual(doc["status"], "CONFIRMATION_REQUIRED")
    self.assertEqual(doc["plan"], {"steps": []})


if __name__ == "__main__":
  unittest.main()
