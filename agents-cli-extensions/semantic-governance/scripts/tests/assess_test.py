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

"""Tests for assess.py: multi-file .zip support bundle and escalation tip."""

# pylint: disable=protected-access

import argparse
import io
import json
import os
import tempfile
import unittest
from unittest import mock
import zipfile

import assess
import check_engine
import support_bundle
from sgplib import discovery as disc

_QUIET_STDOUT = mock.patch("sys.stdout", new_callable=io.StringIO)


def setUpModule():
  # Many commands here print progress; keep it out of the test log. A test
  # that checks the output patches sys.stdout itself, inside this patch.
  _QUIET_STDOUT.start()


def tearDownModule():
  _QUIET_STDOUT.stop()


def _fake_topology():
  """Returns a healthy project topology and its gateways."""
  proj = disc.RegionTopology(
      enabled_services={
          "networkservices.googleapis.com",
          "networksecurity.googleapis.com",
      },
      engine={
          "name": "projects/test-proj/locations/us-central1/sgpEngines/default"
      },
      engine_state="ACTIVE",
      engine_psc_attachment=(
          "projects/tp/regions/us-central1/serviceAttachments/sa-1"
      ),
      engine_endpoint="10.0.0.5",
      sgp_policies=[{"name": "policies/pol-1"}],
      agents=[
          {"name": "agents/ag-1", "agentId": "urn:agent:reasoningEngines:111"}
      ],
      reasoning_engines=[{"name": "reasoningEngines/111"}],
      registry_ref=(
          "//agentregistry.googleapis.com"
          "/projects/test-proj/locations/us-central1"
      ),
  )
  gw = disc.GatewayTopology(
      gateway={
          "name": (
              "projects/test-proj/locations/us-central1/agentGateways/gw-alpha"
          )
      },
      gateway_name="gw-alpha",
      vpc_name="default-vpc",
  )
  return proj, [gw]


def _make_args(**overrides):
  defaults = {
      "project": "test-proj",
      "region": "us-central1",
      "gateway_name": None,
      "color": False,
      "as_json": False,
      "support_bundle": None,
  }
  defaults.update(overrides)
  return argparse.Namespace(**defaults)


class AssessSupportBundleTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    # Both would otherwise run subprocesses and call the Agent Registry.
    for name, value in (
        ("environment", {"extension_version": "9.9.9"}),
        ("registry", {"mcp_servers": [{"display_name": "srv"}]}),
    ):
      patcher = mock.patch(f"support_bundle.{name}", return_value=value)
      patcher.start()
      self.addCleanup(patcher.stop)
    patcher = mock.patch(
        "bundle_activity.collect", return_value={"window_days": 7}
    )
    patcher.start()
    self.addCleanup(patcher.stop)
    # A real client runs gcloud for a token; the topology is faked anyway.
    patcher = mock.patch("sgplib.gcp.GcpClient")
    patcher.start()
    self.addCleanup(patcher.stop)

  def test_support_bundle_creates_valid_zip_archive(self):
    proj, gateways = _fake_topology()
    with tempfile.TemporaryDirectory() as tmpdir:
      zip_path = os.path.join(tmpdir, "custom-bundle.zip")
      args = _make_args(support_bundle=zip_path)
      stdout_buf = io.StringIO()
      stderr_buf = io.StringIO()
      with mock.patch(
          "sgplib.runner.discover_all", return_value=(proj, gateways)
      ):
        with (
            mock.patch("sys.stdout", stdout_buf),
            mock.patch("sys.stderr", stderr_buf),
        ):
          assess.run(args)

      self.assertTrue(os.path.exists(zip_path))
      self.assertIn(
          f"Support bundle written to: {zip_path}", stderr_buf.getvalue()
      )

      with zipfile.ZipFile(zip_path, "r") as zf:
        names = set(zf.namelist())
        expected = {
            "SUMMARY.txt",
            "metadata.json",
            "report.json",
            "engine.json",
            "policies.json",
            "agents.json",
            "registry.json",
            "activity.json",
            "gateways/gw-alpha.json",
        }
        self.assertEqual(names, expected)

        summary_txt = zf.read("SUMMARY.txt").decode("utf-8")
        self.assertIn("Project: test-proj", summary_txt)
        self.assertIn(
            support_bundle.PERSONAL_DATA_NOTICE, summary_txt.splitlines()[0]
        )
        self.assertIn(
            support_bundle.PERSONAL_DATA_NOTICE, stderr_buf.getvalue()
        )

        activity = json.loads(zf.read("activity.json").decode("utf-8"))
        self.assertEqual(activity["window_days"], 7)

        metadata = json.loads(zf.read("metadata.json").decode("utf-8"))
        self.assertEqual(metadata["project"], "test-proj")
        self.assertEqual(metadata["region"], "us-central1")
        self.assertEqual(metadata["cli"], "agents-cli sgp assess")
        self.assertEqual(metadata["extension_version"], "9.9.9")

        registry = json.loads(zf.read("registry.json").decode("utf-8"))
        self.assertEqual(registry["mcp_servers"][0]["display_name"], "srv")

        report_data = json.loads(zf.read("report.json").decode("utf-8"))
        self.assertIn("summary", report_data)
        self.assertIn("sections", report_data)

        engine_data = json.loads(zf.read("engine.json").decode("utf-8"))
        self.assertEqual(engine_data["engine_state"], "ACTIVE")

        gw_data = json.loads(zf.read("gateways/gw-alpha.json").decode("utf-8"))
        self.assertEqual(gw_data["gateway_name"], "gw-alpha")

  def test_support_bundle_auto_filename(self):
    proj, gateways = _fake_topology()
    with tempfile.TemporaryDirectory() as tmpdir:
      old_cwd = os.getcwd()
      try:
        os.chdir(tmpdir)
        args = _make_args(support_bundle="AUTO")
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with mock.patch(
            "sgplib.runner.discover_all", return_value=(proj, gateways)
        ):
          with (
              mock.patch("sys.stdout", stdout_buf),
              mock.patch("sys.stderr", stderr_buf),
          ):
            assess.run(args)

        created = [
            f
            for f in os.listdir(tmpdir)
            if f.startswith("sgp-support-bundle-test-proj-us-central1-")
            and f.endswith("-contains-pii.zip")
        ]
        self.assertEqual(len(created), 1)
        self.assertIn(created[0], stderr_buf.getvalue())
      finally:
        os.chdir(old_cwd)

  def test_support_bundle_stdout_paste_mode(self):
    proj, gateways = _fake_topology()
    with tempfile.TemporaryDirectory() as tmpdir:
      old_cwd = os.getcwd()
      try:
        os.chdir(tmpdir)
        args = _make_args(support_bundle="-")
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with mock.patch(
            "sgplib.runner.discover_all", return_value=(proj, gateways)
        ):
          with (
              mock.patch("sys.stdout", stdout_buf),
              mock.patch("sys.stderr", stderr_buf),
          ):
            assess.run(args)

        # Ensure no zip file was written in current directory
        zips = [f for f in os.listdir(tmpdir) if f.endswith(".zip")]
        self.assertEqual(zips, [])

        # Ensure stdout is a single valid JSON object with all sections
        payload = json.loads(stdout_buf.getvalue())
        self.assertIn("metadata", payload)
        self.assertIn("report", payload)
        self.assertIn("engine", payload)
        self.assertIn("policies", payload)
        self.assertIn("agents", payload)
        self.assertIn("gateways", payload)
        self.assertIn("gw-alpha", payload["gateways"])
      finally:
        os.chdir(old_cwd)

  def test_support_bundle_custom_path(self):
    proj, gateways = _fake_topology()
    with tempfile.TemporaryDirectory() as tmpdir:
      custom_zip = os.path.join(tmpdir, "custom-bundle.zip")
      args = _make_args(support_bundle=custom_zip)
      stderr_buf = io.StringIO()
      with mock.patch(
          "sgplib.runner.discover_all", return_value=(proj, gateways)
      ):
        with mock.patch("sys.stderr", stderr_buf):
          assess.run(args)

      self.assertTrue(os.path.isfile(custom_zip))
      self.assertIn(
          f"Support bundle written to: {custom_zip}", stderr_buf.getvalue()
      )
      with zipfile.ZipFile(custom_zip, "r") as zf:
        names = zf.namelist()
        self.assertIn("SUMMARY.txt", names)
        self.assertIn("metadata.json", names)
        self.assertIn("report.json", names)

  def test_support_bundle_write_error_reports_to_stderr(self):
    proj, gateways = _fake_topology()
    nonexistent_path = "/nonexistent_dir_for_test/bundle.zip"
    args = _make_args(support_bundle=nonexistent_path)
    stderr_buf = io.StringIO()
    with (
        mock.patch("sgplib.runner.discover_all", return_value=(proj, gateways)),
        mock.patch("sys.stdout", io.StringIO()),
        mock.patch("sys.stderr", stderr_buf),
    ):
      rc = assess.run(args)

    self.assertEqual(rc, 1)
    self.assertIn(
        f"ERROR: Failed to write support bundle '{nonexistent_path}'",
        stderr_buf.getvalue(),
    )
    self.assertNotIn("Support bundle written to", stderr_buf.getvalue())

  def test_gateway_file_names_are_safe_and_distinct(self):
    self.assertEqual(
        assess._gateway_file_names(["gw/a", "gw:a", "", "b"]),
        ["gw_a", "gw_a_1", "gateway", "b"],
    )

  def test_failing_check_prints_support_bundle_escalation_tip(self):
    empty_proj = disc.RegionTopology()
    args = _make_args(support_bundle=None)
    stdout_buf = io.StringIO()
    with mock.patch(
        "sgplib.runner.discover_all", return_value=(empty_proj, [])
    ):
      with mock.patch("sys.stdout", stdout_buf):
        rc = assess.run(args)

    self.assertNotEqual(rc, 0)
    output = stdout_buf.getvalue()
    self.assertIn("💡 Support Escalation:", output)
    self.assertIn(
        "agents-cli sgp assess --project=test-proj --region=us-central1"
        " --support-bundle",
        output,
    )

  def test_run_all_checks_returns_topology_and_report(self):
    proj, gateways = _fake_topology()
    args = _make_args()
    ctx = assess.ctx_mod.context_from_args(args)
    with mock.patch(
        "sgplib.runner.discover_all", return_value=(proj, gateways)
    ):
      ret_proj, ret_gws, rep = assess.run_all_checks(ctx)

    self.assertIs(ret_proj, proj)
    self.assertEqual(ret_gws, gateways)
    self.assertIsInstance(rep, assess.report_mod.Report)
    self.assertGreater(len(rep.to_dict().get("sections", [])), 0)

  def test_dashboard_section_follows_every_required_check(self):
    proj, gateways = _fake_topology()
    ctx = assess.ctx_mod.context_from_args(_make_args())
    with mock.patch(
        "sgplib.runner.discover_all", return_value=(proj, gateways)
    ):
      _, _, rep = assess.run_all_checks(ctx)
    names = [section["name"] for section in rep.to_dict()["sections"]]
    dashboard_at = names.index("Metrics dashboard")
    later = names[dashboard_at + 1 :]
    self.assertTrue(
        set(later) <= {"Discovery notes"},
        f"sections after the dashboard: {later}",
    )

  def test_support_bundle_sanitizes_gateway_filenames(self):
    proj, _ = _fake_topology()
    gw1 = disc.GatewayTopology(
        gateway={"name": "gw-1"}, gateway_name="gw/slash:col"
    )
    gw2 = disc.GatewayTopology(
        gateway={"name": "gw-2"}, gateway_name="gw_slash_col"
    )
    with tempfile.TemporaryDirectory() as tmpdir:
      zip_path = os.path.join(tmpdir, "bundle.zip")
      args = _make_args(support_bundle=zip_path)
      with mock.patch(
          "sgplib.runner.discover_all", return_value=(proj, [gw1, gw2])
      ):
        with (
            mock.patch("sys.stdout", io.StringIO()),
            mock.patch("sys.stderr", io.StringIO()),
        ):
          assess.run(args)

      with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        self.assertIn("gateways/gw_slash_col.json", names)
        self.assertIn("gateways/gw_slash_col_1.json", names)

  def test_support_bundle_write_error_handled_gracefully(self):
    proj, _ = _fake_topology()
    args = _make_args(support_bundle="/nonexistent_dir/impossible/bundle.zip")
    stderr_buf = io.StringIO()
    with mock.patch("sgplib.runner.discover_all", return_value=(proj, [])):
      with mock.patch("sys.stdout", io.StringIO()):
        with mock.patch("sys.stderr", stderr_buf):
          assess.run(args)
    self.assertIn(
        "ERROR: Failed to write support bundle", stderr_buf.getvalue()
    )


class CheckEngineAttachmentTest(unittest.TestCase):

  def test_skips_when_gateways_is_empty_to_avoid_duplicate_failure(self):
    proj, _ = _fake_topology()
    rep = assess.report_mod.Report()
    check_engine.check_engine_attachment(None, proj, [], rep)
    # When gateways is empty, missing gateways is already handled by
    # runner.add_missing_gateways; attachment check should not emit FAIL.
    engine_sections = [
        item
        for item in rep.to_dict().get("sections", [])
        if item.get("name") == "SGP Engine"
    ]
    self.assertEqual(engine_sections, [])

  def test_fails_when_gateways_exist_but_none_attached(self):
    proj, _ = _fake_topology()
    unattached_gw = disc.GatewayTopology(
        gateway={"name": "gw-unattached"},
        gateway_name="gw-unattached",
        psc_target="projects/other/regions/us-central1/serviceAttachments/sa-x",
    )
    rep = assess.report_mod.Report()
    check_engine.check_engine_attachment(None, proj, [unattached_gw], rep)
    self.assertEqual(rep.exit_code(), 1)


if __name__ == "__main__":
  unittest.main()
