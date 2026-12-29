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

"""Tests for the `dryrun` namespace: the enforcement-mode metadata toggle."""

# pylint: disable=protected-access

import argparse
import contextlib
import io
import json
import unittest
from unittest import mock

import dryrun
import fakes
from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import gcp


class DryRunMetadataTest(unittest.TestCase):
  """The toggle rewrites a whole metadata map, so preservation is the risk."""

  LIVE = {
      "name": "projects/p/locations/r/authzExtensions/sgp-extension-e2e",
      "metadata": {
          "apigee-response-body": "true",
          "apigee-extension-processor": "id0",
          "apigee-request-body": "true",
      },
  }

  def test_enabling_preserves_the_unrelated_apigee_keys(self):
    # ?updateMask=metadata replaces the entire map. Dropping the apigee keys
    # would break request processing on the extension.
    out = dryrun.next_metadata(self.LIVE, enable=True)
    self.assertEqual(out["sgpEnforcementMode"], "DRY_RUN")
    self.assertEqual(out["apigee-request-body"], "true")
    self.assertEqual(out["apigee-response-body"], "true")
    self.assertEqual(out["apigee-extension-processor"], "id0")

  def test_disabling_removes_the_key_rather_than_blanking_it(self):
    on = dict(self.LIVE, metadata=dict(self.LIVE["metadata"]))
    on["metadata"]["sgpEnforcementMode"] = "DRY_RUN"
    out = dryrun.next_metadata(on, enable=False)
    self.assertNotIn("sgpEnforcementMode", out)
    self.assertEqual(len(out), 3)

  def test_the_source_extension_is_not_mutated(self):
    dryrun.next_metadata(self.LIVE, enable=True)
    self.assertNotIn("sgpEnforcementMode", self.LIVE["metadata"])

  def test_absent_key_means_enforcing(self):
    self.assertIsNone(dryrun.current_mode(self.LIVE))
    self.assertEqual(
        dryrun.current_mode({"metadata": {"sgpEnforcementMode": "DRY_RUN"}}),
        "DRY_RUN",
    )

  def test_extension_with_no_metadata_at_all(self):
    self.assertEqual(
        dryrun.next_metadata({}, enable=True),
        {"sgpEnforcementMode": "DRY_RUN"},
    )


_EXT_PREFIX = "projects/test-proj/locations/us-central1/authzExtensions/"
_EXT_NAME = _EXT_PREFIX + "sgp-extension"
_SGP_SERVICE = "sgp-service.us-central1.internal.sgp.local"
_APIGEE_KEYS = {
    "apigee-response-body": "true",
    "apigee-extension-processor": "id0",
    "apigee-request-body": "true",
}


def _extension(name=_EXT_NAME, dry_run=False, service=_SGP_SERVICE):
  metadata = dict(_APIGEE_KEYS)
  if dry_run:
    metadata["sgpEnforcementMode"] = "DRY_RUN"
  return {"name": name, "service": service, "metadata": metadata}


def _other_extension(short_name="other"):
  return _extension(
      name=_EXT_PREFIX + short_name, service="authz.corp.example.com"
  )


def _listing(*extensions):
  return gcp.Response(200, {"authzExtensions": list(extensions)}, "")


class _PatchRecordingClient(fakes.UrlFakeClient):
  """Answers GETs by URL substring and records every GET URL and PATCH."""

  def __init__(self, by_substring, patch_response=None):
    super().__init__(by_substring)
    self._patch_response = patch_response or gcp.Response(200, {}, "{}")
    self.gets = []
    self.patches = []

  def get(self, url, user_project=False):
    self.gets.append(url)
    return super().get(url, user_project)

  def patch(self, url, body, user_project=False):
    del user_project
    self.patches.append((url, body))
    return self._patch_response


def _make_ctx(client, as_json=False):
  return ctx_mod.Context(
      project="test-proj",
      region="us-central1",
      gateway_name=None,
      client=client,
      as_json=as_json,
  )


class ResolveExtensionTest(unittest.TestCase):

  def _resolve(self, list_response, wanted=None):
    client = _PatchRecordingClient({"authzExtensions": list_response})
    return dryrun.resolve_extension(_make_ctx(client), wanted)

  def test_single_extension_resolves_against_networkservices_v1(self):
    ext = _extension()
    self.assertEqual(self._resolve(_listing(ext)), (ext, disc.NETSERVICES_V1))

  def test_listing_failure_is_an_error(self):
    with self.assertRaisesRegex(dryrun.Error, "Could not list authz"):
      self._resolve(gcp.Response(403, None, "denied"))

  def test_no_extensions_is_an_error(self):
    with self.assertRaisesRegex(dryrun.Error, r"No SGP authz extension.*none"):
      self._resolve(_listing())

  def test_the_only_sgp_extension_is_chosen_whatever_its_name(self):
    sgp = _extension(name=_EXT_PREFIX + "custom-sgp-ext")
    found, _ = self._resolve(_listing(_other_extension(), sgp))
    self.assertEqual(found, sgp)

  def test_a_region_with_only_non_sgp_extensions_is_an_error(self):
    with self.assertRaisesRegex(
        dryrun.Error, r"No SGP authz extension.*found: other\)"
    ):
      self._resolve(_listing(_other_extension()))

  def test_sgp_extension_is_preferred_among_several_sgp_extensions(self):
    ext = _extension()
    extra = _extension(name=_EXT_PREFIX + "sgp-extension-2")
    found, _ = self._resolve(_listing(extra, ext))
    self.assertEqual(found, ext)

  def test_several_sgp_extensions_without_the_default_need_a_name(self):
    first = _extension(name=_EXT_PREFIX + "sgp-a")
    second = _extension(name=_EXT_PREFIX + "sgp-b")
    with self.assertRaisesRegex(
        dryrun.Error, r"2 SGP authz extensions.*\(sgp-a, sgp-b\).*--extension"
    ):
      self._resolve(_listing(first, second))

  def test_named_extension_is_chosen_among_several(self):
    ext = _extension(name=_EXT_PREFIX + "sgp-b")
    found, _ = self._resolve(
        _listing(_extension(), ext, _other_extension()), wanted="sgp-b"
    )
    self.assertEqual(found, ext)

  def test_named_non_sgp_extension_is_refused(self):
    with self.assertRaisesRegex(dryrun.Error, "'other' is not SGP's"):
      self._resolve(_listing(_extension(), _other_extension()), wanted="other")

  def test_named_extension_that_does_not_exist_lists_what_was_found(self):
    with self.assertRaisesRegex(dryrun.Error, "Found: sgp-extension"):
      self._resolve(_listing(_extension()), wanted="missing")


class DryRunToggleExecutionTest(unittest.TestCase):

  def _make_args(self, **overrides):
    """Returns parsed-args defaults for these tests, updated by overrides."""
    defaults = {
        "project": "test-proj",
        "region": "us-central1",
        "gateway_name": None,
        "color": False,
        "as_json": False,
        "extension": None,
        "no_wait": False,
        "yes": True,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)

  def _run(self, command, client, **arg_overrides):
    args = self._make_args(**arg_overrides)
    out = io.StringIO()
    err = io.StringIO()
    with mock.patch(
        "sgplib.context.context_from_args",
        return_value=_make_ctx(client, as_json=args.as_json),
    ):
      with contextlib.redirect_stdout(out):
        with contextlib.redirect_stderr(err):
          rc = command(args)
    return rc, out.getvalue(), err.getvalue()

  def test_all_confirmation_flag_aliases_accepted_on_enable_and_disable(self):
    for subcmd in ("enable", "disable"):
      for flag in ("-y", "--yes", "--auto-approve"):
        with self.subTest(subcmd=subcmd, flag=flag):
          parser = argparse.ArgumentParser()
          sub = parser.add_subparsers(dest="ns")
          dryrun.register(sub)
          args = parser.parse_args(
              ["dryrun", subcmd, "--project=p", "--region=r", flag]
          )
          self.assertTrue(args.yes)

  def test_main_parser_registers_identical_subcommands(self):
    main_parser = argparse.ArgumentParser()
    dryrun._configure_subcommands(main_parser)
    reg_parser = argparse.ArgumentParser()
    sub = reg_parser.add_subparsers(dest="ns")
    dryrun.register(sub)

    for subcmd in ("status", "enable", "disable"):
      m_args = main_parser.parse_args([subcmd, "--project=p", "--region=r"])
      r_args = reg_parser.parse_args(
          ["dryrun", subcmd, "--project=p", "--region=r"]
      )
      self.assertEqual(m_args.dryrun_command, r_args.dryrun_command)
      self.assertEqual(m_args.func, r_args.func)

  def test_enable_and_disable_refuse_without_yes_in_non_tty(self):
    for subcmd, func, dry_run in (
        ("enable", dryrun.run_enable, False),
        ("disable", dryrun.run_disable, True),
    ):
      with self.subTest(subcmd=subcmd):
        client = _PatchRecordingClient(
            {"authzExtensions": _listing(_extension(dry_run=dry_run))}
        )
        with mock.patch("sys.stdin.isatty", return_value=False):
          rc, _, err = self._run(func, client, yes=False)

        self.assertEqual(rc, 1)
        self.assertEqual(client.patches, [])
        self.assertIn("requires confirmation", err)
        self.assertIn("--yes (or -y)", err)

  def test_enable_and_disable_prompt_on_tty_and_abort_on_n(self):
    for subcmd, func, dry_run in (
        ("enable", dryrun.run_enable, False),
        ("disable", dryrun.run_disable, True),
    ):
      with self.subTest(subcmd=subcmd):
        client = _PatchRecordingClient(
            {"authzExtensions": _listing(_extension(dry_run=dry_run))}
        )
        with mock.patch("sys.stdin", io.StringIO("n\n")):
          with mock.patch("sys.stdin.isatty", return_value=True):
            rc, _, err = self._run(func, client, yes=False)

        self.assertEqual(rc, 1)
        self.assertEqual(client.patches, [])
        self.assertIn("Confirm this action?", err)
        self.assertIn("Aborted.", err)

  def test_enable_and_disable_prompt_on_tty_and_proceed_on_y(self):
    for subcmd, func, dry_run in (
        ("enable", dryrun.run_enable, False),
        ("disable", dryrun.run_disable, True),
    ):
      with self.subTest(subcmd=subcmd):
        client = _PatchRecordingClient(
            {"authzExtensions": _listing(_extension(dry_run=dry_run))}
        )
        with mock.patch("sys.stdin", io.StringIO("y\n")):
          with mock.patch("sys.stdin.isatty", return_value=True):
            rc, _, err = self._run(func, client, yes=False)

        self.assertEqual(rc, 0)
        self.assertEqual(len(client.patches), 1)
        self.assertIn("Confirm this action?", err)

  def test_enable_and_disable_refuse_without_yes_in_non_tty_json(self):
    for subcmd, func, dry_run in (
        ("enable", dryrun.run_enable, False),
        ("disable", dryrun.run_disable, True),
    ):
      with self.subTest(subcmd=subcmd):
        client = _PatchRecordingClient(
            {"authzExtensions": _listing(_extension(dry_run=dry_run))}
        )
        with mock.patch("sys.stdin.isatty", return_value=False):
          rc, out, _ = self._run(func, client, yes=False, as_json=True)

        self.assertEqual(rc, 1)
        self.assertEqual(client.patches, [])
        doc = json.loads(out)
        self.assertEqual(doc.get("status"), "CONFIRMATION_REQUIRED")
        self.assertIn("requires confirmation", doc.get("error", ""))

  def test_json_never_prompts_even_on_a_tty(self):
    client = _PatchRecordingClient({"authzExtensions": _listing(_extension())})
    with (
        mock.patch("sys.stdin.isatty", return_value=True),
        mock.patch.object(dryrun.ctx_mod, "ask_yes_no") as ask,
    ):
      rc, out, _ = self._run(dryrun.run_enable, client, yes=False, as_json=True)

    self.assertEqual(rc, 1)
    ask.assert_not_called()
    self.assertEqual(client.patches, [])
    self.assertEqual(json.loads(out)["status"], "CONFIRMATION_REQUIRED")

  def test_enable_patches_only_the_metadata_and_keeps_the_apigee_keys(self):
    client = _PatchRecordingClient({"authzExtensions": _listing(_extension())})
    rc, out, _ = self._run(dryrun.run_enable, client)

    self.assertEqual(rc, 0)
    self.assertEqual(len(client.patches), 1)
    url, body = client.patches[0]
    self.assertEqual(
        url, f"{disc.NETSERVICES_V1}/{_EXT_NAME}?updateMask=metadata"
    )
    self.assertEqual(
        body, {"metadata": dict(_APIGEE_KEYS, sgpEnforcementMode="DRY_RUN")}
    )
    self.assertIn("Patched sgp-extension", out)

  def test_already_in_the_requested_state_does_not_patch(self):
    client = _PatchRecordingClient({"authzExtensions": _listing(_extension())})
    rc, out, _ = self._run(dryrun.run_disable, client)

    self.assertEqual(rc, 0)
    self.assertEqual(client.patches, [])
    self.assertIn("Already enforcing", out)

  def test_enable_does_not_touch_a_non_sgp_extension(self):
    client = _PatchRecordingClient(
        {"authzExtensions": _listing(_other_extension())}
    )
    rc, _, err = self._run(dryrun.run_enable, client)

    self.assertEqual(rc, 1)
    self.assertEqual(client.patches, [])
    self.assertIn("No SGP authz extension", err)

  def test_failed_patch_exits_1(self):
    client = _PatchRecordingClient(
        {"authzExtensions": _listing(_extension())},
        patch_response=gcp.Response(403, None, "denied"),
    )
    rc, _, err = self._run(dryrun.run_enable, client)

    self.assertEqual(rc, 1)
    self.assertIn("could not update sgp-extension (HTTP 403)", err)

  def test_enable_waits_for_the_operation(self):
    op_name = "projects/test-proj/locations/us-central1/operations/op-1"
    client = _PatchRecordingClient(
        {
            "operations/op-1": gcp.Response(200, {"done": True}, ""),
            "authzExtensions": _listing(_extension()),
        },
        patch_response=gcp.Response(200, {"name": op_name}, ""),
    )
    rc, out, _ = self._run(dryrun.run_enable, client)

    self.assertEqual(rc, 0)
    self.assertIn(f"{disc.NETSERVICES_V1}/{op_name}", client.gets)
    self.assertIn("Patched sgp-extension", out)
    self.assertIn("Dry-run is ON", out)

  def test_enable_fails_when_the_operation_fails(self):
    op_name = "projects/test-proj/locations/us-central1/operations/op-1"
    failed_op = {"done": True, "error": {"code": 9, "message": "boom"}}
    client = _PatchRecordingClient(
        {
            "operations/op-1": gcp.Response(200, failed_op, ""),
            "authzExtensions": _listing(_extension()),
        },
        patch_response=gcp.Response(200, {"name": op_name}, ""),
    )
    rc, out, err = self._run(dryrun.run_enable, client)

    self.assertEqual(rc, 1)
    self.assertIn("Updating sgp-extension failed", err)
    self.assertIn("boom", err)
    self.assertNotIn("Patched", out)
    self.assertNotIn("Dry-run is ON", out)

  def test_patch_that_returns_the_resource_is_not_polled(self):
    updated = _extension(dry_run=True)
    client = _PatchRecordingClient(
        {"authzExtensions": _listing(_extension())},
        patch_response=gcp.Response(200, updated, ""),
    )
    rc, out, _ = self._run(dryrun.run_enable, client)

    self.assertEqual(rc, 0)
    self.assertEqual(len(client.gets), 1)  # The listing only.
    self.assertIn("Dry-run is ON", out)

  def test_no_wait_reports_the_operation_without_polling(self):
    op_name = "projects/test-proj/locations/us-central1/operations/op-1"
    client = _PatchRecordingClient(
        {"authzExtensions": _listing(_extension())},
        patch_response=gcp.Response(200, {"name": op_name}, ""),
    )
    rc, out, _ = self._run(dryrun.run_enable, client, no_wait=True)

    self.assertEqual(rc, 0)
    self.assertEqual(len(client.gets), 1)  # The listing only.
    self.assertIn(
        f"Not waiting for it to take effect. Operation: {op_name}", out
    )
    self.assertNotIn("Patched", out)

  def test_json_output_is_a_single_document_for_each_outcome(self):
    op_name = "projects/test-proj/locations/us-central1/operations/op-1"
    common = {
        "project": "test-proj",
        "region": "us-central1",
        "authzExtension": "sgp-extension",
    }
    on = dict(common, sgpEnforcementMode="DRY_RUN", dryRun=True)
    off = dict(common, sgpEnforcementMode=None, dryRun=False)
    cases = (
        (
            "enable",
            dryrun.run_enable,
            _extension(),
            {},
            {},
            dict(on, changed=True, done=True),
        ),
        (
            "disable",
            dryrun.run_disable,
            _extension(dry_run=True),
            {},
            {},
            dict(off, changed=True, done=True),
        ),
        (
            "already",
            dryrun.run_disable,
            _extension(),
            {},
            {},
            dict(off, changed=False, done=True),
        ),
        (
            "no_wait",
            dryrun.run_enable,
            _extension(),
            {"patch_response": gcp.Response(200, {"name": op_name}, "")},
            {"no_wait": True},
            dict(on, changed=True, done=False, operation=op_name),
        ),
        ("status", dryrun.run_status, _extension(dry_run=True), {}, {}, on),
    )
    for label, command, ext, client_kwargs, arg_overrides, expected in cases:
      with self.subTest(label):
        client = _PatchRecordingClient(
            {"authzExtensions": _listing(ext)}, **client_kwargs
        )
        rc, out, _ = self._run(command, client, as_json=True, **arg_overrides)

        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out), expected)

  def test_json_errors_are_one_error_document_on_stdout(self):
    cases = (
        ("no extension", _listing(), None, "No SGP authz extension"),
        (
            "failed patch",
            _listing(_extension()),
            gcp.Response(403, None, "denied"),
            "could not update sgp-extension (HTTP 403)",
        ),
    )
    for label, listing, patch_response, message in cases:
      with self.subTest(label):
        client = _PatchRecordingClient(
            {"authzExtensions": listing}, patch_response=patch_response
        )
        rc, out, err = self._run(dryrun.run_enable, client, as_json=True)

        self.assertEqual(rc, 1)
        self.assertEqual(err, "")
        doc = json.loads(out)
        self.assertEqual(doc["status"], "ERROR")
        self.assertIn(message, doc["error"])


if __name__ == "__main__":
  unittest.main()
