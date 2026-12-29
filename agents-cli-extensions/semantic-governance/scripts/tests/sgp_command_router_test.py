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

"""Tests for the sgp_command_router dispatcher and the namespace contract.

Run the whole suite from the scripts/ directory:

  python3 -B -m unittest discover -s tests -p '*_test.py'
"""

# pylint: disable=protected-access

import argparse
import importlib
import io
import json
import os
import unittest
from unittest import mock

import agents
import assess
import dryrun
import mcp
import metrics as verdict_metrics
import policy
import setup
import sgp_command_router
from sgplib import gcp
import teardown
import verdicts

_SCRIPTS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _parse(*argv):
  return sgp_command_router._build_parser().parse_args(list(argv))


class DispatcherTest(unittest.TestCase):

  def tearDown(self):
    super().tearDown()
    gcp.set_verbose(False)

  def test_parser_prog_is_agents_cli_sgp(self):
    parser = sgp_command_router._build_parser()
    self.assertEqual(parser.prog, "agents-cli sgp")

  def test_assess_namespace_is_registered(self):
    args = _parse("assess", "--project=p", "--region=r")
    self.assertEqual(args.project, "p")
    self.assertEqual(args.region, "r")

  def test_assess_dispatches_to_its_run_function(self):
    args = _parse("assess", "--project=p", "--region=r")
    self.assertIs(args.func, assess.run)

  def test_empty_args_prints_help_and_returns_zero(self):
    buf = io.StringIO()
    with mock.patch("sys.stdout", buf):
      rc = sgp_command_router.main([])
    self.assertEqual(rc, 0)
    self.assertIn("usage: agents-cli sgp", buf.getvalue())

  def test_help_subcommand_prints_root_help(self):
    buf = io.StringIO()
    with mock.patch("sys.stdout", buf):
      rc = sgp_command_router.main(["help"])
    self.assertEqual(rc, 0)
    self.assertIn("usage: agents-cli sgp", buf.getvalue())

  def test_help_subcommand_for_namespace_invokes_subparser_help(self):
    buf = io.StringIO()
    with mock.patch("sys.stdout", buf):
      with self.assertRaises(SystemExit) as cm:
        sgp_command_router.main(["help", "assess"])
    self.assertEqual(cm.exception.code, 0)
    self.assertIn("usage: agents-cli sgp assess", buf.getvalue())

  def test_verbose_flag_enables_gcp_verbose_mode(self):
    with mock.patch.object(assess, "run", return_value=0) as mock_run:
      rc = sgp_command_router.main(
          ["-v", "assess", "--project=p", "--region=r"]
      )
    self.assertEqual(rc, 0)
    self.assertTrue(gcp.is_verbose())
    mock_run.assert_called_once()

  def test_unknown_namespace_is_rejected(self):
    stderr = io.StringIO()
    with mock.patch("sys.stderr", stderr), self.assertRaises(SystemExit):
      _parse("nonesuch")
    self.assertIn("invalid choice: 'nonesuch'", stderr.getvalue())

  def test_project_and_region_are_required(self):
    stderr = io.StringIO()
    with mock.patch("sys.stderr", stderr), self.assertRaises(SystemExit):
      _parse("assess")
    self.assertIn(
        "the following arguments are required: --project, --region",
        stderr.getvalue(),
    )

  def test_gateway_name_defaults_to_none(self):
    # None means "assess every gateway in the region", which is the documented
    # default; a non-None default would silently narrow the report.
    args = _parse("assess", "--project=p", "--region=r")
    self.assertIsNone(args.gateway_name)

  def test_gateway_name_is_accepted_by_commands_that_use_it(self):
    for namespace in ("assess", "setup", "teardown"):
      with self.subTest(namespace=namespace):
        args = _parse(
            namespace, "--project=p", "--region=r", "--gateway-name=g"
        )
        self.assertEqual(args.gateway_name, "g")

  def test_gateway_name_is_rejected_by_commands_that_ignore_it(self):
    for command in (
        ("agents", "list"),
        ("dryrun", "status"),
        ("mcp", "list"),
        ("metrics", "get-summary"),
        ("policy", "list"),
        ("verdicts", "list"),
    ):
      with self.subTest(command=command):
        stderr = io.StringIO()
        with mock.patch("sys.stderr", stderr):
          with self.assertRaises(SystemExit):
            _parse(*command, "--project=p", "--region=r", "--gateway-name=g")
        self.assertIn(
            "unrecognized arguments: --gateway-name", stderr.getvalue()
        )

  def test_runtime_error_and_exceptions_exit_1_with_clean_stderr(self):
    buf = io.StringIO()
    with mock.patch("sys.stderr", buf):
      with mock.patch.object(
          assess, "run", side_effect=ValueError("invalid configuration")
      ):
        rc = sgp_command_router.main(["assess", "--project=p", "--region=r"])
    self.assertEqual(rc, 1)
    self.assertIn("ERROR: invalid configuration\n", buf.getvalue())

  def test_unexpected_exception_under_json_is_an_error_document(self):
    out = io.StringIO()
    with (
        mock.patch("sys.stdout", out),
        mock.patch.object(assess, "run", side_effect=ValueError("bad")),
    ):
      rc = sgp_command_router.main(
          ["assess", "--project=p", "--region=r", "--json"]
      )
    self.assertEqual(rc, 1)
    self.assertEqual(
        json.loads(out.getvalue()), {"status": "ERROR", "error": "bad"}
    )

  def test_keyboard_interrupt_exits_130_with_interrupted_message(self):
    buf = io.StringIO()
    with mock.patch("sys.stderr", buf):
      with mock.patch.object(assess, "run", side_effect=KeyboardInterrupt()):
        rc = sgp_command_router.main(["assess", "--project=p", "--region=r"])
    self.assertEqual(rc, 130)
    self.assertIn("Interrupted.\n", buf.getvalue())


class RequirePythonTest(unittest.TestCase):

  def test_old_python_exits_2_with_message_on_stderr(self):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
      with self.assertRaises(SystemExit) as cm:
        sgp_command_router._require_python((3, 10, 14))
    self.assertEqual(cm.exception.code, 2)
    self.assertIn(
        "agents-cli sgp: requires Python 3.11 or newer; 'python3' is 3.10.14",
        err.getvalue(),
    )
    self.assertEqual(out.getvalue(), "")

  def test_supported_python_returns_normally(self):
    for version in ((3, 11, 0), (3, 13, 1)):
      with self.subTest(version=version):
        self.assertIsNone(sgp_command_router._require_python(version))


class NamespaceContractTest(unittest.TestCase):
  """Pins the contract every namespace module must satisfy.

  A namespace exposes register() for the dispatcher and at least one run_*/run
  entry point that register() binds via set_defaults(func=...).
  """

  NAMESPACES = (
      agents,
      assess,
      dryrun,
      mcp,
      verdict_metrics,
      policy,
      setup,
      teardown,
      verdicts,
  )

  def test_every_namespace_exposes_register_and_run(self):
    for module in self.NAMESPACES:
      with self.subTest(module=module.__name__):
        self.assertTrue(callable(getattr(module, "register", None)))
        runners = [
            n
            for n in dir(module)
            if (n == "run" or n.startswith("run_"))
            and callable(getattr(module, n))
        ]
        self.assertTrue(runners, f"{module.__name__} exposes no run entry")

  def test_every_namespace_preserves_multiline_help_formatting(self):
    namespaces = sgp_command_router._register_namespaces(
        argparse.ArgumentParser()
    )
    for name, subparser in namespaces.choices.items():
      with self.subTest(namespace=name):
        self.assertIs(
            subparser.formatter_class,
            argparse.RawDescriptionHelpFormatter,
            f"namespace '{name}' must use RawDescriptionHelpFormatter",
        )
        help_text = subparser.format_help()
        self.assertNotIn("\\\\", help_text)
        self.assertIn("Usage:\n", help_text)


class CheckModuleTest(unittest.TestCase):

  def test_all_check_modules_import_and_expose_their_entry_point(self):
    # Each check_*.py is wired into assess.py; a broken import would otherwise
    # only surface at runtime on a live project.
    names = sorted(
        f[:-3]
        for f in os.listdir(_SCRIPTS_DIR)
        if f.startswith("check_") and f.endswith(".py")
    )
    self.assertTrue(names, "no check_*.py modules found")
    for name in names:
      with self.subTest(module=name):
        module = importlib.import_module(name)
        self.assertTrue(
            callable(getattr(module, name, None)),
            f"{name}.py should define a {name}() entry point",
        )


if __name__ == "__main__":
  unittest.main()
