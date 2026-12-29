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

"""Contract tests for the agents-cli extension manifest and command router."""

import os
import subprocess
import sys
import unittest

_TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
_SCRIPTS_DIR = os.path.dirname(_TESTS_DIR)
_EXT_ROOT = os.path.dirname(_SCRIPTS_DIR)
_MANIFEST_PATH = os.path.join(_EXT_ROOT, "agents-cli-extension.yaml")


class ExtensionManifestContractTest(unittest.TestCase):

  def test_manifest_file_exists_and_declares_v1alpha1_schema(self):
    self.assertTrue(
        os.path.isfile(_MANIFEST_PATH),
        f"Missing extension manifest at {_MANIFEST_PATH}",
    )
    with open(_MANIFEST_PATH, "r", encoding="utf-8") as f:
      content = f.read()

    self.assertIn("schema: agents-cli-extension/v1alpha1", content)
    self.assertIn("name: sgp", content)
    self.assertIn(
        'run: ["python3", "scripts/sgp_command_router.py"]',
        content,
    )

  def test_router_script_exists_and_runs_standalone(self):
    router_path = os.path.join(_SCRIPTS_DIR, "sgp_command_router.py")
    self.assertTrue(
        os.path.isfile(router_path),
        f"Missing router script at {router_path}",
    )

    # Empty args -> prints root help and exits 0
    proc = subprocess.run(
        [sys.executable, "-B", router_path],
        cwd=_EXT_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    self.assertEqual(proc.returncode, 0, proc.stderr)
    self.assertIn("usage: agents-cli sgp", proc.stdout)

  def test_router_help_subcommand_passes_through_to_subparser(self):
    router_path = os.path.join(_SCRIPTS_DIR, "sgp_command_router.py")
    proc = subprocess.run(
        [sys.executable, "-B", router_path, "help", "assess"],
        cwd=_EXT_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    self.assertEqual(proc.returncode, 0, proc.stderr)
    self.assertIn("usage: agents-cli sgp assess", proc.stdout)
    self.assertIn("--support-bundle", proc.stdout)


if __name__ == "__main__":
  unittest.main()
