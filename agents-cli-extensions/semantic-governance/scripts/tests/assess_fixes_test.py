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


"""Tests for the fixes assess prints in a region where SGP is not set up."""

import types
import unittest

import check_agents
import check_engine
import check_policies
import fakes
from sgplib import report as report_mod
from sgplib import runner

_CTX = types.SimpleNamespace(project="p", region="r")
_SETUP = "-> fix: agents-cli sgp setup --project=p --region=r"


def _render(check, proj):
  rep = report_mod.Report()
  check(_CTX, proj, rep)
  return rep.render_text(color=False)


def _engine(state):
  proj = fakes.topology()
  proj.engine = {"state": state}
  proj.engine_state = state
  return proj


class EngineFixTest(unittest.TestCase):

  def test_inactive_and_failed_engines_point_to_setup(self):
    for state in ("INACTIVE", "FAILED"):
      with self.subTest(state=state):
        self.assertIn(
            _SETUP, _render(check_engine.check_engine, _engine(state))
        )

  def test_provisioning_engine_says_to_wait(self):
    text = _render(check_engine.check_engine, _engine("PROVISIONING"))
    self.assertIn("-> fix: Wait for provisioning to finish", text)
    self.assertNotIn("sgp setup", text)

  def test_deprovisioning_engine_says_to_wait_then_run_setup(self):
    text = _render(check_engine.check_engine, _engine("DEPROVISIONING"))
    self.assertIn("Wait for deprovisioning to finish, then run:", text)
    self.assertIn("agents-cli sgp setup --project=p --region=r", text)

  def test_missing_engine_points_to_setup(self):
    self.assertIn(_SETUP, _render(check_engine.check_engine, fakes.topology()))


class OtherFixesTest(unittest.TestCase):

  def test_no_policies_points_to_policy_create(self):
    text = _render(check_policies.check_policies, fakes.topology())
    self.assertIn(
        "-> fix: agents-cli sgp policy create --project=p --region=r", text
    )
    self.assertNotIn("Step 20", text)

  def test_no_gateways_points_to_setup(self):
    rep = report_mod.Report()
    runner.add_missing_gateways(_CTX, fakes.topology(), [], rep)
    self.assertIn(_SETUP, rep.render_text(color=False))

  def test_no_reasoning_engines_names_the_region_not_an_environment(self):
    text = _render(check_agents.check_agents, fakes.topology())
    self.assertIn("No reasoning engines found in this project/region", text)
    self.assertNotIn("prod", text)


if __name__ == "__main__":
  unittest.main()
