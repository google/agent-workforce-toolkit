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

"""Tests for check_authz: enforcement reporting and CEL scoping analysis."""

# pylint: disable=protected-access

import types
import unittest

import check_authz


class EnforcementSummaryTest(unittest.TestCase):
  """`assess` must state the enforcement mode, not leave it to be inferred."""

  def test_absent_key_reads_as_enforcing(self):
    out = check_authz.enforcement_summary({"apigee-request-body": "true"})
    self.assertIn("ENFORCE", out)
    self.assertIn("blocks", out)

  def test_no_metadata_at_all_reads_as_enforcing(self):
    self.assertIn("ENFORCE", check_authz.enforcement_summary(None))

  def test_dry_run_says_nothing_is_blocked(self):
    out = check_authz.enforcement_summary({"sgpEnforcementMode": "DRY_RUN"})
    self.assertIn("DRY_RUN", out)
    # The point of the line: a clean run must not imply anything is governed.
    self.assertIn("no DENY blocks", out)

  def test_unrecognised_value_is_surfaced_not_swallowed(self):
    out = check_authz.enforcement_summary({"sgpEnforcementMode": "WAT"})
    self.assertIn("WAT", out)
    self.assertIn("unrecognised", out)


class ScopingStrategyTest(unittest.TestCase):
  """The three `when` clauses seen in the wild, and what each misses."""

  LIVE_HOST = (
      "request.host.contains('aiplatform') && "
      "(request.host.endsWith('googleapis.com') || "
      "request.host.endsWith('googleapis.com:443'))"
  )
  GRPC_ONLY = "!request.headers['content-type'].startsWith('application/grpc')"
  GRPC_AND_PATHS = (
      "!request.headers['content-type'].startsWith('application/grpc') && "
      "(request.path.endsWith(':generateContent') || "
      "request.path.endsWith(':streamGenerateContent'))"
  )

  def test_host_scoping_warns_about_models_on_other_hosts(self):
    strategies, implications = check_authz.scoping_strategy([self.LIVE_HOST])
    self.assertEqual(strategies, ["restricts by host"])
    self.assertIn("generativelanguage", " ".join(implications))

  def test_grpc_only_warns_it_still_catches_tool_traffic(self):
    strategies, implications = check_authz.scoping_strategy([self.GRPC_ONLY])
    self.assertEqual(strategies, ["excludes gRPC"])
    self.assertIn("agent-to-tool", " ".join(implications))

  def test_path_scoping_reports_both_aspects(self):
    # This clause excludes gRPC AND restricts paths; reporting only the first
    # would hide the strategy that actually matters.
    strategies, _ = check_authz.scoping_strategy([self.GRPC_AND_PATHS])
    self.assertEqual(
        strategies, ["excludes gRPC", "restricts to model-invocation paths"]
    )

  def test_path_scoping_does_not_get_the_grpc_only_caveat(self):
    _, implications = check_authz.scoping_strategy([self.GRPC_AND_PATHS])
    joined = " ".join(implications)
    self.assertNotIn("agent-to-tool", joined)
    self.assertIn("host-independent", joined)

  def test_unscoped_returns_nothing(self):
    self.assertEqual(check_authz.scoping_strategy([]), ([], []))
    self.assertEqual(check_authz.scoping_strategy(["true"]), ([], []))


class CustomScopingReportTest(unittest.TestCase):
  """How the scoping check lays out its lines for one CUSTOM policy."""

  def test_cel_is_shown_before_the_implications_that_refer_to_it(self):
    rep = check_authz.report_mod.Report()
    gw = check_authz.disc.GatewayTopology(gateway_name="gw")
    custom = {"httpRules": [{"when": ScopingStrategyTest.LIVE_HOST}]}
    check_authz._check_custom_scoping(
        types.SimpleNamespace(project="p", region="r"), gw, custom, rep
    )
    titles = [
        result["title"]
        for section in rep.to_dict()["sections"]
        for result in section["results"]
    ]
    self.assertEqual(titles[0], "CUSTOM policy scoping: restricts by host")
    self.assertEqual(
        titles[1], f"CUSTOM policy CEL: {ScopingStrategyTest.LIVE_HOST}"
    )
    self.assertIn("the CEL above", titles[2])


class PolicyFinderTest(unittest.TestCase):
  """Tests for AuthzPolicy classification helpers."""

  def test_find_google_apis_allow_matches_string_match_dict(self):
    policy = {
        "name": "allow-google",
        "action": "ALLOW",
        "httpRules": [{
            "to": {
                "operations": [{
                    "hosts": [{"suffix": ".googleapis.com"}],
                    "paths": [{"prefix": "/"}],
                }]
            }
        }],
    }
    self.assertEqual(check_authz._find_google_apis_allow([policy]), policy)

  def test_find_google_apis_allow_matches_plain_string_host(self):
    policy = {
        "name": "allow-google-str",
        "action": "ALLOW",
        "httpRules": [{
            "to": {
                "operations": [{
                    "hosts": ["aiplatform.googleapis.com"],
                    "paths": [{"prefix": "/"}],
                }]
            }
        }],
    }
    self.assertEqual(check_authz._find_google_apis_allow([policy]), policy)

  def test_find_broad_allow_requires_root_path_and_no_hosts(self):
    catchall = {
        "name": "allow-all",
        "action": "ALLOW",
        "httpRules": [{"to": {"operations": [{"paths": [{"prefix": "/"}]}]}}],
    }
    host_scoped = {
        "name": "allow-host",
        "action": "ALLOW",
        "httpRules": [{
            "to": {
                "operations": [{
                    "hosts": [{"exact": "example.com"}],
                    "paths": [{"prefix": "/"}],
                }]
            }
        }],
    }
    self.assertEqual(
        check_authz._find_broad_allow([host_scoped, catchall]), catchall
    )

  def test_find_broad_allow_handles_string_path(self):
    catchall_str = {
        "name": "allow-all-str",
        "action": "ALLOW",
        "httpRules": [{"to": {"operations": [{"paths": ["/"]}]}}],
    }
    self.assertEqual(
        check_authz._find_broad_allow([catchall_str]), catchall_str
    )

  def test_rules_restrict_targets_handles_string_and_dict_paths(self):
    root_dict = [{"to": {"operations": [{"paths": [{"prefix": "/"}]}]}}]
    self.assertFalse(check_authz._rules_restrict_targets(root_dict))

    root_str = [{"to": {"operations": [{"paths": ["/"]}]}}]
    self.assertFalse(check_authz._rules_restrict_targets(root_str))

    nonroot_str = [{"to": {"operations": [{"paths": ["/v1/models"]}]}}]
    self.assertTrue(check_authz._rules_restrict_targets(nonroot_str))

    nonroot_dict = [{"to": {"operations": [{"paths": [{"exact": "/foo"}]}]}}]
    self.assertTrue(check_authz._rules_restrict_targets(nonroot_dict))

  def test_find_broad_allow_requires_unrestricted_methods(self):
    get_only = {
        "name": "allow-get-only",
        "action": "ALLOW",
        "httpRules": [{
            "to": {
                "operations": [{
                    "paths": [{"prefix": "/"}],
                    "methods": ["GET"],
                }]
            }
        }],
    }
    self.assertIsNone(check_authz._find_broad_allow([get_only]))

    wildcard_methods = {
        "name": "allow-star-methods",
        "action": "ALLOW",
        "httpRules": [{
            "to": {
                "operations": [{
                    "paths": [{"prefix": "/"}],
                    "methods": ["*"],
                }]
            }
        }],
    }
    self.assertEqual(
        check_authz._find_broad_allow([wildcard_methods]), wildcard_methods
    )

  def test_find_sgp_custom_matches_content_authz_profile(self):
    custom = {
        "name": "sgp-authz",
        "action": "CUSTOM",
        "policyProfile": "CONTENT_AUTHZ",
    }
    other = {"name": "other", "action": "ALLOW"}
    self.assertEqual(check_authz._find_sgp_custom([other, custom]), custom)

  def test_find_google_apis_allow_rejects_substring_spoofing(self):
    spoofed = {
        "name": "allow-spoofed",
        "action": "ALLOW",
        "httpRules": [{
            "to": {
                "operations": [{
                    "hosts": ["notgoogleapis.com", "mygoogleapis.com"],
                    "paths": [{"prefix": "/"}],
                }]
            }
        }],
    }
    self.assertIsNone(check_authz._find_google_apis_allow([spoofed]))


class ReferencedExtensionTest(unittest.TestCase):
  """Authz extension referencing checks."""

  def test_check_referenced_extension_fails_when_extension_missing(self):
    gw = check_authz.disc.GatewayTopology(
        authz_extensions=[
            {"name": "projects/p/locations/r/authzExtensions/ext-1"}
        ]
    )
    rep = check_authz.report_mod.Report()
    ctx = types.SimpleNamespace(project="p", region="r")
    check_authz._check_referenced_extension(ctx, gw, "ext-missing", rep)
    failures = [
        result
        for section in rep.to_dict()["sections"]
        for result in section["results"]
        if result["status"] == check_authz.Status.FAIL.value
    ]
    self.assertEqual(len(failures), 1)
    self.assertIn("not found in the region listing", failures[0]["title"])


if __name__ == "__main__":
  unittest.main()
