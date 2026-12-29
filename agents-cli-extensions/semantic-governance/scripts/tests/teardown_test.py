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

"""Unit tests for `agents-cli sgp teardown` (scripts/teardown.py)."""

# pylint: disable=protected-access

import argparse
import io
import json
import unittest
from unittest import mock

import fakes
from sgplib import dashboard
from sgplib import gcp
from sgplib import sgp_defaults
import teardown

_QUIET_STDOUT = mock.patch("sys.stdout", new_callable=io.StringIO)


def setUpModule():
  # Many commands here print progress; keep it out of the test log. A test
  # that checks the output patches sys.stdout itself, inside this patch.
  _QUIET_STDOUT.start()


def tearDownModule():
  _QUIET_STDOUT.stop()


_FR_BASE = "https://www.googleapis.com/compute/v1/projects/p/regions/r"
_GW_BASE = "projects/test-proj/locations/us-central1/agentGateways"
_EGRESS_GW = {
    "name": f"{_GW_BASE}/egress-gw",
    "googleManaged": {"governedAccessPath": "AGENT_TO_ANYWHERE"},
}
_SA_BASE = "projects/tp/regions/r/serviceAttachments"
_SA_LINK_BASE = f"https://www.googleapis.com/compute/v1/{_SA_BASE}"
_SGP_NETWORK = "projects/test-proj/global/networks/agent-network"
_ON_SGP_NETWORK = {"network": _SGP_NETWORK}
_SGP_SERVICE = "sgp-service.us-central1.internal.sgp.local"
_ON_SGP_GATEWAY = {"resources": [f"{_GW_BASE}/sgp-agent-gateway"]}
_REGIONAL_DOMAIN = "us-central1.internal.sgp.local."


def _psc_rule(name, attachment):
  return {
      "name": name,
      "selfLink": f"{_FR_BASE}/forwardingRules/{name}",
      "IPAddress": "10.11.12.2",
      "target": f"{_SA_LINK_BASE}/{attachment}",
  }


def _gateway_with_unreadable_authz(disabled):
  gw = teardown.disc.GatewayTopology(gateway_name="custom-gw")
  gw.unreadable.add("authz_policies")
  gw.notes.append("Could not list authz policies: 403")
  if disabled:
    gw.disabled.add("authz_policies")
  return gw


def _gateway_with_psc_decoys():
  """A gateway whose decoys are what the old first/last-wins logic chose."""
  return teardown.disc.GatewayTopology(
      gateway_name="custom-gw",
      vpc_name="custom-net",
      network_attachment={
          "name": "projects/p/regions/r/networkAttachments/custom-nwa"
      },
      subnet={"name": "projects/p/regions/r/subnetworks/custom-sub"},
      authz_policies=[{
          "name": "projects/p/locations/r/authzPolicies/custom-authz-pol",
          "customProvider": {
              "authzExtension": {
                  "resources": [
                      "projects/p/locations/r/authzExtensions/custom-ext"
                  ]
              }
          },
      }],
      authz_extensions=[{
          "name": "projects/p/locations/r/authzExtensions/custom-ext",
          "service": "sgp-service.r.internal.sgp.local",
      }],
      psc_rules=[
          _psc_rule("custom-fr", "sgp-sa"),
          _psc_rule("other-fr", "other-sa"),
      ],
      addresses=[
          {
              "name": "another-ip",
              "users": [f"{_FR_BASE}/forwardingRules/other-fr"],
          },
          {
              "name": "custom-ip",
              "users": [f"{_FR_BASE}/forwardingRules/custom-fr"],
          },
      ],
  )


_SGP_AUTHZ_POLICY = {
    "name": "sgp-authz-policy",
    "action": "CUSTOM",
    "target": _ON_SGP_GATEWAY,
    "customProvider": {
        "authzExtension": {
            "resources": [
                "projects/test-proj/locations/us-central1"
                "/authzExtensions/sgp-extension"
            ]
        }
    },
}


def _teardown_args(*flags):
  parser = argparse.ArgumentParser()
  teardown._add_teardown_args(parser)
  return parser.parse_args([
      "--project=test-proj",
      "--region=us-central1",
      "--gateway-name=sgp-agent-gateway",
      "--no-color",
      *flags,
  ])


def _get_or_404(deleted_urls, data):
  def _handler(url):
    if any(deleted in url for deleted in deleted_urls):
      return gcp.Response(404, None, "")
    return gcp.Response(200, data, "")

  return _handler


def _sgp_routes(deleted_urls):
  """GET routes for a fully provisioned SGP region; deleted URLs 404."""

  def present(data):
    return _get_or_404(deleted_urls, data)

  return {
      "operations/": gcp.Response(200, {"done": True, "status": "DONE"}, ""),
      "semanticGovernancePolicies": gcp.Response(
          200,
          {
              "semanticGovernancePolicies": [{
                  "name": (
                      "projects/test-proj/locations/us-central1"
                      "/semanticGovernancePolicies/pol-1"
                  )
              }]
          },
          "",
      ),
      "authzPolicies/sgp-authz-policy": present(_SGP_AUTHZ_POLICY),
      "authzPolicies/allow-policy": present({
          "name": "allow-policy",
          "policyProfile": "REQUEST_AUTHZ",
          "target": _ON_SGP_GATEWAY,
      }),
      "authzExtensions/sgp-extension": present(
          {"name": "sgp-extension", "service": _SGP_SERVICE}
      ),
      "agentGateways/sgp-agent-gateway": present({
          "name": "sgp-agent-gateway",
          "networkConfig": {
              "dnsPeeringConfig": {
                  "domains": ["corp.example.com.", _REGIONAL_DOMAIN],
                  "targetProject": "test-proj",
              }
          },
      }),
      "semanticGovernancePolicyEngine": gcp.Response(
          200, {"state": "ACTIVE"}, ""
      ),
      "forwardingRules/sgp-psc-endpoint": present(
          {"name": "sgp-psc-endpoint", **_ON_SGP_NETWORK}
      ),
      "addresses/sgp-psc-ip": present({"name": "sgp-psc-ip"}),
      "managedZones/sgp-private-zone-us-central1/rrsets": gcp.Response(
          200,
          {
              "rrsets": [{
                  "name": f"sgp-service.{_REGIONAL_DOMAIN}",
                  "type": "A",
                  "rrdatas": ["10.11.12.5"],
              }]
          },
          "",
      ),
      "managedZones/sgp-private-zone-us-central1": present({
          "name": "sgp-private-zone-us-central1",
          "dnsName": _REGIONAL_DOMAIN,
      }),
      "networkAttachments/sgp-nw-attachment": present(
          {"name": "sgp-nw-attachment", **_ON_SGP_NETWORK}
      ),
      "global/firewalls/": present({"name": "fw", **_ON_SGP_NETWORK}),
      "subnetworks/": present({"name": "sub", **_ON_SGP_NETWORK}),
      "global/networks/agent-network": present({"name": "agent-network"}),
  }


def _overriding(overrides, routes):
  """Returns routes with overrides first, so they win substring matching."""
  merged = dict(overrides)
  for pattern, handler in routes.items():
    merged.setdefault(pattern, handler)
  return merged


def _tracking_client(deleted_urls, get_routes, **routes):
  """A RecordingClient that adds every DELETEd URL to deleted_urls."""
  client = RecordingClient(get_routes=get_routes, **routes)
  orig_delete = client.delete

  def _tracking_delete(url, user_project=False):
    deleted_urls.add(url)
    return orig_delete(url, user_project=user_project)

  client.delete = _tracking_delete
  return client


def _run_json(client, *flags):
  out = io.StringIO()
  with (
      mock.patch.object(gcp, "GcpClient", return_value=client),
      mock.patch("sys.stdout", out),
  ):
    rc = teardown.run(_teardown_args("--json", *flags))
  return rc, json.loads(out.getvalue())


def _execute(ctx, decisions, summary=None):
  summary = summary or teardown.TeardownSummary()
  for decision in decisions:
    teardown._apply_decision(ctx, summary, decision)
  return summary


def _deleted_urls(client):
  return [url for (method, url, _) in client.mutations if method == "DELETE"]


class RecordingClient:
  """Mock GcpClient that routes GET/POST/PATCH/DELETE and records mutations."""

  def __init__(
      self,
      get_routes=None,
      delete_routes=None,
      patch_routes=None,
      post_routes=None,
  ):
    self.get_routes = dict(get_routes or {})
    self.delete_routes = dict(delete_routes or {})
    self.patch_routes = dict(patch_routes or {})
    self.post_routes = dict(post_routes or {})
    self.mutations = []

  def _match_route(self, table, url, body=None):
    for pattern, handler in table.items():
      if pattern in url:
        if callable(handler):
          return handler(url, body) if body is not None else handler(url)
        if isinstance(handler, list):
          return handler.pop(0) if len(handler) > 1 else handler[0]
        return handler
    return None

  def get(self, url, user_project=False):
    del user_project
    matched = self._match_route(self.get_routes, url)
    if matched is not None:
      return matched
    return gcp.Response(404, None, "not found")

  format_error = gcp.GcpClient.format_error

  def post(self, url, body, user_project=False):
    del user_project
    self.mutations.append(("POST", url, body))
    matched = self._match_route(self.post_routes, url, body)
    if matched is not None:
      return matched
    return gcp.Response(200, {"name": "operations/op-1", "done": True}, "{}")

  def patch(self, url, body, user_project=False):
    del user_project
    self.mutations.append(("PATCH", url, body))
    matched = self._match_route(self.patch_routes, url, body)
    if matched is not None:
      return matched
    return gcp.Response(200, {"name": "operations/op-1", "done": True}, "{}")

  def delete(self, url, user_project=False):
    del user_project
    self.mutations.append(("DELETE", url, None))
    matched = self._match_route(self.delete_routes, url)
    if matched is not None:
      return matched
    return gcp.Response(
        200, {"name": "op-del", "status": "DONE", "done": True}, "{}"
    )


class TeardownTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self._orig_poll_int = teardown._POLL_INTERVAL_SECS
    self._orig_eng_poll = teardown._ENGINE_POLL_INTERVAL_SECS
    teardown._POLL_INTERVAL_SECS = 0
    teardown._ENGINE_POLL_INTERVAL_SECS = 0

  def tearDown(self):
    teardown._POLL_INTERVAL_SECS = self._orig_poll_int
    teardown._ENGINE_POLL_INTERVAL_SECS = self._orig_eng_poll
    super().tearDown()

  def test_refuses_without_yes_flag_in_non_tty(self):
    client = RecordingClient()
    args = _teardown_args()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with mock.patch("sys.stdin.isatty", return_value=False):
        err_buf = io.StringIO()
        with mock.patch("sys.stderr", err_buf):
          rc = teardown.run(args)

    self.assertEqual(rc, 1)
    self.assertEqual(client.mutations, [])
    self.assertIn("--yes", err_buf.getvalue())

  def _run_on_tty(self, args, answer):
    out_buf, err_buf = io.StringIO(), io.StringIO()
    client = RecordingClient()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with mock.patch("sys.stdin", fakes.TtyInput(answer)):
        with mock.patch("sys.stdout", out_buf):
          with mock.patch("sys.stderr", err_buf):
            rc = teardown.run(args)
    return rc, out_buf.getvalue(), err_buf.getvalue()

  def test_json_mode_refuses_without_yes_even_on_a_tty(self):
    rc, out, _ = self._run_on_tty(_teardown_args("--json"), "y\n")

    self.assertEqual(rc, 1)
    self.assertEqual(json.loads(out)["status"], "CONFIRMATION_REQUIRED")

  def test_prompt_and_abort_go_to_stderr(self):
    rc, out, err = self._run_on_tty(_teardown_args(), "n\n")

    self.assertEqual(rc, 1)
    self.assertNotIn("Confirm", out)
    self.assertNotIn("Aborted", out)
    self.assertIn("Confirm this action?", err)
    self.assertIn("Aborted.", err)

  def test_full_teardown_walks_reverse_dependency_dag(self):
    deleted_urls = set()
    client = _tracking_client(deleted_urls, _sgp_routes(deleted_urls))

    rc, res_json = _run_json(client, "--yes")

    self.assertEqual(rc, 0)
    self.assertEqual(res_json["status"], "OK")
    self.assertEqual(res_json["preserved"], [])
    self.assertEqual(res_json["warnings"], [])

    # Verify strict reverse-DAG ordering in recorded mutations.
    mut_urls = [m[1] for m in client.mutations]

    def _idx(substr):
      return next(i for i, u in enumerate(mut_urls) if substr in u)

    # 1. Policies deleted before Engine deprovision POST
    self.assertLess(
        _idx("semanticGovernancePolicies/pol-1"),
        _idx("semanticGovernancePolicyEngine:deprovision"),
    )
    # 2. AuthZ policy deleted before AuthZ extension
    self.assertLess(
        _idx("authzPolicies/sgp-authz-policy"),
        _idx("authzExtensions/sgp-extension"),
    )
    # 3. Agent Gateway deleted before Network Attachment
    self.assertLess(
        _idx("agentGateways/sgp-agent-gateway"),
        _idx("networkAttachments/sgp-nw-attachment"),
    )
    # 4. Forwarding Rule deleted before Static IP and Subnets
    self.assertLess(
        _idx("forwardingRules/sgp-psc-endpoint"),
        _idx("addresses/sgp-psc-ip"),
    )
    self.assertLess(
        _idx("forwardingRules/sgp-psc-endpoint"),
        _idx("subnetworks/agent-subnet"),
    )
    # 5. Subnets deleted before VPC network
    self.assertLess(
        _idx("subnetworks/agent-subnet"),
        _idx("global/networks/agent-network"),
    )

  def test_idempotent_when_resources_already_absent(self):
    client = RecordingClient()
    args = _teardown_args("--json", "--yes")
    out_buf = io.StringIO()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with mock.patch("sys.stdout", out_buf):
        rc = teardown.run(args)

    self.assertEqual(rc, 0)
    self.assertEqual(client.mutations, [])
    res_json = json.loads(out_buf.getvalue())
    self.assertEqual(res_json["deleted"], [])
    self.assertGreater(len(res_json["absent"]), 0)

  def test_gracefully_preserves_shared_vpc_and_subnets_on_400_in_use(self):
    get_routes = {
        "subnetworks/agent-subnet": gcp.Response(
            200, {"name": "agent-subnet", **_ON_SGP_NETWORK}, ""
        ),
        "global/networks/agent-network": gcp.Response(
            200, {"name": "agent-network"}, ""
        ),
    }
    in_use_err = gcp.Response(
        400,
        None,
        "The resource 'projects/test-proj/subnetworks/agent-subnet' is already"
        " being used by 'projects/test-proj/zones/us-central1-a/instances/vm'",
    )
    delete_routes = {
        "subnetworks/agent-subnet": in_use_err,
        "global/networks/agent-network": in_use_err,
    }
    client = RecordingClient(get_routes=get_routes, delete_routes=delete_routes)
    args = _teardown_args("--json", "--yes")
    out_buf = io.StringIO()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with mock.patch("sys.stdout", out_buf):
        rc = teardown.run(args)

    self.assertEqual(rc, 0)
    res_json = json.loads(out_buf.getvalue())
    self.assertEqual(res_json["status"], "OK")
    self.assertIn("subnetwork:agent-subnet", res_json["preserved"])
    self.assertIn("network:agent-network", res_json["preserved"])

  def test_polls_lros_when_mutations_return_pending_operations(self):
    location = "projects/test-proj/locations/us-central1"
    pol_url = f"{location}/semanticGovernancePolicies/pol-1"
    gw_url = f"{location}/agentGateways/sgp-agent-gateway"
    deleted_set: set[str] = set()

    def _get_until_deleted(key, data):
      def _handler(unused_url):
        if key in deleted_set:
          return gcp.Response(404, None, "")
        return gcp.Response(200, data, "")

      return _handler

    get_routes = {
        "semanticGovernancePolicies": gcp.Response(
            200, {"semanticGovernancePolicies": [{"name": pol_url}]}, ""
        ),
        "authzPolicies/sgp-authz-policy": _get_until_deleted(
            "authzPolicies/sgp-authz-policy", _SGP_AUTHZ_POLICY
        ),
        "authzExtensions/sgp-extension": _get_until_deleted(
            "authzExtensions/sgp-extension",
            {"name": "sgp-extension", "service": _SGP_SERVICE},
        ),
        "semanticGovernancePolicyEngine": gcp.Response(
            200,
            {"state": "ACTIVE"},
            "",
        ),
        "agentGateways/sgp-agent-gateway": _get_until_deleted(
            "agentGateways/sgp-agent-gateway", {"name": gw_url}
        ),
    }
    delete_routes = {
        "semanticGovernancePolicies/pol-1": gcp.Response(
            200, {"name": "operations/del-pol-op", "done": False}, ""
        ),
        "authzPolicies/sgp-authz-policy": gcp.Response(
            200, {"name": "operations/del-authz-pol-op", "done": False}, ""
        ),
        "authzExtensions/sgp-extension": gcp.Response(
            200, {"name": "operations/del-authz-ext-op", "done": False}, ""
        ),
        "agentGateways/sgp-agent-gateway": gcp.Response(
            200, {"name": "operations/del-gw-op", "done": False}, ""
        ),
    }
    post_routes = {
        "semanticGovernancePolicyEngine:deprovision": gcp.Response(
            200, {"name": "operations/deprov-eng-op", "done": False}, ""
        ),
    }
    client = RecordingClient(
        get_routes=get_routes,
        delete_routes=delete_routes,
        post_routes=post_routes,
    )
    orig_delete = client.delete

    def _tracking_delete(url, user_project=False):
      for key in delete_routes:
        if key in url:
          deleted_set.add(key)
      return orig_delete(url, user_project=user_project)

    client.delete = _tracking_delete

    args = _teardown_args("--json", "--yes")
    out_buf = io.StringIO()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with mock.patch.object(
          gcp, "poll_lro", return_value=(True, "done")
      ) as mock_poll:
        with mock.patch("sys.stdout", out_buf):
          rc = teardown.run(args)

    self.assertEqual(rc, 0)
    polled_ops = [
        (call.args[1], call.args[2]) for call in mock_poll.call_args_list
    ]
    self.assertIn(
        (
            "operations/del-pol-op",
            "https://us-central1-aiplatform.googleapis.com/v1",
        ),
        polled_ops,
    )
    self.assertIn(
        (
            "operations/del-authz-pol-op",
            "https://networksecurity.googleapis.com/v1",
        ),
        polled_ops,
    )
    self.assertIn(
        (
            "operations/del-authz-ext-op",
            "https://networkservices.googleapis.com/v1",
        ),
        polled_ops,
    )
    self.assertIn(
        (
            "operations/del-gw-op",
            "https://networkservices.googleapis.com/v1",
        ),
        polled_ops,
    )
    self.assertIn(
        (
            "operations/deprov-eng-op",
            "https://us-central1-aiplatform.googleapis.com/v1",
        ),
        polled_ops,
    )

  def test_retries_delete_on_transient_400_dependency_unbinding_lag(self):
    ext_get_calls = 0

    def _ext_get(unused_url):
      nonlocal ext_get_calls
      ext_get_calls += 1
      if ext_get_calls == 1:
        return gcp.Response(
            200, {"name": "sgp-extension", "service": _SGP_SERVICE}, ""
        )
      return gcp.Response(404, None, "")

    in_use_400 = gcp.Response(
        400,
        None,
        "The resource 'projects/test-proj/authzExtensions/sgp-extension' is"
        " already being used by"
        " 'projects/test-proj/authzPolicies/allow-policy'",
    )
    ok_200 = gcp.Response(200, {"name": "op-del-ext", "done": True}, "")
    client = RecordingClient(
        get_routes={"authzExtensions/sgp-extension": _ext_get},
        delete_routes={
            "authzExtensions/sgp-extension": [in_use_400, ok_200],
        },
    )
    args = _teardown_args("--json", "--yes")
    out_buf = io.StringIO()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with mock.patch("sys.stdout", out_buf):
        rc = teardown.run(args)

    self.assertEqual(rc, 0)
    res_json = json.loads(out_buf.getvalue())
    self.assertIn("authzExtension:sgp-extension", res_json["deleted"])

  def test_yes_flags_confirm_and_quiet_flags_are_rejected(self):
    for flag in ("-y", "--yes"):
      with self.subTest(flag=flag):
        self.assertTrue(_teardown_args(flag).yes)
    for flag in ("-q", "--quiet"):
      with self.subTest(flag=flag):
        with mock.patch("sys.stderr", io.StringIO()):
          with self.assertRaises(SystemExit):
            _teardown_args(flag)

  def test_register_sets_func_default(self):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="ns")
    teardown.register(sub)
    args = parser.parse_args(["teardown", "--project=p", "--region=r", "-y"])
    self.assertEqual(args.func, teardown.run)

  def test_multi_region_teardown_keeps_vpc_that_other_regions_use(self):
    deleted_urls = set()
    aggregated = gcp.Response(
        200,
        {
            "items": {
                "regions/europe-west1": {
                    "subnetworks": [{
                        "name": "agent-subnet",
                        "network": _SGP_NETWORK,
                        "ipCidrRange": "10.11.12.0/24",
                    }]
                }
            }
        },
        "",
    )
    get_routes = _overriding(
        {"aggregated/subnetworks": aggregated}, _sgp_routes(deleted_urls)
    )
    client = _tracking_client(deleted_urls, get_routes)

    rc, res_json = _run_json(client, "--yes")

    self.assertEqual(rc, 0)
    self.assertIn(
        "managedZone:sgp-private-zone-us-central1", res_json["deleted"]
    )
    self.assertIn("firewall:allow-internal-us-central1", res_json["deleted"])
    self.assertIn("subnetwork:agent-subnet", res_json["deleted"])
    self.assertIn("network:agent-network", res_json["preserved"])
    self.assertFalse(
        [u for u in _deleted_urls(client) if "global/networks/" in u]
    )

  def test_teardown_plan_mode_outputs_plan_without_deleting(self):
    client = RecordingClient()
    args = _teardown_args("--json", "--plan")
    out_buf = io.StringIO()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with mock.patch("sys.stdout", out_buf):
        rc = teardown.run(args)

    self.assertEqual(rc, 0)
    self.assertEqual(len(client.mutations), 0)
    payload = json.loads(out_buf.getvalue())
    self.assertEqual(payload["status"], "PLAN")
    self.assertEqual(payload["plan"]["project"], "test-proj")

  def test_teardown_discovers_custom_resource_names_from_gateway(self):
    engine = gcp.Response(
        200, {"pscServiceAttachment": f"{_SA_BASE}/sgp-sa"}, "{}"
    )
    target = self._target_with(
        teardown.disc.Listing([{"name": "custom-gw"}]),
        gateway=_gateway_with_psc_decoys(),
        client=RecordingClient(
            get_routes={"semanticGovernancePolicyEngine": engine}
        ),
    )
    self.assertEqual(target.gateway_name, "custom-gw")
    self.assertEqual(target.network, "custom-net")
    self.assertEqual(target.nw_attachment, "custom-nwa")
    self.assertIn("custom-sub", target.subnets)
    self.assertIn("custom-authz-pol", target.authz_policies)
    self.assertIn("custom-ext", target.authz_extensions)
    self.assertEqual(target.psc_fr_name, "custom-fr")
    self.assertEqual(target.psc_ip_name, "custom-ip")

  def test_psc_names_stay_default_when_engine_is_absent(self):
    target = self._target_with(
        teardown.disc.Listing([{"name": "custom-gw"}]),
        gateway=_gateway_with_psc_decoys(),
    )
    self.assertEqual(target.psc_fr_name, sgp_defaults.PSC_ENDPOINT)
    self.assertEqual(target.psc_ip_name, sgp_defaults.PSC_IP)
    self.assertEqual(target.read_failures, [])
    self.assertEqual(target.discovery_notes, [])

  def test_only_the_named_gateway_is_discovered(self):
    raw = [{"name": f"{_GW_BASE}/first-gw"}, {"name": f"{_GW_BASE}/custom-gw"}]
    self.assertEqual(self._discovered_raw_gateways(raw), [raw[1]])

  def test_egress_gateway_is_discovered_when_no_name_is_given(self):
    raw = [{"name": f"{_GW_BASE}/first-gw"}, _EGRESS_GW]
    self.assertEqual(self._discovered_raw_gateways(raw, None), [_EGRESS_GW])

  def test_missing_named_gateway_does_not_fall_back_to_egress(self):
    raw = [{"name": f"{_GW_BASE}/first-gw"}, _EGRESS_GW]
    self.assertEqual(self._discovered_raw_gateways(raw), [])

  def test_no_gateway_is_discovered_without_a_name_or_egress(self):
    raw = [{"name": f"{_GW_BASE}/first-gw"}, {"name": f"{_GW_BASE}/other-gw"}]
    self.assertEqual(self._discovered_raw_gateways(raw, None), [])

  def test_the_only_egress_gateway_is_chosen_without_a_name(self):
    raw = [{"name": f"{_GW_BASE}/ingress-gw"}, _EGRESS_GW]
    self.assertEqual(self._discovered_raw_gateways(raw, None), [_EGRESS_GW])

  def test_several_egress_gateways_without_a_name_stop(self):
    second = {**_EGRESS_GW, "name": f"{_GW_BASE}/another-gw"}
    with self.assertRaises(teardown.TeardownError) as caught:
      self._discovered_raw_gateways([_EGRESS_GW, second], None)
    self.assertIn("another-gw, egress-gw", str(caught.exception))
    self.assertIn("--gateway-name", str(caught.exception))

  def test_several_egress_gateways_with_a_name_use_that_one(self):
    second = {**_EGRESS_GW, "name": f"{_GW_BASE}/another-gw"}
    self.assertEqual(
        self._discovered_raw_gateways([_EGRESS_GW, second], "another-gw"),
        [second],
    )

  def _discovered_raw_gateways(self, raw, gateway_name="custom-gw"):
    """Returns the raw gateways _find_gateway passes to discover_gateway."""
    with (
        mock.patch.object(
            teardown.disc,
            "resolve_gateways",
            return_value=teardown.disc.Listing(raw),
        ),
        mock.patch.object(
            teardown.disc,
            "discover_gateway",
            return_value=teardown.disc.GatewayTopology(),
        ) as discover,
    ):
      teardown._find_gateway(
          self._ctx(), gateway_name, teardown.TeardownTarget()
      )
    return [call.args[1] for call in discover.call_args_list]

  def _ctx(self, client=None):
    return teardown.ctx_mod.Context(
        project="test-proj",
        region="us-central1",
        gateway_name="custom-gw",
        client=client or RecordingClient(),
        as_json=False,
    )

  def _target_with(self, resolved, gateway=None, client=None):
    with (
        mock.patch.object(
            teardown.disc, "resolve_gateways", return_value=resolved
        ),
        mock.patch.object(
            teardown.disc, "discover_gateway", return_value=gateway
        ),
    ):
      return teardown._discover_teardown_target(self._ctx(client), "custom-gw")

  def test_unreadable_gateway_list_is_a_read_failure(self):
    target = self._target_with(
        teardown.disc.Listing(None, "Could not list Agent Gateways: 403")
    )
    self.assertEqual(
        target.read_failures, ["Could not list Agent Gateways: 403"]
    )
    self.assertEqual(target.discovery_notes, [])

  def test_disabled_gateway_api_is_only_noted(self):
    target = self._target_with(
        teardown.disc.Listing(None, "API disabled", service_disabled=True)
    )
    self.assertEqual(target.read_failures, [])
    self.assertEqual(target.discovery_notes, ["API disabled"])

  def test_unreadable_gateway_lists_are_read_failures(self):
    target = self._target_with(
        teardown.disc.Listing([{"name": "custom-gw"}]),
        gateway=_gateway_with_unreadable_authz(disabled=False),
    )
    self.assertEqual(
        target.read_failures, ["Could not list authz policies: 403"]
    )
    self.assertEqual(target.discovery_notes, [])

  def test_disabled_gateway_lists_are_only_noted(self):
    target = self._target_with(
        teardown.disc.Listing([{"name": "custom-gw"}]),
        gateway=_gateway_with_unreadable_authz(disabled=True),
    )
    self.assertEqual(target.read_failures, [])
    self.assertEqual(
        target.discovery_notes, ["Could not list authz policies: 403"]
    )

  def _run_teardown_yes(self, client, **discover_gateway):
    """Runs a confirmed JSON teardown of custom-gw; returns (rc, stdout)."""
    args = _teardown_args("--json", "--yes", "--gateway-name=custom-gw")
    out = io.StringIO()
    with (
        mock.patch.object(gcp, "GcpClient", return_value=client),
        mock.patch.object(
            teardown.disc,
            "resolve_gateways",
            return_value=teardown.disc.Listing(
                [{"name": f"{_GW_BASE}/custom-gw"}]
            ),
        ),
        mock.patch.object(
            teardown.disc, "discover_gateway", **discover_gateway
        ),
        mock.patch("sys.stdout", out),
    ):
      rc = teardown.run(args)
    return rc, out.getvalue()

  def test_discovery_bug_stops_teardown_before_any_delete(self):
    client = RecordingClient()
    with self.assertRaises(KeyError):
      self._run_teardown_yes(client, side_effect=KeyError("name"))
    self.assertEqual(client.mutations, [])

  def test_read_failure_stops_teardown_before_any_delete(self):
    client = RecordingClient()
    rc, out = self._run_teardown_yes(
        client, return_value=_gateway_with_unreadable_authz(disabled=False)
    )
    self.assertEqual(rc, 1)
    payload = json.loads(out)
    self.assertEqual(payload["status"], "ERROR")
    self.assertIn("Could not list authz policies: 403", payload["error"])
    self.assertEqual(client.mutations, [])

  def test_disabled_api_does_not_stop_teardown(self):
    rc, out = self._run_teardown_yes(
        RecordingClient(),
        return_value=_gateway_with_unreadable_authz(disabled=True),
    )
    self.assertEqual(rc, 0)
    self.assertEqual(json.loads(out)["status"], "OK")

  def test_plan_warns_about_discovery_notes(self):
    plan = {
        "project": "p",
        "region": "r",
        "resources": [],
        "discovery_notes": ["Could not list authz policies: 403"],
    }
    out = io.StringIO()
    with mock.patch("sys.stdout", out):
      teardown.render_teardown_plan(plan)
    self.assertIn("only default names are planned", out.getvalue())
    self.assertIn("=\n\n  Note:", out.getvalue())
    self.assertIn("Could not list authz policies: 403", out.getvalue())

  def test_preserve_gateway_plan_and_execution(self):
    deleted_urls = set()
    client = _tracking_client(deleted_urls, _sgp_routes(deleted_urls))

    # 1. Verify --plan --preserve-gateway
    rc, plan_payload = _run_json(client, "--plan", "--preserve-gateway")

    self.assertEqual(rc, 0)
    self.assertEqual(client.mutations, [])
    actions_by_name = {
        (item["resource"], item["name"]): item["action"]
        for item in plan_payload["plan"]["resources"]
    }
    self.assertEqual(
        actions_by_name[("Agent Gateway", "sgp-agent-gateway")],
        "UNWIRE SGP DNS (keeps the gateway)",
    )
    self.assertEqual(
        actions_by_name[("AuthZ Policy", "allow-policy")],
        "PRESERVE (--preserve-gateway)",
    )
    self.assertEqual(
        actions_by_name[("AuthZ Policy", "sgp-authz-policy")], "DELETE"
    )
    self.assertEqual(
        actions_by_name[("AuthZ Extension", "sgp-extension")], "DELETE"
    )
    self.assertEqual(
        actions_by_name[("Network Attachment", "sgp-nw-attachment")],
        "PRESERVE (--preserve-gateway)",
    )
    self.assertEqual(
        actions_by_name[("VPC Network", "agent-network")],
        "PRESERVE (--preserve-gateway)",
    )

    # 2. Verify execution with --preserve-gateway --yes
    rc, res_json = _run_json(client, "--yes", "--preserve-gateway")

    self.assertEqual(rc, 0)
    self.assertEqual(res_json["status"], "OK")
    self.assertIn("agentGateway:sgp-agent-gateway", res_json["preserved"])
    self.assertIn("authzPolicy:allow-policy", res_json["preserved"])
    self.assertIn("networkAttachment:sgp-nw-attachment", res_json["preserved"])
    self.assertIn("network:agent-network", res_json["preserved"])

    deleted_ops = _deleted_urls(client)
    patched_ops = [(m[1], m[2]) for m in client.mutations if m[0] == "PATCH"]

    # SGP resources deleted
    self.assertTrue(any("sgp-authz-policy" in u for u in deleted_ops))
    self.assertTrue(any("sgp-extension" in u for u in deleted_ops))
    self.assertTrue(any("sgp-psc-endpoint" in u for u in deleted_ops))

    # Gateway and networking NOT deleted
    self.assertFalse(any("agentGateways/" in u for u in deleted_ops))
    self.assertFalse(any("allow-policy" in u for u in deleted_ops))
    self.assertFalse(any("networkAttachments/" in u for u in deleted_ops))
    self.assertFalse(any("firewalls/" in u for u in deleted_ops))
    self.assertFalse(any("subnetworks/" in u for u in deleted_ops))
    self.assertFalse(any("global/networks/" in u for u in deleted_ops))

    # Gateway DNS peering patched to remove internal.sgp.local.
    self.assertEqual(len(patched_ops), 1)
    self.assertIn(
        "agentGateways/sgp-agent-gateway"
        "?updateMask=networkConfig.dnsPeeringConfig",
        patched_ops[0][0],
    )
    self.assertEqual(
        patched_ops[0][1]["networkConfig"]["dnsPeeringConfig"]["domains"],
        ["corp.example.com."],
    )

  def test_unwiring_dns_polls_the_operation_at_a_real_url(self):
    # The PATCH returns a running operation; it must be polled under /v1/,
    # not /v1/v1/, or teardown stops after the gateway already changed.
    op_name = "projects/p/locations/r/operations/op-1"
    client = mock.MagicMock()
    client.patch.return_value = gcp.Response(
        200, {"name": op_name, "done": False}, "{}"
    )
    client.get.return_value = gcp.Response(
        200, {"name": op_name, "done": True}, "{}"
    )
    ctx = mock.MagicMock(as_json=True, client=client)
    summary = teardown.TeardownSummary()
    teardown._unwire_gateway_sgp_dns(
        ctx,
        summary,
        "https://networkservices.googleapis.com/v1/projects/p/locations/r"
        "/agentGateways/gw",
        "gateway gw",
        "agentGateway:gw",
        {"domains": ["internal.sgp.local."]},
        [],
    )
    client.get.assert_called_once_with(
        f"https://networkservices.googleapis.com/v1/{op_name}",
        user_project=True,
    )
    self.assertEqual(summary.preserved, ["agentGateway:gw"])

  def test_unwiring_the_only_dns_domain_drops_the_peering_config(self):
    # After setup, the SGP domain is usually the only one. An empty
    # dnsPeeringConfig is rejected (its domains are required), so the body
    # must omit the field while the mask names it.
    client = mock.MagicMock()
    client.patch.return_value = gcp.Response(200, {"done": True}, "{}")
    ctx = mock.MagicMock(as_json=True, client=client)
    teardown._unwire_gateway_sgp_dns(
        ctx,
        teardown.TeardownSummary(),
        "https://networkservices.googleapis.com/v1/projects/p/locations/r"
        "/agentGateways/gw",
        "gateway gw",
        "agentGateway:gw",
        {
            "domains": ["us-central1.internal.sgp.local."],
            "targetProject": "p",
            "targetNetwork": "projects/p/global/networks/n",
        },
        [],
    )
    url, body = client.patch.call_args[0][:2]
    self.assertIn("?updateMask=networkConfig.dnsPeeringConfig", url)
    self.assertEqual(body, {"networkConfig": {}})

  def test_preserve_gateway_keeps_authz_policies_sgp_does_not_own(self):
    other_ext_policy = {
        "name": "user-custom",
        "action": "CUSTOM",
        "target": _ON_SGP_GATEWAY,
        "customProvider": {
            "authzExtension": {"resources": ["projects/p/authzExtensions/iap"]}
        },
    }
    user_allow_policy = {
        "name": "user-allow",
        "action": "ALLOW",
        "target": _ON_SGP_GATEWAY,
    }
    policies = {
        "sgp-authz-policy": _SGP_AUTHZ_POLICY,
        "user-custom": other_ext_policy,
        "user-allow": user_allow_policy,
    }
    deleted = set()

    def _get(url):
      name = url.rsplit("/", 1)[-1]
      if name in deleted or name not in policies:
        return gcp.Response(404, None, "")
      return gcp.Response(200, policies[name], "")

    client = RecordingClient(get_routes={"authzPolicies/": _get})
    orig_delete = client.delete

    def _tracking_delete(url, user_project=False):
      deleted.add(url.rsplit("/", 1)[-1])
      return orig_delete(url, user_project=user_project)

    client.delete = _tracking_delete
    target = teardown.TeardownTarget(
        authz_policies=list(policies),
        authz_extensions=["sgp-extension"],
        preserve_gateway=True,
    )
    ctx = self._dns_ctx(client)
    summary = _execute(ctx, teardown.inspect_authz(ctx, target))

    self.assertEqual(summary.deleted, ["authzPolicy:sgp-authz-policy"])
    self.assertEqual(
        summary.preserved,
        ["authzPolicy:user-custom", "authzPolicy:user-allow"],
    )

  def _run_failing_after_policy_delete(self, args):
    """Runs a teardown whose authz policy delete fails after policy deletes."""
    policies = gcp.Response(
        200,
        {"semanticGovernancePolicies": [{"name": "policies/pol-1"}]},
        "",
    )
    client = RecordingClient(
        get_routes={
            "semanticGovernancePolicies": policies,
            "authzPolicies/sgp-authz-policy": gcp.Response(
                200, _SGP_AUTHZ_POLICY, ""
            ),
        },
        delete_routes={
            "authzPolicies/": gcp.Response(500, None, "backend error")
        },
    )
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with mock.patch("sys.stdout", out_buf):
        with mock.patch("sys.stderr", err_buf):
          rc = teardown.run(args)
    return rc, out_buf.getvalue(), err_buf.getvalue()

  def test_json_failure_reports_what_was_already_deleted(self):
    rc, out, _ = self._run_failing_after_policy_delete(
        _teardown_args("--json", "--yes")
    )

    self.assertEqual(rc, 1)
    res_json = json.loads(out)
    self.assertEqual(res_json["status"], "ERROR")
    self.assertEqual(res_json["deleted"], ["policy:pol-1"])
    self.assertIn("absent", res_json)
    self.assertIn("preserved", res_json)

  def test_text_failure_lists_what_was_already_deleted(self):
    rc, _, err = self._run_failing_after_policy_delete(_teardown_args("--yes"))

    self.assertEqual(rc, 1)
    self.assertIn("Deleted before the failure:\n  - policy:pol-1\n", err)

  def test_other_regions_check_runs_once_per_teardown(self):
    aggregated_reads = []

    def _aggregated(url):
      aggregated_reads.append(url)
      return gcp.Response(200, {"items": {}}, "")

    client = RecordingClient(get_routes={"aggregated/subnetworks": _aggregated})
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with mock.patch("sys.stdout", io.StringIO()):
        rc = teardown.run(_teardown_args("--json", "--yes"))

    self.assertEqual(rc, 0)
    self.assertEqual(len(aggregated_reads), 1)

  def _dns_ctx(self, client):
    return teardown.ctx_mod.Context(
        project="test-proj",
        region="us-central1",
        gateway_name="sgp-agent-gateway",
        client=client,
        as_json=False,
    )

  def test_purge_zone_records_clears_non_soa_ns_records(self):
    zone_url = (
        "https://dns.googleapis.com/dns/v1/projects/test-proj"
        "/managedZones/sgp-private-zone-us-central1"
    )
    client = RecordingClient(
        get_routes={
            f"{zone_url}/rrsets": gcp.Response(
                200,
                {
                    "rrsets": [
                        {"name": "z.", "type": "SOA", "rrdatas": ["ns. h. 1"]},
                        {"name": "z.", "type": "NS", "rrdatas": ["ns."]},
                        {
                            "name": (
                                "sgp-service.us-central1.internal.sgp.local."
                            ),
                            "type": "A",
                            "rrdatas": ["10.11.12.2"],
                        },
                    ]
                },
                "",
            )
        }
    )
    teardown._purge_zone_records(
        self._dns_ctx(client), zone_url, "DNS zone 'z'"
    )

    posts = [(u, b) for (m, u, b) in client.mutations if m == "POST"]
    self.assertEqual(len(posts), 1)
    url, body = posts[0]
    self.assertEqual(url, f"{zone_url}/changes")
    # SOA and NS records must never be submitted for deletion.
    self.assertEqual([r["type"] for r in body["deletions"]], ["A"])

  def test_purge_zone_records_reads_every_page(self):
    zone_url = (
        "https://dns.googleapis.com/dns/v1/projects/test-proj"
        "/managedZones/big-zone"
    )

    def record(name):
      return {"name": name, "type": "A", "rrdatas": ["10.0.0.1"]}

    client = RecordingClient(
        get_routes={
            "rrsets?pageToken=p2": gcp.Response(
                200, {"rrsets": [record("b.z.")]}, ""
            ),
            f"{zone_url}/rrsets": gcp.Response(
                200, {"rrsets": [record("a.z.")], "nextPageToken": "p2"}, ""
            ),
        }
    )
    teardown._purge_zone_records(self._dns_ctx(client), zone_url, "zone 'z'")

    posts = [b for (m, _, b) in client.mutations if m == "POST"]
    self.assertEqual(
        [r["name"] for r in posts[0]["deletions"]], ["a.z.", "b.z."]
    )

  def test_purge_zone_records_raises_when_records_are_unreadable(self):
    zone_url = (
        "https://dns.googleapis.com/dns/v1/projects/test-proj/managedZones/z"
    )
    client = RecordingClient(
        get_routes={f"{zone_url}/rrsets": gcp.Response(403, None, "denied")}
    )
    with self.assertRaises(teardown.TeardownError) as cm:
      teardown._purge_zone_records(self._dns_ctx(client), zone_url, "zone 'z'")
    self.assertIn("Could not list the records of zone 'z'", str(cm.exception))
    self.assertEqual(client.mutations, [])

  def test_purge_zone_records_noop_when_only_soa_ns_present(self):
    zone_url = (
        "https://dns.googleapis.com/dns/v1/projects/test-proj"
        "/managedZones/empty-zone"
    )
    client = RecordingClient(
        get_routes={
            f"{zone_url}/rrsets": gcp.Response(
                200,
                {
                    "rrsets": [
                        {"name": "z.", "type": "SOA", "rrdatas": ["ns. h. 1"]},
                        {"name": "z.", "type": "NS", "rrdatas": ["ns."]},
                    ]
                },
                "",
            )
        }
    )
    teardown._purge_zone_records(
        self._dns_ctx(client), zone_url, "DNS zone 'z'"
    )
    self.assertEqual(client.mutations, [])

  def test_purge_zone_records_raises_on_change_failure(self):
    zone_url = (
        "https://dns.googleapis.com/dns/v1/projects/test-proj"
        "/managedZones/sgp-private-zone-us-central1"
    )
    client = RecordingClient(
        get_routes={
            f"{zone_url}/rrsets": gcp.Response(
                200,
                {
                    "rrsets": [
                        {"name": "a.", "type": "A", "rrdatas": ["1.2.3.4"]}
                    ]
                },
                "",
            )
        },
        post_routes={f"{zone_url}/changes": gcp.Response(400, None, "boom")},
    )
    with self.assertRaises(teardown.TeardownError):
      teardown._purge_zone_records(
          self._dns_ctx(client), zone_url, "DNS zone 'z'"
      )

  def test_delete_managed_zone_clears_records_before_deleting_zone(self):
    zone_url = (
        "https://dns.googleapis.com/dns/v1/projects/test-proj"
        "/managedZones/sgp-private-zone-us-central1"
    )
    client = RecordingClient(
        get_routes={
            f"{zone_url}/rrsets": gcp.Response(
                200,
                {
                    "rrsets": [{
                        "name": "sgp-service.us-central1.internal.sgp.local.",
                        "type": "A",
                        "rrdatas": ["10.11.12.2"],
                    }]
                },
                "",
            )
        }
    )
    summary = teardown.TeardownSummary()
    teardown._delete_managed_zone(
        self._dns_ctx(client),
        summary,
        zone_url,
        "sgp-private-zone-us-central1",
    )

    kinds = [(m, u) for (m, u, _) in client.mutations]
    change_idx = next(
        i
        for i, (m, u) in enumerate(kinds)
        if m == "POST" and u == f"{zone_url}/changes"
    )
    delete_idx = next(
        i for i, (m, u) in enumerate(kinds) if m == "DELETE" and u == zone_url
    )
    # Records must be cleared before the zone DELETE, or Cloud DNS returns
    # HTTP 400 containerNotEmpty.
    self.assertLess(change_idx, delete_idx)
    self.assertIn("managedZone:sgp-private-zone-us-central1", summary.deleted)

  def _mutating_step_cases(self):
    """Maps each step's error label to (step, GET routes it needs)."""
    gateway = gcp.Response(
        200,
        {
            "networkConfig": {
                "dnsPeeringConfig": {"domains": ["internal.sgp.local."]}
            }
        },
        "",
    )
    policies = gcp.Response(
        200,
        {"semanticGovernancePolicies": [{"name": "policies/x"}]},
        "",
    )

    def step(inspect, **target_fields):
      target = teardown.TeardownTarget(**target_fields)
      return lambda ctx, summary: _execute(ctx, inspect(ctx, target), summary)

    return {
        "SGP policy": (
            step(teardown.inspect_sgp_policies),
            {"semanticGovernancePolicies": policies},
        ),
        "AuthZ policy": (
            step(teardown.inspect_authz),
            {"authzPolicies/": gcp.Response(200, _SGP_AUTHZ_POLICY, "")},
        ),
        "AuthZ extension": (
            step(teardown.inspect_authz),
            {
                "authzExtensions/": gcp.Response(
                    200, {"service": _SGP_SERVICE}, ""
                )
            },
        ),
        "Agent Gateway": (
            step(teardown.inspect_gateway),
            {"agentGateways/": gateway},
        ),
        "SGP DNS peering": (
            step(teardown.inspect_gateway, preserve_gateway=True),
            {"agentGateways/": gateway},
        ),
        "SGP Engine": (
            step(teardown.inspect_psc_and_engine),
            {
                "semanticGovernancePolicyEngine": gcp.Response(
                    200, {"state": "ACTIVE"}, ""
                )
            },
        ),
    }

  def test_failed_lro_stops_teardown_without_recording_success(self):
    pending = gcp.Response(200, {"name": "operations/op", "done": False}, "")
    for what, (step, get_routes) in self._mutating_step_cases().items():
      with self.subTest(what):
        client = RecordingClient(
            get_routes=get_routes,
            delete_routes={"": pending},
            patch_routes={"": pending},
            post_routes={"": pending},
        )
        summary = teardown.TeardownSummary()
        with mock.patch.object(gcp, "poll_lro", return_value=(False, "boom")):
          with self.assertRaisesRegex(teardown.TeardownError, f"{what}.*boom"):
            step(self._dns_ctx(client), summary)
        self.assertEqual(summary.deleted, [])
        self.assertEqual(summary.preserved, [])

  def test_rejected_request_reports_api_message_not_raw_body(self):
    raw_body = '{"error": {"code": 500, "message": "backend unavailable"}}'
    rejected = gcp.Response(
        500, {"error": {"message": "backend unavailable"}}, raw_body
    )
    for what, (step, get_routes) in self._mutating_step_cases().items():
      with self.subTest(what):
        client = RecordingClient(
            get_routes=get_routes,
            delete_routes={"": rejected},
            patch_routes={"": rejected},
            post_routes={"": rejected},
        )
        with self.assertRaisesRegex(
            teardown.TeardownError,
            rf"{what}.*\(HTTP 500\): backend unavailable$",
        ):
          step(self._dns_ctx(client), teardown.TeardownSummary())

  def test_psc_forwarding_rule_is_deleted_before_engine_deprovision(self):
    client = RecordingClient(
        get_routes={
            "forwardingRules/": gcp.Response(
                200, {"name": "sgp-psc-endpoint", **_ON_SGP_NETWORK}, ""
            ),
            "semanticGovernancePolicyEngine": gcp.Response(
                200, {"state": "ACTIVE"}, ""
            ),
        },
    )
    summary = self._execute_engine_step(client)

    kinds = [(m, u) for (m, u, _) in client.mutations]
    fr_delete_idx = next(
        i
        for i, (m, u) in enumerate(kinds)
        if m == "DELETE" and "forwardingRules/sgp-psc-endpoint" in u
    )
    deprovision_idx = next(
        i
        for i, (m, u) in enumerate(kinds)
        if m == "POST" and u.endswith(":deprovision")
    )
    self.assertLess(fr_delete_idx, deprovision_idx)
    self.assertIn("forwardingRule:sgp-psc-endpoint", summary.deleted)
    self.assertIn("sgpEngine", summary.deleted)

  def _execute_engine_step(self, client):
    ctx = self._dns_ctx(client)
    return _execute(
        ctx, teardown.inspect_psc_and_engine(ctx, teardown.TeardownTarget())
    )

  def test_every_page_of_policies_is_deleted(self):
    def get(url, user_project=False):
      del user_project
      if "pageToken=page-2" in url:
        return gcp.Response(
            200, {"semanticGovernancePolicies": [{"name": f"{base}/p11"}]}, "{}"
        )
      first = [{"name": f"{base}/p{i}"} for i in range(1, 11)]
      return gcp.Response(
          200,
          {"semanticGovernancePolicies": first, "nextPageToken": "page-2"},
          "{}",
      )

    base = "projects/p/locations/r/semanticGovernancePolicies"
    client = mock.MagicMock()
    client.get.side_effect = get
    decisions = teardown.inspect_sgp_policies(
        self._dns_ctx(client), teardown.TeardownTarget()
    )
    self.assertEqual(
        [d.name for d in decisions], [f"p{i}" for i in range(1, 12)]
    )

  def test_failed_read_stops_inspection_instead_of_reporting_absent(self):
    forbidden = gcp.Response(403, None, "permission denied")
    cases = {
        "SGP governance policies": (teardown.inspect_sgp_policies, ""),
        "AuthZ policy": (teardown.inspect_authz, "authzPolicies/"),
        "AuthZ extension": (teardown.inspect_authz, "authzExtensions/"),
        "Agent Gateway": (teardown.inspect_gateway, ""),
        "PSC forwarding rule": (teardown.inspect_psc_and_engine, ""),
        "the SGP Engine": (
            teardown.inspect_psc_and_engine,
            "semanticGovernancePolicyEngine",
        ),
        "reserved static IP": (teardown.inspect_psc_ip_and_dns, ""),
        "DNS zone": (teardown.inspect_psc_ip_and_dns, "managedZones/"),
        "network attachment": (teardown.inspect_networking, ""),
        "firewall rule": (teardown.inspect_networking, "firewalls/"),
        "subnetwork": (teardown.inspect_networking, "subnetworks/"),
        "VPC network": (teardown.inspect_networking, "global/networks/"),
    }
    target = teardown.TeardownTarget(dns_zones=["sgp-private-zone-r"])
    for label, case in cases.items():
      inspect_step, route = case
      with self.subTest(label):
        client = RecordingClient(get_routes={route: forbidden})
        with self.assertRaisesRegex(
            teardown.TeardownError, f"Could not read {label}"
        ):
          inspect_step(self._dns_ctx(client), target)

  def test_read_failure_in_a_late_step_stops_teardown_before_any_delete(self):
    deleted_urls = set()
    get_routes = _overriding(
        {"subnetworks/": gcp.Response(403, None, "permission denied")},
        _sgp_routes(deleted_urls),
    )
    client = _tracking_client(deleted_urls, get_routes)

    rc, res_json = _run_json(client, "--yes")

    self.assertEqual(rc, 1)
    self.assertEqual(res_json["status"], "ERROR")
    self.assertIn("Could not read subnetwork", res_json["error"])
    self.assertEqual(client.mutations, [])

  def test_disabled_api_counts_as_absent(self):
    disabled = gcp.Response(403, None, "SERVICE_DISABLED")
    client = RecordingClient(
        get_routes={"semanticGovernancePolicyEngine": disabled}
    )
    summary = self._execute_engine_step(client)
    self.assertIn("sgpEngine", summary.absent)
    self.assertFalse(
        [u for (m, u, _) in client.mutations if u.endswith(":deprovision")]
    )

  def test_deprovisioning_engine_is_deprovisioned_again(self):
    client = RecordingClient(
        get_routes={
            "semanticGovernancePolicyEngine": gcp.Response(
                200, {"state": "DEPROVISIONING"}, ""
            )
        },
        post_routes={
            ":deprovision": gcp.Response(
                200, {"name": "operations/op", "done": False}, ""
            )
        },
    )
    with mock.patch.object(
        gcp, "poll_lro", return_value=(True, "")
    ) as poll_lro:
      summary = self._execute_engine_step(client)
    self.assertTrue(
        [u for (m, u, _) in client.mutations if u.endswith(":deprovision")]
    )
    poll_lro.assert_called_once()
    self.assertIn("sgpEngine", summary.deleted)

  def test_provisioning_engine_is_deprovisioned_after_provisioning_ends(self):
    engine_states = ["PROVISIONING", "PROVISIONING", "ACTIVE"]
    current = {}

    def get_engine(unused_url):
      current["state"] = engine_states.pop(0) if engine_states else "ACTIVE"
      return gcp.Response(200, {"state": current["state"]}, "")

    def deprovision(unused_url, unused_body):
      # Mirrors the API, which rejects :deprovision during provisioning.
      if current["state"] == "PROVISIONING":
        return gcp.Response(400, None, "FAILED_PRECONDITION")
      return gcp.Response(200, {"done": True}, "")

    client = RecordingClient(
        get_routes={"semanticGovernancePolicyEngine": get_engine},
        post_routes={":deprovision": deprovision},
    )
    summary = self._execute_engine_step(client)
    self.assertTrue(
        [u for (_, u, _) in client.mutations if u.endswith(":deprovision")]
    )
    self.assertIn("sgpEngine", summary.deleted)

  def test_engine_still_provisioning_at_timeout_suggests_retry(self):
    client = RecordingClient(
        get_routes={
            "semanticGovernancePolicyEngine": gcp.Response(
                200, {"state": "PROVISIONING"}, ""
            )
        }
    )
    with mock.patch.object(teardown, "_ENGINE_TIMEOUT_SECS", 0):
      with self.assertRaisesRegex(
          teardown.TeardownError, "still provisioning.*Retry teardown later"
      ):
        self._execute_engine_step(client)
    self.assertFalse(
        [u for (_, u, _) in client.mutations if u.endswith(":deprovision")]
    )

  def test_regional_firewall_on_another_network_is_kept_with_a_warning(self):
    fw = "allow-internal-us-central1"
    rule = {
        "name": fw,
        "network": "projects/test-proj/global/networks/other",
        "sourceRanges": ["10.11.14.0/24"],
    }
    client = RecordingClient(
        get_routes={f"global/firewalls/{fw}": gcp.Response(200, rule, "")}
    )
    ctx = self._dns_ctx(client)
    summary = _execute(
        ctx, teardown.inspect_networking(ctx, teardown.TeardownTarget())
    )
    self.assertFalse([u for u in _deleted_urls(client) if fw in u])
    self.assertIn(f"firewall:{fw}", summary.preserved)
    self.assertEqual(len(summary.warnings), 1)
    self.assertIn("VPC network 'other'", summary.warnings[0])

  def test_only_sgp_dns_zones_are_teardown_candidates(self):
    gw = teardown.disc.GatewayTopology(
        gateway_name="sgp-agent-gateway",
        private_zones=[
            {"name": "custom-sgp-zone", "dnsName": _REGIONAL_DOMAIN},
            {"name": "corp-zone", "dnsName": "corp.example.com."},
        ],
    )
    target = teardown.TeardownTarget()
    teardown._apply_gateway_names(
        self._dns_ctx(RecordingClient()), target, gw, "sgp-private-zone-r"
    )
    self.assertEqual(
        target.dns_zones, ["custom-sgp-zone", "sgp-private-zone-r"]
    )

  def test_only_sgp_extensions_used_by_this_gateway_are_torn_down(self):
    ext_base = "projects/p/locations/r/authzExtensions"

    def extension(name, service):
      return {"name": f"{ext_base}/{name}", "service": service}

    gw = teardown.disc.GatewayTopology(
        gateway_name="sgp-agent-gateway",
        authz_policies=[{
            "name": "projects/p/locations/r/authzPolicies/p1",
            "customProvider": {
                "authzExtension": {
                    "resources": [
                        f"{ext_base}/custom-sgp-ext",
                        f"{ext_base}/iap-ext",
                    ]
                }
            },
        }],
        authz_extensions=[
            extension("custom-sgp-ext", "sgp-service.r.internal.sgp.local"),
            extension("iap-ext", "iap.example.com"),
            extension("other-gw-sgp-ext", "sgp-service.internal.sgp.local."),
        ],
    )
    target = teardown.TeardownTarget()
    teardown._apply_gateway_names(
        self._dns_ctx(RecordingClient()), target, gw, "sgp-private-zone-r"
    )
    self.assertEqual(
        target.authz_extensions, ["custom-sgp-ext", "sgp-extension"]
    )

  def test_compute_delete_404_after_get_is_recorded_as_absent(self):
    def _exists(url):
      name = url.rsplit("/", 1)[-1]
      return gcp.Response(200, {"name": name, **_ON_SGP_NETWORK}, "")

    client = RecordingClient(
        get_routes={"compute.googleapis.com": _exists},
        delete_routes={
            "compute.googleapis.com": gcp.Response(404, None, "not found")
        },
    )
    ctx = self._dns_ctx(client)
    target = teardown.TeardownTarget()
    summary = teardown.TeardownSummary()
    for inspect in (
        teardown.inspect_psc_and_engine,
        teardown.inspect_psc_ip_and_dns,
        teardown.inspect_networking,
    ):
      _execute(ctx, inspect(ctx, target), summary)

    self.assertEqual(summary.deleted, [])
    self.assertIn("forwardingRule:sgp-psc-endpoint", summary.absent)
    self.assertIn("address:sgp-psc-ip", summary.absent)
    self.assertIn("networkAttachment:sgp-nw-attachment", summary.absent)
    self.assertIn("subnetwork:agent-subnet", summary.absent)
    self.assertIn("network:agent-network", summary.absent)

  def test_execution_does_what_the_plan_shows(self):
    deleted_urls = set()
    other_network = {"network": "projects/test-proj/global/networks/other"}
    get_routes = _overriding(
        {
            "global/firewalls/allow-internal-us-central1": gcp.Response(
                200, other_network, ""
            )
        },
        _sgp_routes(deleted_urls),
    )
    client = _tracking_client(deleted_urls, get_routes)

    rc, plan_payload = _run_json(client, "--plan")
    self.assertEqual(rc, 0)
    rc, res_json = _run_json(client, "--yes")
    self.assertEqual(rc, 0)

    planned = {"DELETE": 0, "DEPROVISION": 0, "PRESERVE": 0, "ABSENT": 0}
    for item in plan_payload["plan"]["resources"]:
      planned[item["action"].split(" (")[0]] += 1
    self.assertEqual(
        len(res_json["deleted"]), planned["DELETE"] + planned["DEPROVISION"]
    )
    self.assertEqual(len(res_json["preserved"]), planned["PRESERVE"])
    self.assertEqual(len(res_json["absent"]), planned["ABSENT"])
    self.assertEqual(res_json["warnings"], plan_payload["plan"]["warnings"])

  def test_agents_on_the_gateway_keep_it_and_what_goes_with_it(self):
    # The API refuses to delete a gateway that agents use; teardown must not
    # delete the allow policy first and then fail on the gateway.
    def engine(engine_id, display, gateway):
      deployment = {}
      if gateway:
        deployment["agentGatewayConfig"] = {
            "agentToAnywhereConfig": {
                "agentGateway": (
                    "projects/123/locations/us-central1/agentGateways/"
                    f"{gateway}"
                )
            }
        }
      return {
          "name": (
              f"projects/123/locations/us-central1/reasoningEngines/{engine_id}"
          ),
          "displayName": display,
          "spec": {"deploymentSpec": deployment},
      }

    engines = [
        engine("1", "clinic-assistant", "sgp-agent-gateway"),
        engine("2", "grocery-concierge", "sgp-agent-gateway"),
        engine("3", "unbound-agent", None),
        engine("4", "elsewhere", "other-gateway"),
    ]
    deleted_urls = set()
    get_routes = _overriding(
        {
            "reasoningEngines": gcp.Response(
                200, {"reasoningEngines": engines}, ""
            )
        },
        _sgp_routes(deleted_urls),
    )
    client = _tracking_client(deleted_urls, get_routes)

    rc, plan_payload = _run_json(client, "--plan")
    self.assertEqual(rc, 0)
    actions = {
        (item["resource"], item["name"]): item["action"]
        for item in plan_payload["plan"]["resources"]
    }
    kept = "PRESERVE (in use by 2 agent(s))"
    self.assertEqual(actions[("AuthZ Policy", "allow-policy")], kept)
    self.assertEqual(actions[("Network Attachment", "sgp-nw-attachment")], kept)
    self.assertEqual(actions[("VPC Network", "agent-network")], kept)
    self.assertEqual(actions[("AuthZ Policy", "sgp-authz-policy")], "DELETE")
    self.assertTrue(
        actions[("Agent Gateway", "sgp-agent-gateway")].startswith("UNWIRE")
    )
    warning = next(
        w for w in plan_payload["plan"]["warnings"] if "agent(s)" in w
    )
    self.assertIn("clinic-assistant, grocery-concierge", warning)
    self.assertNotIn("unbound-agent", warning)
    self.assertIn("--preserve-gateway", warning)

    rc, _ = _run_json(client, "--yes")
    self.assertEqual(rc, 0)
    self.assertFalse(any("agentGateways/" in u for u in _deleted_urls(client)))
    self.assertFalse(any("allow-policy" in u for u in _deleted_urls(client)))

  def test_preserve_gateway_needs_no_agent_warning(self):
    deleted_urls = set()
    client = _tracking_client(deleted_urls, _sgp_routes(deleted_urls))
    rc, plan_payload = _run_json(client, "--plan", "--preserve-gateway")
    self.assertEqual(rc, 0)
    self.assertFalse(
        [w for w in plan_payload["plan"]["warnings"] if "agent(s)" in w]
    )

  def test_resources_setup_did_not_create_are_kept_with_warnings(self):
    deleted_urls = set()
    other_network = {"network": "projects/test-proj/global/networks/other"}
    overrides = {
        "authzPolicies/allow-policy": gcp.Response(
            200,
            {"target": {"resources": [f"{_GW_BASE}/other-gw"]}},
            "",
        ),
        "authzExtensions/sgp-extension": gcp.Response(
            200, {"service": "iap.example.com"}, ""
        ),
        "managedZones/sgp-private-zone-us-central1/rrsets": gcp.Response(
            200, {"rrsets": []}, ""
        ),
        "managedZones/sgp-private-zone-us-central1": gcp.Response(
            200, {"dnsName": "corp.example.com."}, ""
        ),
        "global/firewalls/allow-internal-us-central1": gcp.Response(
            200, other_network, ""
        ),
    }
    get_routes = _overriding(overrides, _sgp_routes(deleted_urls))
    client = _tracking_client(deleted_urls, get_routes)

    rc, plan_payload = _run_json(client, "--plan")
    self.assertEqual(rc, 0)
    self.assertEqual(len(plan_payload["plan"]["warnings"]), 4)
    rc, res_json = _run_json(client, "--yes")

    self.assertEqual(rc, 0)
    self.assertEqual(res_json["warnings"], plan_payload["plan"]["warnings"])
    for key in (
        "authzPolicy:allow-policy",
        "authzExtension:sgp-extension",
        "managedZone:sgp-private-zone-us-central1",
        "firewall:allow-internal-us-central1",
    ):
      with self.subTest(key):
        self.assertIn(key, res_json["preserved"])
        name = key.split(":", 1)[1]
        self.assertFalse([u for u in _deleted_urls(client) if name in u])

  def test_engine_in_unexpected_state_is_kept_with_a_warning(self):
    client = RecordingClient(
        get_routes={
            "semanticGovernancePolicyEngine": gcp.Response(
                200, {"state": "STATE_UNSPECIFIED"}, ""
            )
        }
    )
    summary = self._execute_engine_step(client)
    self.assertIn("sgpEngine", summary.preserved)
    self.assertIn("unexpected state STATE_UNSPECIFIED", summary.warnings[0])
    self.assertEqual(client.mutations, [])

  def test_sgp_dns_domain_match_is_by_label(self):
    for host, expected in (
        ("internal.sgp.local.", True),
        ("us-central1.internal.sgp.local", True),
        ("notinternal.sgp.local.", False),
        ("corp.example.com.", False),
        (None, False),
    ):
      with self.subTest(host):
        self.assertEqual(sgp_defaults.in_sgp_dns_domain(host), expected)


_DASHBOARD_ROUTE = "dashboards/sgp-quickstart-us-central1"
_MANAGED_DASHBOARD = {
    "name": "projects/test-proj/dashboards/sgp-quickstart-us-central1",
    "labels": {dashboard.MANAGED_BY_LABEL: dashboard.MANAGED_BY_VALUE},
}


class TeardownDashboardTest(unittest.TestCase):
  """Step 7: the quickstart dashboard, under the managed-by label rule."""

  def _ctx(self, get_response=None):
    routes = {_DASHBOARD_ROUTE: get_response} if get_response else {}
    return teardown.ctx_mod.Context(
        project="test-proj",
        region="us-central1",
        gateway_name=None,
        client=RecordingClient(get_routes=routes),
        as_json=True,
    )

  def _inspect(self, ctx, **target_fields):
    target = teardown.TeardownTarget(**target_fields)
    (decision,) = teardown.inspect_dashboard(ctx, target)
    return decision

  def test_managed_dashboard_is_deleted(self):
    ctx = self._ctx(gcp.Response(200, _MANAGED_DASHBOARD, ""))
    decision = self._inspect(ctx)
    self.assertEqual(decision.action, "DELETE")
    summary = _execute(ctx, [decision])
    self.assertEqual(summary.deleted, ["dashboard:sgp-quickstart-us-central1"])
    self.assertEqual(
        _deleted_urls(ctx.client),
        [
            "https://monitoring.googleapis.com/v1/projects/test-proj/"
            "dashboards/sgp-quickstart-us-central1"
        ],
    )

  def test_absent_dashboard(self):
    ctx = self._ctx()
    decision = self._inspect(ctx)
    self.assertEqual(decision.action, "ABSENT")
    self.assertEqual(_execute(ctx, [decision]).absent, [decision.key])

  def test_id_without_the_label_is_left_alone_and_noted(self):
    ctx = self._ctx(gcp.Response(200, {"name": "x", "labels": {}}, ""))
    decision = self._inspect(ctx)
    self.assertEqual(decision.action, "PRESERVE")
    self.assertIn("managed-by=agents-cli-sgp", decision.warning)
    summary = _execute(ctx, [decision])
    self.assertEqual(summary.preserved, [decision.key])
    self.assertEqual(len(summary.warnings), 1)
    self.assertEqual(_deleted_urls(ctx.client), [])

  def test_preserve_dashboard_keeps_it_without_reading(self):
    ctx = self._ctx(gcp.Response(200, _MANAGED_DASHBOARD, ""))
    decision = self._inspect(ctx, preserve_dashboard=True)
    self.assertEqual(decision.action, "PRESERVE")
    self.assertEqual(decision.reason, "--preserve-dashboard")
    _execute(ctx, [decision])
    self.assertEqual(_deleted_urls(ctx.client), [])

  def test_unreadable_dashboard_stops_teardown(self):
    denied = gcp.Response(403, {"error": {"message": "denied"}}, "denied")
    with self.assertRaises(teardown.TeardownError) as cm:
      self._inspect(self._ctx(denied))
    self.assertIn(dashboard.VIEWER_ROLE, str(cm.exception))

  def test_disabled_monitoring_api_is_absent(self):
    disabled = gcp.Response(403, None, "SERVICE_DISABLED")
    self.assertEqual(self._inspect(self._ctx(disabled)).action, "ABSENT")

  def test_plan_and_run_include_the_dashboard(self):
    deleted_urls = set()
    routes = _overriding(
        {_DASHBOARD_ROUTE: _get_or_404(deleted_urls, _MANAGED_DASHBOARD)},
        _sgp_routes(deleted_urls),
    )
    client = _tracking_client(deleted_urls, routes)
    rc, plan_payload = _run_json(client, "--plan")
    self.assertEqual(rc, 0)
    rows = plan_payload["plan"]["resources"]
    self.assertIn(
        {
            "resource": "Metrics Dashboard",
            "name": "sgp-quickstart-us-central1",
            "action": "DELETE",
        },
        rows,
    )
    rc, res_json = _run_json(client, "--yes")
    self.assertEqual(rc, 0)
    self.assertIn("dashboard:sgp-quickstart-us-central1", res_json["deleted"])

  def test_run_with_preserve_dashboard(self):
    deleted_urls = set()
    routes = _overriding(
        {_DASHBOARD_ROUTE: _get_or_404(deleted_urls, _MANAGED_DASHBOARD)},
        _sgp_routes(deleted_urls),
    )
    client = _tracking_client(deleted_urls, routes)
    rc, res_json = _run_json(client, "--yes", "--preserve-dashboard")
    self.assertEqual(rc, 0)
    self.assertIn("dashboard:sgp-quickstart-us-central1", res_json["preserved"])
    self.assertFalse(any(_DASHBOARD_ROUTE in u for u in deleted_urls))


if __name__ == "__main__":
  unittest.main()
