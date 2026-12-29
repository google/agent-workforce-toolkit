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

"""Unit tests for `agents-cli sgp setup` (scripts/setup.py)."""

# pylint: disable=protected-access

import argparse
import io
import json
import subprocess
import unittest
from unittest import mock

import fakes
import setup
from sgplib import compute
from sgplib import context as ctx_mod
from sgplib import discovery as disc_mod
from sgplib import endpoints
from sgplib import gcp
from sgplib import report as report_mod
from sgplib import sgp_defaults

_QUIET_STDOUT = mock.patch("sys.stdout", new_callable=io.StringIO)


def setUpModule():
  # Many commands here print progress; keep it out of the test log. A test
  # that checks the output patches sys.stdout itself, inside this patch.
  _QUIET_STDOUT.start()


def tearDownModule():
  _QUIET_STDOUT.stop()


class RecordingClient:
  """Mock GcpClient that routes requests by URL substring.

  Records GET URLs, POST bodies, and all mutations (POST/PATCH/DELETE).
  """

  def __init__(self, get_routes=None, post_routes=None):
    self.get_routes = dict(get_routes or {})
    self.post_routes = dict(post_routes or {})
    self.mutations = []
    self.posts = []
    self.urls = []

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
    self.urls.append(url)
    matched = self._match_route(self.get_routes, url)
    if matched is not None:
      return matched
    return gcp.Response(404, None, "not found")

  format_error = gcp.GcpClient.format_error

  def post(self, url, body, user_project=False):
    del user_project
    self.posts.append(("POST", url, body))
    if ":getIamPolicy" not in url:
      self.mutations.append(("POST", url, body))
    matched = self._match_route(self.post_routes, url, body)
    if matched is not None:
      return matched
    return gcp.Response(200, {"name": "operations/op-1", "done": True}, "{}")

  def patch(self, url, body, user_project=False):
    del user_project
    self.mutations.append(("PATCH", url, body))
    return gcp.Response(200, {"name": "operations/op-1", "done": True}, "{}")

  def delete(self, url, user_project=False):
    del user_project
    self.mutations.append(("DELETE", url, None))
    return gcp.Response(200, {"name": "operations/op-del", "done": True}, "{}")


def _full_iam_policy(project_num="12345"):
  """Builds a complete IAM policy JSON containing all self-managed bindings."""
  ai_sa = f"serviceAccount:{endpoints.aiplatform_service_agent(project_num)}"
  agw_sa = f"serviceAccount:{endpoints.agentgateway_service_agent(project_num)}"
  comp_sa = (
      f"serviceAccount:{project_num}-compute@developer.gserviceaccount.com"
  )
  return {
      "etag": "etag-full",
      "version": 1,
      "bindings": [
          {"role": "roles/aiplatform.serviceAgent", "members": [ai_sa]},
          {"role": "roles/compute.networkViewer", "members": [agw_sa]},
          {"role": "roles/dns.reader", "members": [agw_sa]},
          {"role": "roles/cloudtrace.agent", "members": [ai_sa]},
          {"role": "roles/aiplatform.user", "members": [comp_sa]},
          {"role": "roles/storage.objectViewer", "members": [comp_sa]},
          {"role": "roles/artifactregistry.writer", "members": [comp_sa]},
          {"role": "roles/artifactregistry.repoAdmin", "members": [comp_sa]},
          {"role": "roles/agentregistry.viewer", "members": [comp_sa]},
      ],
  }


def _firewall_rule(url):
  return gcp.Response(
      200,
      {
          "name": url.rsplit("/", 1)[-1],
          "sourceRanges": [
              "10.11.12.0/24",
              "10.11.13.0/24",
              "35.191.0.0/16",
              "130.211.0.0/22",
          ],
      },
      "",
  )


class SetupTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self._orig_iam_wait = setup._IAM_PROPAGATION_SECS
    self._orig_iam_sa_delay = setup._IAM_SA_RETRY_DELAY_SECS
    self._orig_api_prop_delay = setup._API_PROPAGATION_RETRY_DELAY_SECS
    self._orig_poll_int = setup._ENGINE_POLL_INTERVAL_SECS
    self._orig_settle = setup._AUTHZ_SETTLE_SECS
    self._orig_del_poll = setup._AUTHZ_DELETE_POLL_SECS
    self._orig_compute_poll = setup._COMPUTE_POLL_SECS
    setup._IAM_PROPAGATION_SECS = 0
    setup._IAM_SA_RETRY_DELAY_SECS = 0
    setup._API_PROPAGATION_RETRY_DELAY_SECS = 0
    setup._ENGINE_POLL_INTERVAL_SECS = 0
    setup._AUTHZ_SETTLE_SECS = 0
    setup._AUTHZ_DELETE_POLL_SECS = 0
    setup._COMPUTE_POLL_SECS = 0

  def tearDown(self):
    setup._IAM_PROPAGATION_SECS = self._orig_iam_wait
    setup._IAM_SA_RETRY_DELAY_SECS = self._orig_iam_sa_delay
    setup._API_PROPAGATION_RETRY_DELAY_SECS = self._orig_api_prop_delay
    setup._ENGINE_POLL_INTERVAL_SECS = self._orig_poll_int
    setup._AUTHZ_SETTLE_SECS = self._orig_settle
    setup._AUTHZ_DELETE_POLL_SECS = self._orig_del_poll
    setup._COMPUTE_POLL_SECS = self._orig_compute_poll
    super().tearDown()

  def _default_args(self, **overrides):
    """Returns setup args with test defaults, updated by overrides."""
    attrs = {
        "project": "test-proj",
        "region": "us-central1",
        "gateway_name": "sgp-agent-gateway",
        "network": sgp_defaults.NETWORK,
        "subnet": sgp_defaults.SUBNET,
        "proxy_subnet": sgp_defaults.PROXY_SUBNET,
        "subnet_cidr": "",
        "proxy_subnet_cidr": "",
        "dns_zone": sgp_defaults.DNS_ZONE,
        "nw_attachment": sgp_defaults.NW_ATTACHMENT,
        "psc_ip_name": sgp_defaults.PSC_IP,
        "psc_endpoint": sgp_defaults.PSC_ENDPOINT,
        "authz_ext": sgp_defaults.AUTHZ_EXTENSION,
        "authz_policy": sgp_defaults.AUTHZ_POLICY,
        "recreate_authz": False,
        "skip_assess": True,
        "color": False,
        "as_json": False,
        "plan": False,
        "yes": True,
    }
    attrs.update(overrides)
    return argparse.Namespace(**attrs)

  def _make_ctx(self, client, as_json=False):
    return ctx_mod.Context(
        project="test-proj",
        region="us-central1",
        gateway_name="sgp-agent-gateway",
        client=client,
        as_json=as_json,
    )

  def test_idempotent_when_fully_provisioned(self):
    psc_att = "projects/tp-123/regions/us-central1/serviceAttachments/sgp-sa"
    gw_data = {
        "name": (
            "projects/test-proj/locations/us-central1/agentGateways"
            "/sgp-agent-gateway"
        ),
        "googleManaged": {"governedAccessPath": "AGENT_TO_ANYWHERE"},
        "networkConfig": {
            "egress": {
                "networkAttachment": (
                    "projects/test-proj/regions/us-central1/networkAttachments"
                    "/sgp-nw-attachment"
                )
            },
            "dnsPeeringConfig": {
                "domains": ["us-central1.internal.sgp.local."]
            },
        },
        "registries": [
            "//agentregistry.googleapis.com/projects/test-proj/locations"
            "/us-central1"
        ],
    }
    get_routes = {
        "cloudresourcemanager.googleapis.com/v1/projects/test-proj": (
            gcp.Response(
                200,
                {"lifecycleState": "ACTIVE", "projectNumber": "12345"},
                "",
            )
        ),
        "cloudbilling.googleapis.com/v1/projects/test-proj/billingInfo": (
            gcp.Response(200, {"billingEnabled": True}, "")
        ),
        "serviceusage.googleapis.com/v1/projects/test-proj/services": (
            gcp.Response(
                200,
                {
                    "services": [
                        {"config": {"name": api}}
                        for api in setup._required_apis()
                    ]
                },
                "",
            )
        ),
        "operations/": gcp.Response(200, {"done": True}, ""),
        "agentGateways/sgp-agent-gateway": gcp.Response(200, gw_data, ""),
        "agentGateways": gcp.Response(200, {"agentGateways": [gw_data]}, ""),
        "authzPolicies/allow-policy": gcp.Response(
            200, {"name": "allow-policy"}, ""
        ),
        "semanticGovernancePolicyEngine": gcp.Response(
            200,
            {"state": "ACTIVE", "pscServiceAttachment": psc_att},
            "",
        ),
        "global/networks/agent-network": gcp.Response(
            200, {"name": "agent-network"}, ""
        ),
        "subnetworks/agent-subnet": gcp.Response(
            200, {"name": "agent-subnet"}, ""
        ),
        "subnetworks/agent-proxy-subnet": gcp.Response(
            200, {"name": "agent-proxy-subnet"}, ""
        ),
        "global/firewalls/": _firewall_rule,
        "networkAttachments/sgp-nw-attachment": gcp.Response(
            200, {"connectionPreference": "ACCEPT_AUTOMATIC"}, ""
        ),
        "managedZones/sgp-private-zone-us-central1/rrsets": gcp.Response(
            200,
            {
                "rrsets": [{
                    "name": "sgp-service.us-central1.internal.sgp.local.",
                    "rrdatas": ["10.11.12.5"],
                }]
            },
            "",
        ),
        "managedZones/sgp-private-zone-us-central1": gcp.Response(
            200, {"name": "sgp-private-zone-us-central1"}, ""
        ),
        "addresses/sgp-psc-ip": gcp.Response(
            200, {"address": "10.11.12.5"}, ""
        ),
        "forwardingRules/sgp-psc-endpoint": gcp.Response(
            200, {"target": psc_att}, ""
        ),
        "authzExtensions/sgp-extension": gcp.Response(
            200, {"name": "sgp-extension"}, ""
        ),
        "authzPolicies/sgp-authz-policy": gcp.Response(
            200, {"name": "sgp-authz-policy"}, ""
        ),
    }
    get_routes["operations/gen-id-op"] = gcp.Response(200, {"done": True}, "")
    post_routes = {
        ":getIamPolicy": gcp.Response(200, _full_iam_policy("12345"), ""),
        "generateServiceIdentity": gcp.Response(
            200,
            {"name": "operations/gen-id-op", "done": False},
            "",
        ),
    }
    client = RecordingClient(get_routes=get_routes, post_routes=post_routes)

    args = self._default_args()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with mock.patch.object(gcp, "gcloud") as mock_gcloud:
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
          rc = setup.run(args)

    self.assertEqual(rc, 0)
    mock_gcloud.assert_not_called()
    # Only idempotent service identity ensure call should be issued.
    self.assertIn(
        "https://serviceusage.googleapis.com/v1beta1/operations/gen-id-op",
        client.urls,
    )
    self.assertEqual(
        [m[1] for m in client.mutations],
        [
            "https://serviceusage.googleapis.com/v1beta1/projects/test-proj"
            "/services/aiplatform.googleapis.com:generateServiceIdentity"
        ],
    )

  def test_bootstrap_403_triggers_gcloud_enable_then_retries_rest(self):
    get_routes = {
        "cloudresourcemanager.googleapis.com/v1/projects/test-proj": [
            gcp.Response(
                403,
                None,
                "Cloud Resource Manager API has not been used in project"
                " test-proj before or it is disabled. SERVICE_DISABLED",
            ),
            gcp.Response(
                200,
                {"lifecycleState": "ACTIVE", "projectNumber": "12345"},
                "",
            ),
        ],
        "cloudbilling.googleapis.com/v1/projects/test-proj/billingInfo": (
            gcp.Response(200, {"billingEnabled": True}, "")
        ),
    }
    client = RecordingClient(get_routes=get_routes)
    ctx = self._make_ctx(client)

    with mock.patch.object(
        gcp,
        "gcloud",
        return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""),
    ) as mock_gcloud:
      proj_num = setup.check_prerequisites(ctx)

    self.assertEqual(proj_num, "12345")
    mock_gcloud.assert_called_once_with([
        "services",
        "enable",
        "serviceusage.googleapis.com",
        "cloudresourcemanager.googleapis.com",
        "cloudbilling.googleapis.com",
        "iam.googleapis.com",
        "--project=test-proj",
    ])

  def test_call_with_agw_retry_logs_description_when_verbose(self):
    calls = 0

    def flaky():
      nonlocal calls
      calls += 1
      if calls < 2:
        raise setup.SetupError("Resource is not in ready state")
      return "done"

    err = io.StringIO()
    with mock.patch.object(gcp, "is_verbose", return_value=True):
      with mock.patch("sys.stderr", err):
        with mock.patch("time.sleep"):
          result = setup._call_with_agw_retry(flaky, "sample resource")
    self.assertEqual(result, "done")
    self.assertIn(
        "Agent Gateway not ready for sample resource; retrying",
        err.getvalue(),
    )

  def test_psc_drift_detection_recreates_forwarding_rule_and_refreshes_authz(
      self,
  ):
    new_att = "projects/new-tp/regions/us-central1/serviceAttachments/new-sa"
    old_att = "projects/old-tp/regions/us-central1/serviceAttachments/old-sa"

    gw_data = {
        "name": (
            "projects/test-proj/locations/us-central1/agentGateways"
            "/sgp-agent-gateway"
        ),
        "googleManaged": {"governedAccessPath": "AGENT_TO_ANYWHERE"},
        "networkConfig": {
            "egress": {
                "networkAttachment": (
                    "projects/test-proj/regions/us-central1/networkAttachments"
                    "/sgp-nw-attachment"
                )
            },
            "dnsPeeringConfig": {"domains": ["internal.sgp.local."]},
        },
        "registries": [
            "//agentregistry.googleapis.com/projects/test-proj/locations"
            "/us-central1"
        ],
    }

    ext_deleted = False

    def _ext_handler(url):
      del url
      if ext_deleted:
        return gcp.Response(404, None, "")
      return gcp.Response(200, {"name": "sgp-extension"}, "")

    routes = {
        "operations/": gcp.Response(200, {"done": True}, ""),
        "agentGateways/sgp-agent-gateway": gcp.Response(200, gw_data, ""),
        "agentGateways": gcp.Response(200, {"agentGateways": [gw_data]}, ""),
        "authzPolicies/allow-policy": gcp.Response(
            200, {"name": "allow-policy"}, ""
        ),
        "semanticGovernancePolicyEngine": gcp.Response(
            200, {"state": "ACTIVE", "pscServiceAttachment": new_att}, ""
        ),
        "global/networks/agent-network": gcp.Response(
            200, {"name": "agent-network"}, ""
        ),
        "subnetworks/": gcp.Response(200, {"name": "sub"}, ""),
        "global/firewalls/": gcp.Response(200, {"name": "fw"}, ""),
        "networkAttachments/": gcp.Response(
            200, {"connectionPreference": "ACCEPT_AUTOMATIC"}, ""
        ),
        "managedZones/sgp-private-zone-us-central1/rrsets": gcp.Response(
            200, {"rrsets": [{"rrdatas": ["10.11.12.5"]}]}, ""
        ),
        "managedZones/sgp-private-zone-us-central1": gcp.Response(
            200, {"name": "sgp-private-zone-us-central1"}, ""
        ),
        "addresses/sgp-psc-ip": gcp.Response(
            200, {"address": "10.11.12.5"}, ""
        ),
        "forwardingRules/sgp-psc-endpoint": gcp.Response(
            200, {"target": old_att}, ""
        ),
        "authzExtensions/sgp-extension": _ext_handler,
        "authzPolicies/sgp-authz-policy": gcp.Response(
            200, {"name": "sgp-authz-policy"}, ""
        ),
    }

    client = RecordingClient(routes)
    orig_delete = client.delete

    def _tracking_delete(url, user_project=False):
      nonlocal ext_deleted
      if "authzExtensions/sgp-extension" in url:
        ext_deleted = True
      return orig_delete(url, user_project=user_project)

    client.delete = _tracking_delete

    ctx = self._make_ctx(client)
    cfg = setup.SetupConfig()
    psc_ip, psc_recreated = setup.ensure_networking_dns_psc(ctx, new_att, cfg)
    self.assertEqual(psc_ip, "10.11.12.5")
    self.assertTrue(psc_recreated)

    setup.wire_gateway_and_authz(
        ctx, "sgp-agent-gateway", cfg, refresh_authz=psc_recreated
    )

    # Verify forwarding rule was deleted and recreated with new_att.
    fr_deletes = [
        m
        for m in client.mutations
        if m[0] == "DELETE" and "forwardingRules/sgp-psc-endpoint" in m[1]
    ]
    fr_posts = [
        m
        for m in client.mutations
        if m[0] == "POST" and "forwardingRules" in m[1]
    ]
    self.assertEqual(len(fr_deletes), 1)
    self.assertEqual(len(fr_posts), 1)
    self.assertEqual(fr_posts[0][2]["target"], new_att)

    # Verify strict delete order: authzPolicy deleted BEFORE authzExtension.
    delete_urls = [m[1] for m in client.mutations if m[0] == "DELETE"]
    pol_del_idx = next(
        i
        for i, u in enumerate(delete_urls)
        if "authzPolicies/sgp-authz-policy" in u
    )
    ext_del_idx = next(
        i
        for i, u in enumerate(delete_urls)
        if "authzExtensions/sgp-extension" in u
    )
    self.assertLess(pol_del_idx, ext_del_idx)

  def test_configure_iam_requests_policy_v3(self):
    policy_v1 = {"etag": "etag-v1", "version": 1, "bindings": []}
    client_v3 = RecordingClient(
        post_routes={
            ":getIamPolicy": gcp.Response(200, policy_v1, ""),
            ":setIamPolicy": gcp.Response(200, {"etag": "etag-updated"}, ""),
        },
    )
    with mock.patch.object(gcp, "gcloud"):
      setup.configure_iam(self._make_ctx(client_v3), "12345")

    get_iam_posts = [m for m in client_v3.posts if ":getIamPolicy" in m[1]]
    self.assertEqual(len(get_iam_posts), 1)
    self.assertEqual(
        get_iam_posts[0][2], {"options": {"requestedPolicyVersion": 3}}
    )

    set_iam_posts = [m for m in client_v3.mutations if ":setIamPolicy" in m[1]]
    self.assertEqual(len(set_iam_posts), 1)
    self.assertEqual(set_iam_posts[0][2]["policy"]["version"], 3)

  def test_configure_iam_ignores_conditional_and_merges_multiple_bindings(
      self,
  ):
    ai_sa = f"serviceAccount:{endpoints.aiplatform_service_agent('12345')}"
    condition = {
        "title": "expirable",
        "expression": "request.time < timestamp('2026-01-01T00:00:00Z')",
    }
    existing_policy = {
        "etag": "etag-initial",
        "version": 1,
        "bindings": [
            {
                "role": "roles/aiplatform.serviceAgent",
                "members": ["user:someone-else@example.com"],
            },
            {
                "role": "roles/aiplatform.serviceAgent",
                "members": [ai_sa],
            },
            {
                "role": "roles/cloudtrace.agent",
                "members": [ai_sa],
                "condition": condition,
            },
        ],
    }
    client = RecordingClient(
        post_routes={
            ":getIamPolicy": gcp.Response(200, existing_policy, ""),
            ":setIamPolicy": gcp.Response(200, {"etag": "etag-updated"}, ""),
        },
    )
    ctx = self._make_ctx(client)
    with mock.patch.object(gcp, "gcloud"):
      setup.configure_iam(ctx, "12345")

    set_calls = [m for m in client.mutations if ":setIamPolicy" in m[1]]
    self.assertEqual(len(set_calls), 1)
    new_bindings = set_calls[0][2]["policy"]["bindings"]

    aiplatform_bindings = [
        b
        for b in new_bindings
        if b["role"] == "roles/aiplatform.serviceAgent"
        and not b.get("condition")
    ]
    self.assertEqual(len(aiplatform_bindings), 2)
    members = set()
    for b in aiplatform_bindings:
      members.update(b.get("members", []))
    self.assertIn(ai_sa, members)
    self.assertIn("user:someone-else@example.com", members)

    trace_unconditional = [
        b
        for b in new_bindings
        if b["role"] == "roles/cloudtrace.agent" and not b.get("condition")
    ]
    self.assertEqual(len(trace_unconditional), 1)
    self.assertIn(ai_sa, trace_unconditional[0]["members"])
    granted_roles = {b["role"] for b in new_bindings}
    self.assertNotIn("roles/compute.networkAdmin", granted_roles)
    self.assertNotIn("roles/dns.admin", granted_roles)

  def test_check_then_grant_iam_adds_only_missing_roles(self):
    partial_policy = {
        "etag": "etag-initial",
        "version": 1,
        "bindings": [{
            "role": "roles/aiplatform.serviceAgent",
            "members": [
                f"serviceAccount:{endpoints.aiplatform_service_agent('12345')}"
            ],
        }],
    }
    post_routes = {
        ":getIamPolicy": gcp.Response(200, partial_policy, ""),
        ":setIamPolicy": gcp.Response(200, {"etag": "etag-updated"}, ""),
    }
    client = RecordingClient(post_routes=post_routes)
    ctx = self._make_ctx(client)

    with mock.patch.object(gcp, "gcloud") as mock_gcloud:
      added = setup.configure_iam(ctx, "12345")

    self.assertTrue(added)
    mock_gcloud.assert_not_called()

    set_iam_posts = [
        m
        for m in client.mutations
        if m[0] == "POST" and ":setIamPolicy" in m[1]
    ]
    self.assertEqual(len(set_iam_posts), 1)
    policy_payload = set_iam_posts[0][2]["policy"]
    self.assertEqual(policy_payload["etag"], "etag-initial")
    self.assertEqual(len(policy_payload["bindings"]), 9)
    granted_roles = {b["role"] for b in policy_payload["bindings"]}
    self.assertIn("roles/compute.networkViewer", granted_roles)
    self.assertIn("roles/dns.reader", granted_roles)
    self.assertNotIn("roles/compute.networkAdmin", granted_roles)
    self.assertNotIn("roles/dns.admin", granted_roles)

  def test_engine_failed_state_deprovisions_then_reprovisions(self):
    psc_att = "projects/tp/regions/us-central1/serviceAttachments/sa-1"
    responses = [
        gcp.Response(200, {"state": "FAILED"}, ""),
        gcp.Response(404, None, ""),
        gcp.Response(
            200, {"state": "ACTIVE", "pscServiceAttachment": psc_att}, ""
        ),
    ]
    client = RecordingClient({"semanticGovernancePolicyEngine": responses})
    ctx = self._make_ctx(client)

    att, reprovisioned = setup.ensure_sgp_engine(ctx)
    self.assertEqual(att, psc_att)
    self.assertTrue(reprovisioned)

    verbs = [m[0] for m in client.mutations]
    self.assertEqual(verbs, ["POST", "PATCH"])
    self.assertTrue(client.mutations[0][1].endswith(":deprovision"))

  def test_engine_deprovision_failure_raises(self):
    post_routes = {
        ":deprovision": gcp.Response(500, None, "internal server error"),
    }
    client = RecordingClient(
        {
            "semanticGovernancePolicyEngine": gcp.Response(
                200, {"state": "FAILED"}, ""
            )
        },
        post_routes=post_routes,
    )
    ctx = self._make_ctx(client)
    with self.assertRaisesRegex(setup.SetupError, "deprovision \\(HTTP 500\\)"):
      setup.ensure_sgp_engine(ctx)

  def test_engine_deprovision_timeout_raises(self):
    client = RecordingClient(
        {
            "semanticGovernancePolicyEngine": gcp.Response(
                200, {"state": "FAILED"}, ""
            )
        },
        post_routes={":deprovision": gcp.Response(200, {}, "")},
    )
    ctx = self._make_ctx(client)
    with mock.patch.object(setup, "_ENGINE_POLL_TIMEOUT_SECS", 0):
      with self.assertRaisesRegex(setup.SetupError, "did not complete within"):
        setup.ensure_sgp_engine(ctx)

  def _healthy_day0_topology(self):
    """Returns a healthy Day-0 topology: SGP provisioned, no agents yet."""
    proj = disc_mod.RegionTopology()
    proj.enabled_services = set(setup._required_apis())
    proj.engine = {"state": "ACTIVE"}
    proj.engine_state = "ACTIVE"
    proj.engine_psc_attachment = "projects/tp/serviceAttachments/sa"
    proj.agents = []  # Zero agents deployed on Day-0
    proj.sgp_policies = []
    proj.registry_ref = (
        "//agentregistry.googleapis.com"
        "/projects/test-proj/locations/us-central1"
    )

    gw = disc_mod.GatewayTopology(
        gateway={"name": "projects/p/locations/r/agentGateways/gw"},
        gateway_name="gw",
        gateway_path="projects/p/locations/r/agentGateways/gw",
        governed_access_path="AGENT_TO_ANYWHERE",
        egress_attachment_ref="projects/p/regions/r/networkAttachments/nwa",
        network_attachment={"name": "nwa"},
        na_connection_preference="ACCEPT_AUTOMATIC",
        na_region="us-central1",
        subnet={"name": "sub", "ipCidrRange": "10.11.12.0/24"},
        subnet_region="us-central1",
        subnet_range="10.11.12.0/24",
        proxy_subnets=[{"name": "proxy", "ipCidrRange": "10.11.13.0/24"}],
        vpc_name="net",
        firewalls=[
            {"sourceRanges": ["10.11.13.0/24"]},
            {"sourceRanges": ["35.191.0.0/16", "130.211.0.0/22"]},
        ],
        dns_peering={
            "domains": ["internal.sgp.local."],
            "targetNetwork": "projects/p/global/networks/net",
        },
        registries=[
            "//agentregistry.googleapis.com/projects/test-proj/locations"
            "/us-central1"
        ],
        psc_rules=[{"name": "psc"}],
        psc_ip="10.11.12.5",
        psc_target="projects/tp/serviceAttachments/sa",
        addresses=[{"name": "ip", "address": "10.11.12.5"}],
        private_zones=[{"name": "z", "dnsName": "internal.sgp.local."}],
        a_records=[{
            "name": "sgp-service.internal.sgp.local.",
            "rrdatas": ["10.11.12.5"],
        }],
        authz_extensions=[{
            "name": "projects/p/locations/r/authzExtensions/sgp-extension",
            "service": "sgp-service.internal.sgp.local",
            "failOpen": False,
        }],
        authz_policies=[
            {
                "name": "projects/p/locations/r/authzPolicies/allow-policy",
                "action": "ALLOW",
                "policyProfile": "REQUEST_AUTHZ",
                "httpRules": [
                    {"to": {"operations": [{"paths": [{"prefix": "/"}]}]}}
                ],
            },
            {
                "name": "projects/p/locations/r/authzPolicies/sgp-authz-policy",
                "action": "CUSTOM",
                "policyProfile": "CONTENT_AUTHZ",
                "httpRules": [{"when": "!grpc && generateContent"}],
                "customProvider": {
                    "authzExtension": {
                        "resources": [
                            "projects/p/locations/r/authzExtensions"
                            "/sgp-extension"
                        ]
                    }
                },
            },
        ],
    )
    return proj, [gw]

  def test_verify_with_assess_attaches_assessment_report_in_json_mode(
      self,
  ):
    client = RecordingClient()
    args = self._default_args(as_json=True, skip_assess=False)
    out_buf = io.StringIO()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with (
          mock.patch.object(setup, "check_prerequisites", return_value="12345"),
          mock.patch.object(setup, "enable_apis_and_identities"),
          mock.patch.object(setup, "configure_iam", return_value=False),
          mock.patch.object(
              setup, "ensure_agent_gateway_and_allow_policy", return_value="gw"
          ),
          mock.patch.object(
              setup, "ensure_sgp_engine", return_value=("att", False)
          ),
          mock.patch.object(
              setup,
              "ensure_networking_dns_psc",
              return_value=("10.11.12.5", False),
          ),
          mock.patch.object(setup, "wire_gateway_and_authz"),
          mock.patch.object(
              setup,
              "verify_with_assess",
              return_value=(True, report_mod.Report()),
          ),
          mock.patch("sys.stdout", out_buf),
      ):
        rc = setup.run(args)

    self.assertEqual(rc, 0)
    payload = json.loads(out_buf.getvalue())
    self.assertIn("assessment", payload)
    self.assertIn("sections", payload["assessment"])

  def test_verify_with_assess_ignores_zero_agents_on_day0_project(self):
    def _fake_discover_all(ctx):
      del ctx
      return self._healthy_day0_topology()

    client = RecordingClient()
    ctx = self._make_ctx(client)
    with mock.patch.object(
        setup.runner, "discover_all", side_effect=_fake_discover_all
    ):
      infra_ok, rep = setup.verify_with_assess(ctx)

    # Confirm check_agents recorded a FAIL in 'Agents' yet infra passed.
    agent_fails = []
    for sec in rep.to_dict().get("sections", []):
      if sec.get("name") == "Agents":
        for res in sec.get("results", []):
          if res.get("status") == "FAIL":
            agent_fails.append(res)
    self.assertEqual(len(agent_fails), 1)
    self.assertTrue(infra_ok)

  def test_verify_with_assess_fails_when_a_list_was_unreadable(self):
    proj, gateways = self._healthy_day0_topology()
    gateways[0].firewalls = []
    gateways[0].unreadable.add("firewalls")
    ctx = self._make_ctx(RecordingClient())
    with mock.patch.object(
        setup.runner, "discover_all", return_value=(proj, gateways)
    ):
      infra_ok, _ = setup.verify_with_assess(ctx)
    self.assertFalse(infra_ok)

  def test_configure_iam_retries_on_sa_propagation_delay(self):
    post_routes = {
        ":getIamPolicy": gcp.Response(200, {"etag": "e1", "bindings": []}, ""),
        ":setIamPolicy": [
            gcp.Response(
                400,
                None,
                "Service account 12345-compute@developer.gserviceaccount.com"
                " does not exist.",
            ),
            gcp.Response(200, {"etag": "e2"}, "{}"),
        ],
    }
    client = RecordingClient(post_routes=post_routes)
    ctx = self._make_ctx(client)

    changed = setup.configure_iam(ctx, "12345")
    self.assertTrue(changed)
    set_calls = [m for m in client.mutations if ":setIamPolicy" in m[1]]
    self.assertEqual(len(set_calls), 2)

  def test_configure_iam_falls_back_when_compute_sa_missing(self):
    def _set_iam_handler(url, body):
      del url
      bindings = body.get("policy", {}).get("bindings", [])
      for b in bindings:
        for member in b.get("members", []):
          if "12345-compute@developer.gserviceaccount.com" in member:
            return gcp.Response(
                400,
                None,
                "Service account 12345-compute@developer.gserviceaccount.com"
                " does not exist.",
            )
      return gcp.Response(200, {"etag": "e2"}, "{}")

    post_routes = {
        ":getIamPolicy": gcp.Response(200, {"etag": "e1", "bindings": []}, ""),
        ":setIamPolicy": _set_iam_handler,
    }
    client = RecordingClient(post_routes=post_routes)
    ctx = self._make_ctx(client)

    changed = setup.configure_iam(ctx, "12345")
    self.assertTrue(changed)
    set_calls = [m for m in client.mutations if ":setIamPolicy" in m[1]]
    # 6 retry attempts with compute_sa + 1 fallback attempt without compute_sa.
    self.assertEqual(len(set_calls), setup._IAM_SA_RETRY_ATTEMPTS + 1)
    last_policy = set_calls[-1][2]["policy"]
    all_members = set()
    for b in last_policy["bindings"]:
      all_members.update(b.get("members", []))
    self.assertIn(
        f"serviceAccount:{endpoints.aiplatform_service_agent('12345')}",
        all_members,
    )
    self.assertNotIn(
        "serviceAccount:12345-compute@developer.gserviceaccount.com",
        all_members,
    )
    self.assertEqual(
        {b["role"] for b in last_policy["bindings"]},
        {
            "roles/aiplatform.serviceAgent",
            "roles/compute.networkViewer",
            "roles/dns.reader",
            "roles/cloudtrace.agent",
        },
    )

  def test_setup_binds_agentgateway_sa_after_gateway_creation(self):
    agw_sa = f"serviceAccount:{endpoints.agentgateway_service_agent('12345')}"
    events = []

    def _fake_configure_iam(ctx, project_number, wanted=None, label=""):
      del ctx, project_number, label
      members = {g.member for g in wanted or ()}
      roles = [g.role for g in wanted or ()]
      events.append(("iam", members, roles))
      return True

    def _fake_ensure_gw(ctx, cfg):
      del ctx, cfg
      events.append(("gateway", set(), []))
      return "sgp-agent-gateway"

    client = RecordingClient()
    args = self._default_args(as_json=True, skip_assess=True)
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with (
          mock.patch.object(setup, "check_prerequisites", return_value="12345"),
          mock.patch.object(setup, "enable_apis_and_identities"),
          mock.patch.object(
              setup, "configure_iam", side_effect=_fake_configure_iam
          ),
          mock.patch.object(
              setup,
              "ensure_agent_gateway_and_allow_policy",
              side_effect=_fake_ensure_gw,
          ),
          mock.patch.object(
              setup, "ensure_sgp_engine", return_value=("att", False)
          ),
          mock.patch.object(
              setup,
              "ensure_networking_dns_psc",
              return_value=("10.11.12.5", False),
          ),
          mock.patch.object(setup, "wire_gateway_and_authz"),
          mock.patch("sys.stdout", io.StringIO()),
      ):
        rc = setup.run(args)

    self.assertEqual(rc, 0)
    self.assertEqual([e[0] for e in events], ["iam", "gateway", "iam"])
    self.assertNotIn(agw_sa, events[0][1])
    self.assertEqual(events[2][1], {agw_sa})
    self.assertEqual(
        events[2][2], ["roles/compute.networkViewer", "roles/dns.reader"]
    )

  def test_ensure_subnets_raises_immediately_when_configured_cidr_conflicts(
      self,
  ):
    client = RecordingClient(
        get_routes={
            "/regions/us-central1/subnetworks/": gcp.Response(
                404, None, "not found"
            ),
        },
        post_routes={
            "/regions/us-central1/subnetworks": gcp.Response(
                400, None, "IP_CIDR_RANGE_CONFLICT"
            ),
        },
    )
    ctx = self._make_ctx(client)
    cfg = setup.SetupConfig(subnet_cidr="10.50.0.0/24")
    compute_base = f"{compute.COMPUTE_V1}/projects/test-proj"
    with self.assertRaises(setup.SetupError) as cm:
      setup._ensure_subnets(ctx, compute_base, "net_url", cfg)
    self.assertIn("Configured --subnet-cidr '10.50.0.0/24'", str(cm.exception))

  def test_ensure_subnets_raises_after_15_failed_allocations(self):
    client = RecordingClient(
        get_routes={
            "/regions/us-central1/subnetworks/": gcp.Response(
                404, None, "not found"
            ),
        },
        post_routes={
            "/regions/us-central1/subnetworks": gcp.Response(
                400, None, "IP_CIDR_RANGE_CONFLICT"
            ),
        },
    )
    ctx = self._make_ctx(client)
    cfg = setup.SetupConfig()
    compute_base = f"{compute.COMPUTE_V1}/projects/test-proj"
    with self.assertRaises(setup.SetupError) as cm:
      setup._ensure_subnets(ctx, compute_base, "net_url", cfg)
    self.assertIn("after 15 attempts", str(cm.exception))

  def test_ensure_networking_waits_for_compute_op_and_retries_not_ready(self):
    get_routes = {
        "global/operations/op-net": [
            gcp.Response(200, {"name": "op-net", "status": "RUNNING"}, ""),
            gcp.Response(200, {"name": "op-net", "status": "DONE"}, ""),
        ],
        "addresses/sgp-psc-ip": [
            gcp.Response(404, None, "not found"),
            gcp.Response(200, {"address": "10.11.12.5"}, ""),
        ],
    }
    post_routes = {
        "global/networks": gcp.Response(
            200, {"name": "op-net", "status": "RUNNING"}, ""
        ),
        "subnetworks": [
            gcp.Response(
                400,
                None,
                "The resource"
                " 'projects/test-proj/global/networks/agent-network' is not"
                " ready",
            ),
            gcp.Response(200, {"name": "op-sub", "status": "DONE"}, ""),
            gcp.Response(200, {"name": "op-proxy", "status": "DONE"}, ""),
        ],
    }
    client = RecordingClient(get_routes=get_routes, post_routes=post_routes)
    ctx = self._make_ctx(client)
    cfg = setup.SetupConfig()

    psc_ip, psc_recreated = setup.ensure_networking_dns_psc(
        ctx, "projects/tp/regions/us-central1/serviceAttachments/sa", cfg
    )
    self.assertEqual(psc_ip, "10.11.12.5")
    self.assertTrue(psc_recreated)
    sub_posts = [
        m for m in client.mutations if "subnetworks" in m[1] and m[0] == "POST"
    ]
    # 2 attempts for agent-subnet (1st 400, 2nd 200) + 1 for proxy subnet.
    self.assertEqual(len(sub_posts), 3)

  def test_multi_region_setup_allocates_next_available_cidr_and_regional_dns(
      self,
  ):
    get_routes = {
        "global/networks/agent-network": gcp.Response(
            200, {"name": "agent-network"}, ""
        ),
        "aggregated/subnetworks": gcp.Response(
            200,
            {
                "items": {
                    "regions/europe-west1": {
                        "subnetworks": [
                            {
                                "name": "agent-subnet",
                                "network": (
                                    "projects/test-proj/global/networks/"
                                    "agent-network"
                                ),
                                "ipCidrRange": "10.11.12.0/24",
                            },
                            {
                                "name": "agent-proxy-subnet",
                                "network": (
                                    "projects/test-proj/global/networks/"
                                    "agent-network"
                                ),
                                "ipCidrRange": "10.11.13.0/24",
                            },
                        ]
                    }
                }
            },
            "",
        ),
        "addresses/sgp-psc-ip": gcp.Response(
            200, {"address": "10.11.14.2"}, ""
        ),
    }
    client = RecordingClient(get_routes=get_routes)
    ctx = self._make_ctx(client)
    cfg = setup.SetupConfig()

    psc_ip, psc_recreated = setup.ensure_networking_dns_psc(
        ctx, "projects/tp/regions/us-central1/serviceAttachments/sa", cfg
    )
    self.assertEqual(psc_ip, "10.11.14.2")
    self.assertTrue(psc_recreated)

    sub_posts = [
        m[2]
        for m in client.mutations
        if "regions/us-central1/subnetworks" in m[1] and m[0] == "POST"
    ]
    self.assertEqual(len(sub_posts), 2)
    self.assertEqual(sub_posts[0]["ipCidrRange"], "10.11.14.0/24")
    self.assertEqual(sub_posts[1]["ipCidrRange"], "10.11.15.0/24")

    zone_posts = [
        m[2]
        for m in client.mutations
        if "managedZones" in m[1] and m[0] == "POST" and "rrsets" not in m[1]
    ]
    self.assertEqual(len(zone_posts), 1)
    self.assertEqual(zone_posts[0]["name"], "sgp-private-zone-us-central1")
    self.assertEqual(
        zone_posts[0]["dnsName"], "us-central1.internal.sgp.local."
    )

  def test_setup_plan_mode_outputs_plan_without_mutating(self):
    client = RecordingClient()
    args = self._default_args(as_json=True, plan=True, yes=False)
    buf = io.StringIO()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with mock.patch("sys.stdout", buf):
        rc = setup.run(args)

    self.assertEqual(rc, 0)
    self.assertEqual(len(client.mutations), 0)
    payload = json.loads(buf.getvalue())
    self.assertEqual(payload["status"], "PLAN")
    self.assertEqual(payload["plan"]["project"], "test-proj")
    resources = {r["resource"]: r for r in payload["plan"]["resources"]}
    self.assertEqual(resources["Agent Gateway"]["action"], "CREATE")
    self.assertEqual(resources["SGP Engine"]["action"], "PROVISION")

  def test_setup_plan_mode_renders_text_plan(self):
    client = RecordingClient()
    args = self._default_args(as_json=False, plan=True, yes=False)
    buf = io.StringIO()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with mock.patch("sys.stdout", buf):
        rc = setup.run(args)

    self.assertEqual(rc, 0)
    self.assertEqual(len(client.mutations), 0)
    self.assertIn("SGP Setup Execution Plan", buf.getvalue())

  def _plan_args(self, gateway_name="sgp-agent-gateway"):
    return self._default_args(
        gateway_name=gateway_name,
        as_json=True,
        plan=True,
        yes=False,
    )

  def _run_plan(self, client, gateway_name="sgp-agent-gateway"):
    buf = io.StringIO()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with mock.patch("sys.stdout", buf):
        rc = setup.run(self._plan_args(gateway_name))
    return rc, json.loads(buf.getvalue())

  def test_plan_reuses_an_egress_gateway_listed_on_a_later_page(self):
    other = {"name": "projects/p/locations/r/agentGateways/other"}
    egress = {
        "name": "projects/p/locations/r/agentGateways/egress",
        "googleManaged": {"governedAccessPath": "AGENT_TO_ANYWHERE"},
    }
    client = RecordingClient({
        "agentGateways?pageToken=t2": gcp.Response(
            200, {"agentGateways": [egress]}, ""
        ),
        "/agentGateways": gcp.Response(
            200, {"agentGateways": [other], "nextPageToken": "t2"}, ""
        ),
    })
    rc, payload = self._run_plan(client, gateway_name=None)
    self.assertEqual(rc, 0)
    resources = {r["resource"]: r for r in payload["plan"]["resources"]}
    self.assertEqual(resources["Agent Gateway"]["action"], "REUSE")
    self.assertEqual(resources["Agent Gateway"]["name"], "egress")

  def test_plan_warns_when_engines_are_bound_to_another_gateway(self):
    client = RecordingClient({
        "/reasoningEngines": gcp.Response(
            200, {"reasoningEngines": [_engine_bound_to("y")]}, ""
        ),
        "/agentGateways": gcp.Response(
            200, {"agentGateways": [_gateway("y")]}, ""
        ),
    })
    rc, payload = self._run_plan(client, gateway_name="x")
    self.assertEqual(rc, 0)
    resources = {r["resource"]: r for r in payload["plan"]["resources"]}
    self.assertEqual(resources["Agent Gateway"]["name"], "x")
    self.assertEqual(resources["Agent Gateway"]["action"], "CREATE")
    self.assertEqual(len(payload["plan"]["warnings"]), 1)
    self.assertIn("'x'", payload["plan"]["warnings"][0])

  def test_plan_fails_when_gateways_cannot_be_listed(self):
    client = RecordingClient(
        {"/agentGateways": gcp.Response(403, None, "denied")}
    )
    rc, payload = self._run_plan(client)
    self.assertEqual(rc, 1)
    self.assertEqual(payload["status"], "ERROR")
    self.assertIn("403", payload["error"])

  def test_plan_skips_disabled_apis_and_lists_them_in_json_and_text(self):
    enabled = [
        api
        for api in setup._required_apis()
        if api
        not in {
            "networkservices.googleapis.com",
            "dns.googleapis.com",
        }
    ]
    service_list_resp = gcp.Response(
        200,
        {"services": [{"config": {"name": api}} for api in enabled]},
        "",
    )
    disabled_403 = gcp.Response(
        403,
        None,
        "API has not been used in project test-proj before or it is disabled."
        " SERVICE_DISABLED",
    )
    client = RecordingClient({
        "serviceusage.googleapis.com/v1/projects/test-proj/services": (
            service_list_resp
        ),
        "/agentGateways": disabled_403,
        "/authzExtensions": disabled_403,
        "/managedZones": disabled_403,
    })

    rc, payload = self._run_plan(client, gateway_name=None)
    self.assertEqual(rc, 0)
    self.assertEqual(client.mutations, [])
    self.assertEqual(
        payload["plan"]["apis_to_enable"],
        ["networkservices.googleapis.com", "dns.googleapis.com"],
    )
    resources = {r["resource"]: r for r in payload["plan"]["resources"]}
    self.assertEqual(resources["Agent Gateway"]["action"], "CREATE")
    self.assertEqual(resources["AuthZ Extension"]["action"], "CREATE")
    self.assertEqual(resources["Private DNS Zone"]["action"], "CREATE")
    # Disabled APIs must not have been queried at all.
    self.assertFalse(any("/agentGateways" in u for u in client.urls))
    self.assertFalse(any("/authzExtensions" in u for u in client.urls))
    self.assertFalse(any("/managedZones" in u for u in client.urls))

    buf = io.StringIO()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with mock.patch("sys.stdout", buf):
        rc_text = setup.run(
            self._default_args(
                gateway_name=None, as_json=False, plan=True, yes=False
            )
        )
    self.assertEqual(rc_text, 0)
    text_out = buf.getvalue()
    self.assertIn("APIs to enable (2):", text_out)
    self.assertIn("networkservices.googleapis.com", text_out)
    self.assertIn("dns.googleapis.com", text_out)

  def test_plan_handles_disabled_service_usage_api_cleanly(self):
    disabled_403 = gcp.Response(
        403,
        None,
        "Service Usage API has not been used in project test-proj before or it"
        " is disabled. SERVICE_DISABLED",
    )
    client = RecordingClient({
        "serviceusage.googleapis.com/v1/projects/test-proj/services": (
            disabled_403
        ),
    })

    rc, payload = self._run_plan(client, gateway_name=None)
    self.assertEqual(rc, 0)
    self.assertEqual(len(client.urls), 1)
    self.assertIn(
        "serviceusage.googleapis.com", payload["plan"]["apis_to_enable"]
    )
    self.assertIn(
        "networkservices.googleapis.com", payload["plan"]["apis_to_enable"]
    )
    resources = {r["resource"]: r for r in payload["plan"]["resources"]}
    self.assertEqual(resources["Agent Gateway"]["action"], "CREATE")
    self.assertEqual(resources["SGP Engine"]["action"], "PROVISION")
    self.assertEqual(resources["PSC Static IP"]["action"], "RESERVE")

  def test_plan_handles_empty_and_paginated_service_usage_responses(self):
    empty_client = RecordingClient({
        "serviceusage.googleapis.com/v1/projects/test-proj/services": (
            gcp.Response(200, {}, "{}")
        ),
    })
    rc, payload = self._run_plan(empty_client, gateway_name=None)
    self.assertEqual(rc, 0)
    self.assertEqual(len(empty_client.urls), 1)
    self.assertEqual(payload["plan"]["apis_to_enable"], setup._required_apis())

    all_apis = setup._required_apis()
    paged_client = RecordingClient({
        "pageToken=p2": gcp.Response(
            200,
            {
                "services": [
                    {"config": {"name": api}}
                    for api in all_apis[2:]
                    if api != "networkservices.googleapis.com"
                ]
            },
            "{}",
        ),
        "serviceusage.googleapis.com/v1/projects/test-proj/services": (
            gcp.Response(
                200,
                {
                    "services": [
                        {"config": {"name": api}} for api in all_apis[:2]
                    ],
                    "nextPageToken": "p2",
                },
                "{}",
            )
        ),
    })
    rc2, payload2 = self._run_plan(paged_client, gateway_name=None)
    self.assertEqual(rc2, 0)
    self.assertEqual(
        payload2["plan"]["apis_to_enable"], ["networkservices.googleapis.com"]
    )
    self.assertFalse(any("/agentGateways" in u for u in paged_client.urls))

  def test_plan_handles_disabled_networkservices_when_service_usage_unreadable(
      self,
  ):
    client = RecordingClient({
        "serviceusage.googleapis.com/v1/projects/test-proj/services": (
            gcp.Response(403, None, "permission denied on serviceusage")
        ),
        "/agentGateways": gcp.Response(
            403,
            None,
            "Network Services API has not been used in project test-proj"
            " before or it is disabled.",
        ),
    })

    rc, payload = self._run_plan(client, gateway_name=None)
    self.assertEqual(rc, 0)
    self.assertEqual(
        payload["plan"]["apis_to_enable"], ["networkservices.googleapis.com"]
    )
    resources = {r["resource"]: r for r in payload["plan"]["resources"]}
    self.assertEqual(resources["Agent Gateway"]["action"], "CREATE")
    self.assertEqual(resources["AuthZ Extension"]["action"], "CREATE")
    self.assertFalse(any("/authzExtensions" in u for u in client.urls))

  def test_plan_fails_when_resource_get_returns_403(self):
    client = RecordingClient({
        "/agentGateways": gcp.Response(200, {"agentGateways": []}, ""),
        "authzPolicies/allow-policy": gcp.Response(403, None, "forbidden"),
    })
    rc, payload = self._run_plan(client)
    self.assertEqual(rc, 1)
    self.assertEqual(payload["status"], "ERROR")
    self.assertIn(
        "Could not check existence of base allow policy", payload["error"]
    )

  def test_setup_does_not_create_a_gateway_when_gateways_cannot_be_listed(self):
    client = RecordingClient(
        {"/agentGateways": gcp.Response(403, None, "denied")}
    )
    cfg = setup.SetupConfig()
    with self.assertRaises(setup.SetupError):
      setup.ensure_agent_gateway_and_allow_policy(self._make_ctx(client), cfg)
    self.assertEqual(client.mutations, [])

  def test_ensure_agent_gateway_retries_when_api_enablement_propagating(self):
    client = RecordingClient({
        "/agentGateways": [
            gcp.Response(
                403,
                None,
                "Network Services API has not been used in project test-proj"
                " before or it is disabled. SERVICE_DISABLED",
            ),
            gcp.Response(200, {"agentGateways": []}, ""),
        ],
        "authzPolicies/allow-policy": gcp.Response(
            200, {"name": "allow-policy"}, ""
        ),
    })
    cfg = setup.SetupConfig()
    gw_name = setup.ensure_agent_gateway_and_allow_policy(
        self._make_ctx(client), cfg
    )
    self.assertEqual(gw_name, "sgp-agent-gateway")
    gw_gets = [u for u in client.urls if "/agentGateways" in u]
    self.assertEqual(len(gw_gets), 2)

  def test_setup_refuses_without_yes_in_non_tty(self):
    client = RecordingClient()
    args = self._default_args(yes=False)
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with mock.patch("sys.stdin.isatty", return_value=False):
        with (
            mock.patch("sys.stdout", out_buf),
            mock.patch("sys.stderr", err_buf),
        ):
          rc = setup.run(args)

    self.assertEqual(rc, 1)
    self.assertEqual(len(client.mutations), 0)
    self.assertIn("SGP Setup Execution Plan", out_buf.getvalue())
    self.assertIn(
        "'agents-cli sgp setup' requires confirmation", err_buf.getvalue()
    )
    self.assertIn("--yes", err_buf.getvalue())

  def test_setup_json_refuses_without_yes_even_on_a_tty(self):
    client = RecordingClient()
    args = self._default_args(as_json=True, yes=False)
    out_buf = io.StringIO()
    with mock.patch.object(gcp, "GcpClient", return_value=client):
      with (
          mock.patch("sys.stdin", fakes.TtyInput("y\n")),
          mock.patch("sys.stdout", out_buf),
      ):
        rc = setup.run(args)

    self.assertEqual(rc, 1)
    self.assertEqual(client.mutations, [])
    payload = json.loads(out_buf.getvalue())
    self.assertEqual(payload["status"], "CONFIRMATION_REQUIRED")
    self.assertIn("plan", payload)

  def test_setup_on_a_tty_stops_unless_the_user_says_yes(self):
    for answer in ("n\n", ""):
      client = RecordingClient()
      args = self._default_args(yes=False)
      err_buf = io.StringIO()
      with mock.patch.object(gcp, "GcpClient", return_value=client):
        with (
            mock.patch("sys.stdin", fakes.TtyInput(answer)),
            mock.patch("sys.stdout", io.StringIO()),
            mock.patch("sys.stderr", err_buf),
        ):
          rc = setup.run(args)

      self.assertEqual(rc, 1)
      self.assertEqual(client.mutations, [])
      self.assertIn("[y/N]", err_buf.getvalue())
      self.assertIn("Aborted.", err_buf.getvalue())

  def test_setup_custom_resource_and_cidr_flags(self):
    client = RecordingClient()
    ctx = self._make_ctx(client)
    cfg = setup.SetupConfig(
        network="custom-net",
        subnet="custom-sub",
        proxy_subnet="custom-prx",
        subnet_cidr="10.11.40.0/24",
        proxy_subnet_cidr="10.11.41.0/24",
    )
    plan = setup.compute_setup_plan(ctx, cfg)
    resources = {r["resource"]: r["name"] for r in plan["resources"]}
    self.assertEqual(resources["VPC Network"], "custom-net")
    self.assertEqual(resources["Agent Subnet"], "custom-sub (10.11.40.0/24)")
    self.assertEqual(resources["Proxy Subnet"], "custom-prx (10.11.41.0/24)")

  def test_verify_project_and_billing_raises_when_billing_disabled(self):
    client = RecordingClient(
        get_routes={
            "cloudresourcemanager.googleapis.com/v1/projects/test-proj": (
                gcp.Response(
                    200,
                    {"lifecycleState": "ACTIVE", "projectNumber": "12345"},
                    "",
                )
            ),
            "cloudbilling.googleapis.com/v1/projects/test-proj/billingInfo": (
                gcp.Response(200, {"billingEnabled": False}, "")
            ),
        }
    )
    ctx = self._make_ctx(client)
    with self.assertRaises(setup.SetupError) as cm:
      setup.check_prerequisites(ctx)
    self.assertIn("Billing is not enabled", str(cm.exception))

  def test_verify_project_and_billing_raises_when_billing_omitted(self):
    # In proto3 JSON, false booleans are often omitted.
    client = RecordingClient(
        get_routes={
            "cloudresourcemanager.googleapis.com/v1/projects/test-proj": (
                gcp.Response(
                    200,
                    {"lifecycleState": "ACTIVE", "projectNumber": "12345"},
                    "",
                )
            ),
            "cloudbilling.googleapis.com/v1/projects/test-proj/billingInfo": (
                gcp.Response(200, {}, "")
            ),
        }
    )
    ctx = self._make_ctx(client)
    with self.assertRaises(setup.SetupError) as cm:
      setup.check_prerequisites(ctx)
    self.assertIn("Billing is not enabled", str(cm.exception))

  def test_verify_project_and_billing_warns_on_non_ok(self):
    client = RecordingClient(
        get_routes={
            "cloudresourcemanager.googleapis.com/v1/projects/test-proj": (
                gcp.Response(
                    200,
                    {"lifecycleState": "ACTIVE", "projectNumber": "12345"},
                    "",
                )
            ),
            "cloudbilling.googleapis.com/v1/projects/test-proj/billingInfo": (
                gcp.Response(403, None, "Permission Denied")
            ),
        }
    )
    ctx = self._make_ctx(client)
    buf = io.StringIO()
    with mock.patch("sys.stdout", buf):
      proj_num = setup.check_prerequisites(ctx)
    self.assertEqual(proj_num, "12345")
    self.assertIn("Could not verify billing status", buf.getvalue())
    self.assertNotIn("with billing enabled", buf.getvalue())


_GW_PREFIX = "projects/test-proj/locations/us-central1/agentGateways/"


def _gateway(name, access_path="AGENT_TO_ANYWHERE"):
  return {
      "name": _GW_PREFIX + name,
      "googleManaged": {"governedAccessPath": access_path},
  }


def _engine_bound_to(gateway_name):
  return {
      "name": "projects/test-proj/locations/us-central1/reasoningEngines/1",
      "spec": {
          "deploymentSpec": {
              "agentGatewayConfig": {
                  "agentToAnywhereConfig": {
                      "agentGateway": _GW_PREFIX + gateway_name
                  }
              }
          }
      },
  }


class ChooseGatewayTest(unittest.TestCase):

  def _choose(self, gateway_name, gateways, engines=None, engines_resp=None):
    """Runs _choose_gateway against the given gateways and engines."""
    if engines_resp is None:
      engines_resp = gcp.Response(200, {"reasoningEngines": engines or []}, "")
    client = RecordingClient({
        "/reasoningEngines": engines_resp,
        "/agentGateways": gcp.Response(200, {"agentGateways": gateways}, ""),
    })
    ctx = ctx_mod.Context(
        project="test-proj",
        region="us-central1",
        gateway_name=gateway_name,
        client=client,
        as_json=True,
    )
    cfg = setup.SetupConfig(gateway_name=gateway_name or sgp_defaults.GATEWAY)
    return setup._choose_gateway(ctx, cfg)

  def test_named_gateway_is_created_even_when_another_egress_gateway_exists(
      self,
  ):
    choice = self._choose("x", [_gateway("y")])
    self.assertEqual((choice.name, choice.exists), ("x", False))
    self.assertIsNone(choice.warning)

  def test_named_gateway_is_adopted_when_it_exists(self):
    choice = self._choose("x", [_gateway("y"), _gateway("x")])
    self.assertEqual((choice.name, choice.exists), ("x", True))

  def test_named_gateway_that_is_not_egress_is_an_error(self):
    with self.assertRaisesRegex(setup.SetupError, "'x'.*AGENT_TO_ANYWHERE"):
      self._choose("x", [_gateway("x", access_path="SOME_OTHER_PATH")])

  def test_named_gateway_warns_when_engines_are_bound_elsewhere(self):
    choice = self._choose("x", [_gateway("y")], engines=[_engine_bound_to("y")])
    self.assertEqual((choice.name, choice.exists), ("x", False))
    self.assertIn(_GW_PREFIX + "y", choice.warning)
    self.assertIn("'x'", choice.warning)

  def test_omitted_name_creates_the_default_when_no_egress_gateway_exists(self):
    choice = self._choose(None, [_gateway("z", access_path="SOME_OTHER_PATH")])
    self.assertEqual(
        (choice.name, choice.exists), (sgp_defaults.GATEWAY, False)
    )

  def test_omitted_name_adopts_the_only_egress_gateway(self):
    choice = self._choose(None, [_gateway("y")])
    self.assertEqual((choice.name, choice.exists), ("y", True))

  def test_omitted_name_picks_the_gateway_engines_are_bound_to(self):
    choice = self._choose(
        None, [_gateway("a"), _gateway("b")], engines=[_engine_bound_to("b")]
    )
    self.assertEqual((choice.name, choice.exists), ("b", True))
    self.assertIsNone(choice.warning)

  def test_omitted_name_ignores_bound_gateway_in_different_project(self):
    diff_proj_ref = "projects/other-proj/locations/us-central1/agentGateways/b"
    diff_engine = {
        "name": "projects/test-proj/locations/us-central1/reasoningEngines/1",
        "spec": {
            "deploymentSpec": {
                "agentGatewayConfig": {
                    "agentToAnywhereConfig": {"agentGateway": diff_proj_ref}
                }
            }
        },
    }
    with self.assertRaisesRegex(setup.SetupError, "--gateway-name"):
      self._choose(None, [_gateway("a"), _gateway("b")], engines=[diff_engine])

  def test_named_gateway_warns_even_when_bound_gateway_has_same_basename(self):
    diff_proj_ref = "projects/other-proj/locations/us-central1/agentGateways/x"
    diff_engine = {
        "name": "projects/test-proj/locations/us-central1/reasoningEngines/1",
        "spec": {
            "deploymentSpec": {
                "agentGatewayConfig": {
                    "agentToAnywhereConfig": {"agentGateway": diff_proj_ref}
                }
            }
        },
    }
    choice = self._choose("x", [_gateway("x")], engines=[diff_engine])
    self.assertEqual((choice.name, choice.exists), ("x", True))
    self.assertIn("other-proj", choice.warning)

  def test_omitted_name_with_several_unbound_egress_gateways_is_an_error(self):
    with self.assertRaisesRegex(setup.SetupError, "--gateway-name"):
      self._choose(None, [_gateway("a"), _gateway("b")])

  def test_omitted_name_with_several_gateways_and_unlistable_engines_errors(
      self,
  ):
    with self.assertRaisesRegex(setup.SetupError, "403"):
      self._choose(
          None,
          [_gateway("a"), _gateway("b")],
          engines_resp=gcp.Response(403, None, "denied"),
      )

  def test_setup_creates_the_named_gateway_instead_of_adopting_another(self):
    client = RecordingClient({
        "/reasoningEngines": gcp.Response(200, {}, ""),
        "/agentGateways": gcp.Response(
            200, {"agentGateways": [_gateway("y")]}, ""
        ),
        "authzPolicies/allow-policy": gcp.Response(200, {}, ""),
        "operations/op-1": gcp.Response(200, {"done": True}, ""),
    })
    ctx = ctx_mod.Context(
        project="test-proj",
        region="us-central1",
        gateway_name="x",
        client=client,
        as_json=True,
    )
    name = setup.ensure_agent_gateway_and_allow_policy(
        ctx, setup.SetupConfig(gateway_name="x")
    )
    self.assertEqual(name, "x")
    creates = [url for method, url, _ in client.mutations if method == "POST"]
    self.assertEqual(len(creates), 1)
    self.assertIn("agentGatewayId=x", creates[0])


_PENDING_OP = gcp.Response(200, {"name": "operations/op"}, "{}")
_FAILED_OP = gcp.Response(
    200, {"done": True, "error": {"message": "boom"}}, "{}"
)


class OperationFailureTest(unittest.TestCase):

  def _ctx(self, client):
    return ctx_mod.Context(
        project="test-proj",
        region="us-central1",
        gateway_name="gw",
        client=client,
        as_json=True,
    )

  def _wire(self, gateway, extra_routes=None, extra_post_routes=None):
    """Returns a client for gateway whose authz extension operation fails."""
    client = RecordingClient(
        {
            "operations/op": _FAILED_OP,
            **(extra_routes or {}),
            "agentGateways/gw": gcp.Response(200, gateway, ""),
        },
        post_routes={
            "authzExtensions?": _PENDING_OP,
            **(extra_post_routes or {}),
        },
    )
    client.patch = lambda url, body, user_project=False: _PENDING_OP
    return client

  def _wired_gateway(self):
    return {
        "networkConfig": {
            "egress": {
                "networkAttachment": (
                    "projects/test-proj/regions/us-central1"
                    "/networkAttachments/sgp-nw-attachment"
                )
            },
            "dnsPeeringConfig": {
                "domains": ["us-central1.internal.sgp.local."]
            },
        },
        "registries": [
            "//agentregistry.googleapis.com/projects/test-proj"
            "/locations/us-central1"
        ],
    }

  def test_failed_api_enable_operation_raises(self):
    client = RecordingClient(
        {"operations/op": _FAILED_OP},
        post_routes={":batchEnable": _PENDING_OP},
    )
    with self.assertRaisesRegex(setup.SetupError, "boom"):
      setup.enable_apis_and_identities(self._ctx(client))

  def test_failed_gateway_patch_operation_raises(self):
    client = self._wire({"name": "gw"})
    with self.assertRaisesRegex(setup.SetupError, "egress failed: .*boom"):
      setup.wire_gateway_and_authz(
          self._ctx(client), "gw", setup.SetupConfig(), refresh_authz=False
      )

  def test_failed_extension_create_operation_raises(self):
    client = self._wire(self._wired_gateway())
    with self.assertRaisesRegex(setup.SetupError, "extension failed: .*boom"):
      setup.wire_gateway_and_authz(
          self._ctx(client), "gw", setup.SetupConfig(), refresh_authz=False
      )

  def test_failed_refresh_delete_raises(self):
    client = self._wire(
        self._wired_gateway(),
        {"authzPolicies/": gcp.Response(200, {}, "")},
    )
    client.delete = lambda url, user_project=False: gcp.Response(
        403, None, "denied"
    )
    with self.assertRaisesRegex(setup.SetupError, "delete the SGP AuthZ"):
      setup.wire_gateway_and_authz(
          self._ctx(client), "gw", setup.SetupConfig(), refresh_authz=True
      )

  def test_failed_refresh_extension_delete_timeout_raises(self):
    client = self._wire(
        self._wired_gateway(),
        {
            "authzPolicies/": gcp.Response(200, {}, ""),
            "authzExtensions/": gcp.Response(200, {}, ""),
        },
    )
    client.delete = lambda url, user_project=False: gcp.Response(
        200, {"name": "op"}, ""
    )
    with mock.patch.object(setup, "_AUTHZ_DELETE_POLL_ATTEMPTS", 1):
      with mock.patch.object(setup, "_AUTHZ_DELETE_POLL_SECS", 0):
        with self.assertRaisesRegex(
            setup.SetupError, "Timed out waiting for AuthZ extension deletion"
        ):
          setup.wire_gateway_and_authz(
              self._ctx(client), "gw", setup.SetupConfig(), refresh_authz=True
          )

  def test_refresh_extension_create_conflict_raises(self):
    client = self._wire(
        self._wired_gateway(),
        {
            "authzPolicies/": gcp.Response(200, {}, ""),
            "authzExtensions/": gcp.Response(404, None, ""),
        },
        extra_post_routes={
            "authzExtensions?": gcp.Response(409, None, "already exists"),
        },
    )
    client.delete = lambda url, user_project=False: gcp.Response(
        200, {"name": "op"}, ""
    )
    with self.assertRaisesRegex(setup.SetupError, "Failed to create AuthZ"):
      setup.wire_gateway_and_authz(
          self._ctx(client), "gw", setup.SetupConfig(), refresh_authz=True
      )

  def test_failed_drifted_forwarding_rule_delete_raises(self):
    get_routes = {
        "forwardingRules/sgp-psc-endpoint": gcp.Response(
            200, {"target": "projects/old-tp/serviceAttachments/old-sa"}, ""
        ),
    }
    client = RecordingClient(get_routes=get_routes)
    client.delete = lambda url, user_project=False: gcp.Response(
        500, None, "internal server error"
    )
    ctx = self._ctx(client)
    cfg = setup.SetupConfig()
    compute_base = f"{compute.COMPUTE_V1}/projects/test-proj"
    with self.assertRaisesRegex(
        setup.SetupError,
        "Failed to delete drifted PSC forwarding rule.*HTTP 500",
    ):
      setup._ensure_psc_forwarding_rule(
          ctx,
          compute_base,
          "net_url",
          "ip_url",
          "projects/new-tp/serviceAttachments/new-sa",
          cfg,
      )

  def test_firewall_names_match_the_ones_teardown_deletes(self):
    client = RecordingClient(
        get_routes={"global/firewalls/": gcp.Response(404, None, "not found")}
    )
    compute_base = f"{compute.COMPUTE_V1}/projects/test-proj"
    with mock.patch("sys.stdout", io.StringIO()):
      setup._ensure_regional_firewalls(
          self._ctx(client),
          compute_base,
          "net_url",
          "10.11.12.0/24",
          "10.11.13.0/24",
      )
    created = {b["name"] for (_, url, b) in client.posts if "firewalls" in url}
    self.assertEqual(
        created,
        {
            sgp_defaults.regional_firewall_name(rule, "us-central1")
            for rule in sgp_defaults.FIREWALL_RULES
        },
    )

  def test_failed_firewall_create_raises(self):
    get_routes = {
        "global/firewalls/": gcp.Response(404, None, "not found"),
    }
    post_routes = {
        "global/firewalls": gcp.Response(500, None, "firewall error"),
    }
    client = RecordingClient(get_routes=get_routes, post_routes=post_routes)
    ctx = self._ctx(client)
    compute_base = f"{compute.COMPUTE_V1}/projects/test-proj"
    with self.assertRaisesRegex(
        setup.SetupError, "Failed to create firewall rule.*HTTP 500"
    ):
      setup._ensure_regional_firewalls(
          ctx, compute_base, "net_url", "10.11.12.0/24", "10.11.13.0/24"
      )

  def test_failed_firewall_patch_raises(self):
    get_routes = {
        "global/firewalls/": gcp.Response(
            200,
            {
                "name": "allow-proxy-to-backends-us-central1",
                "sourceRanges": ["10.99.99.0/24"],
            },
            "",
        ),
    }
    client = RecordingClient(get_routes=get_routes)
    client.patch = lambda url, body, user_project=False: gcp.Response(
        500, None, "patch error"
    )
    ctx = self._ctx(client)
    compute_base = f"{compute.COMPUTE_V1}/projects/test-proj"
    with self.assertRaisesRegex(
        setup.SetupError, "Failed to update firewall rule.*HTTP 500"
    ):
      setup._ensure_regional_firewalls(
          ctx, compute_base, "net_url", "10.11.12.0/24", "10.11.13.0/24"
      )

  def test_ensure_network_attachment_patches_with_fingerprint(self):
    patch_calls = []

    def handle_patch(url, body, user_project=False):
      del user_project
      patch_calls.append((url, body))
      return gcp.Response(200, {"name": "op-patch", "status": "DONE"}, "")

    client = RecordingClient(
        get_routes={
            "networkAttachments/sgp-nw-attachment": gcp.Response(
                200,
                {
                    "connectionPreference": "ACCEPT_MANUAL",
                    "fingerprint": "abc123==",
                },
                "",
            ),
        },
    )
    client.patch = handle_patch
    ctx = self._ctx(client)
    cfg = setup.SetupConfig()
    compute_base = f"{compute.COMPUTE_V1}/projects/test-proj"
    setup._ensure_network_attachment(ctx, compute_base, "sub_url", cfg)

    self.assertEqual(len(patch_calls), 1)
    self.assertEqual(
        patch_calls[0][1],
        {
            "connectionPreference": "ACCEPT_AUTOMATIC",
            "fingerprint": "abc123==",
        },
    )

  def test_ensure_network_attachment_patch_raises_on_failure(self):
    client = RecordingClient(
        get_routes={
            "networkAttachments/sgp-nw-attachment": gcp.Response(
                200,
                {
                    "connectionPreference": "ACCEPT_MANUAL",
                    "fingerprint": "abc123==",
                },
                "",
            ),
        },
    )
    client.patch = lambda url, body, user_project=False: gcp.Response(
        412, {}, "Condition Not Met"
    )
    ctx = self._ctx(client)
    cfg = setup.SetupConfig()
    compute_base = f"{compute.COMPUTE_V1}/projects/test-proj"
    with self.assertRaises(setup.SetupError) as cm:
      setup._ensure_network_attachment(ctx, compute_base, "sub_url", cfg)
    self.assertIn("Failed to update network attachment", str(cm.exception))


class AuthzPolicyApiVersionTest(unittest.TestCase):

  def test_every_authz_policy_request_uses_v1(self):
    client = RecordingClient({
        "/reasoningEngines": gcp.Response(200, {}, ""),
        "/agentGateways": gcp.Response(
            200, {"agentGateways": [_gateway("gw")]}, ""
        ),
        "authzPolicies/allow-policy": gcp.Response(200, {}, ""),
        "authzExtensions/": gcp.Response(200, {}, ""),
    })
    get_urls = []
    recording_get = client.get

    def _get(url, user_project=False):
      get_urls.append(url)
      return recording_get(url, user_project)

    client.get = _get
    ctx = ctx_mod.Context(
        project="test-proj",
        region="us-central1",
        gateway_name="gw",
        client=client,
        as_json=True,
    )
    cfg = setup.SetupConfig(gateway_name="gw")
    setup.ensure_agent_gateway_and_allow_policy(ctx, cfg)
    setup.wire_gateway_and_authz(ctx, "gw", cfg, refresh_authz=False)

    urls = get_urls + [url for _, url, _ in client.mutations]
    policy_urls = [url for url in urls if "/authzPolicies" in url]
    self.assertTrue(any(url.endswith("/allow-policy") for url in policy_urls))
    self.assertTrue(any("authzPolicyId=" in url for url in policy_urls))
    for url in policy_urls:
      self.assertTrue(
          url.startswith("https://networksecurity.googleapis.com/v1/"), url
      )

  def test_wire_gateway_merges_existing_registries(self):
    existing_reg = (
        "//agentregistry.googleapis.com/projects/other-proj"
        "/locations/us-central1"
    )
    gw_data = {
        "name": (
            "projects/test-proj/locations/us-central1"
            "/agentGateways/sgp-agent-gateway"
        ),
        "networkConfig": {
            "egress": {
                "networkAttachment": (
                    "projects/test-proj/regions/us-central1"
                    "/networkAttachments/sgp-nw-attachment"
                )
            },
            "dnsPeeringConfig": {
                "domains": ["us-central1.internal.sgp.local."]
            },
        },
        "registries": [existing_reg],
    }
    client = RecordingClient(
        get_routes={
            "agentGateways/sgp-agent-gateway": gcp.Response(200, gw_data, ""),
            "authzExtensions/sgp-extension": gcp.Response(200, {}, ""),
            "authzPolicies/sgp-authz-policy": gcp.Response(200, {}, ""),
            "operations/": gcp.Response(200, {"done": True}, ""),
        }
    )
    ctx = ctx_mod.Context(
        project="test-proj",
        region="us-central1",
        gateway_name="sgp-agent-gateway",
        client=client,
        as_json=True,
    )
    cfg = setup.SetupConfig()
    setup.wire_gateway_and_authz(
        ctx, "sgp-agent-gateway", cfg, refresh_authz=False
    )

    patch_calls = [
        m for m in client.mutations if m[0] == "PATCH" and "registries" in m[2]
    ]
    self.assertEqual(len(patch_calls), 1)
    patched_registries = patch_calls[0][2]["registries"]
    sgp_reg = (
        "//agentregistry.googleapis.com/projects/test-proj"
        "/locations/us-central1"
    )
    self.assertEqual(patched_registries, [existing_reg, sgp_reg])

  def test_exists_helper(self):
    client = RecordingClient()
    ctx = ctx_mod.Context(
        project="test-proj",
        region="us-central1",
        gateway_name="gw",
        client=client,
    )
    # 200 is exists
    self.assertTrue(setup._exists(ctx, gcp.Response(200, {}, ""), "test"))
    # 404 is not exists
    self.assertFalse(
        setup._exists(ctx, gcp.Response(404, None, "not found"), "test")
    )
    # 403 SERVICE_DISABLED is treated as absent
    disabled_body = json.dumps({
        "error": {
            "status": "PERMISSION_DENIED",
            "details": [{"reason": "SERVICE_DISABLED"}],
        }
    })
    self.assertFalse(
        setup._exists(ctx, gcp.Response(403, None, disabled_body), "test")
    )
    # 403 or 500 raises SetupError
    for status in (403, 500):
      with self.assertRaises(setup.SetupError) as cm:
        setup._exists(ctx, gcp.Response(status, None, "err"), "test-resource")
      self.assertIn(
          "Could not check existence of test-resource", str(cm.exception)
      )


if __name__ == "__main__":
  unittest.main()
