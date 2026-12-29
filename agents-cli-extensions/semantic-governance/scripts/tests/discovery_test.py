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

"""Tests for sgplib.discovery: gateway listing and its failure modes."""

# pylint: disable=protected-access

import types
from typing import Any, cast
import unittest
from unittest import mock

import fakes
from sgplib import discovery
from sgplib import gcp


def _ctx(response, gateway_name=None):
  return types.SimpleNamespace(
      project="p",
      region="r",
      gateway_name=gateway_name,
      client=fakes.FakeClient(response),
  )


class ResolveGatewaysTest(unittest.TestCase):
  """Gateway listing must distinguish 'call failed' from 'zero results'.

  An empty JSON body is falsy in Python, so the natural `if not resp.data`
  check misreports a successful-but-empty 200 as a failure. That sends people
  hunting for a permissions problem that does not exist, and it is exactly the
  case a project with no SGP set up will hit.
  """

  def test_empty_body_with_200_is_zero_gateways_not_an_error(self):
    listing = discovery.resolve_gateways(_ctx(gcp.Response(200, {}, "{}")))
    self.assertEqual(listing.items, [])
    self.assertIn("No Agent Gateways exist", listing.note)
    self.assertNotIn("Could not list", listing.note)

  def test_missing_key_with_200_is_zero_gateways_not_an_error(self):
    listing = discovery.resolve_gateways(
        _ctx(gcp.Response(200, {"unrelated": 1}, "{}"))
    )
    self.assertEqual(listing.items, [])
    self.assertIn("No Agent Gateways exist", listing.note)

  def test_non_2xx_is_reported_as_a_failure(self):
    listing = discovery.resolve_gateways(
        _ctx(gcp.Response(403, None, "denied"))
    )
    self.assertIsNone(listing.items)
    self.assertIn("Could not list", listing.note)
    self.assertIn("403", listing.note)
    self.assertFalse(listing.service_disabled)

  def test_disabled_api_is_flagged(self):
    listing = discovery.resolve_gateways(_ctx(_SERVICE_DISABLED))
    self.assertIsNone(listing.items)
    self.assertTrue(listing.service_disabled)

  def test_gateways_are_returned_when_present(self):
    listing = discovery.resolve_gateways(
        _ctx(gcp.Response(200, {"agentGateways": [{"name": "gw1"}]}, "{}"))
    )
    self.assertEqual(listing.items, [{"name": "gw1"}])
    self.assertIsNone(listing.note)

  def test_named_gateway_not_found_reports_the_status(self):
    listing = discovery.resolve_gateways(
        _ctx(gcp.Response(404, None, "nope"), gateway_name="missing")
    )
    self.assertEqual(listing.items, [])
    self.assertIn("missing", listing.note)
    self.assertIn("404", listing.note)

  def test_discover_enabled_services_uses_rest_api(self):
    client = fakes.UrlFakeClient({
        "serviceusage.googleapis.com": gcp.Response(
            200,
            {
                "services": [
                    {"config": {"name": "aiplatform.googleapis.com"}},
                    {"name": "projects/123/services/compute.googleapis.com"},
                ]
            },
            "{}",
        )
    })
    ctx = types.SimpleNamespace(
        project="p", region="r", gateway_name=None, client=client
    )
    proj = discovery.RegionTopology()
    discovery._discover_enabled_services(ctx, proj)
    self.assertEqual(
        proj.enabled_services,
        {"aiplatform.googleapis.com", "compute.googleapis.com"},
    )
    self.assertEqual(proj.notes, [])


class _PagedClient:
  """Returns queued responses in order and records each requested URL."""

  def __init__(self, responses):
    self._responses = list(responses)
    self.urls = []

  def caller_identity(self):
    return "test@example.com (source: fake)"

  def get(self, url, user_project=False):
    del user_project
    self.urls.append(url)
    return self._responses.pop(0)


def _paged_ctx(responses):
  return types.SimpleNamespace(
      project="p",
      region="r",
      gateway_name=None,
      client=_PagedClient(responses),
  )


def _list_things(ctx, notes, url="https://example.com/things"):
  listing = discovery.list_pages(ctx, url, "things", "things", True)
  if listing.note:
    notes.append(listing.note)
  return listing.items


def _page(items, token=None):
  data = {"things": items}
  if token:
    data["nextPageToken"] = token
  return gcp.Response(200, data, "{}")


class ListAllTest(unittest.TestCase):
  """`list_pages` returns the complete list or None -- never a partial one."""

  def test_follows_page_tokens_to_the_end(self):
    ctx = _paged_ctx([_page([1, 2], token="t1"), _page([3])])
    notes = []
    items = _list_things(ctx, notes)
    self.assertEqual(items, [1, 2, 3])
    self.assertEqual(
        ctx.client.urls,
        [
            "https://example.com/things",
            "https://example.com/things?pageToken=t1",
        ],
    )
    self.assertEqual(notes, [])

  def test_appends_page_token_to_an_existing_query(self):
    ctx = _paged_ctx([_page([1], token="t1"), _page([2])])
    _list_things(ctx, [], url="https://example.com/things?f=1")
    self.assertEqual(
        ctx.client.urls[1], "https://example.com/things?f=1&pageToken=t1"
    )

  def test_a_failed_later_page_discards_earlier_pages(self):
    ctx = _paged_ctx(
        [_page([1, 2], token="t1"), gcp.Response(503, None, "unavailable")]
    )
    notes = []
    items = _list_things(ctx, notes)
    self.assertIsNone(items)
    self.assertEqual(len(notes), 1)
    self.assertIn("Could not list things", notes[0])
    self.assertIn("503", notes[0])

  def test_404_on_the_first_page_means_none_exist(self):
    ctx = _paged_ctx([gcp.Response(404, None, "not found")])
    notes = []
    items = _list_things(ctx, notes)
    self.assertEqual(items, [])
    self.assertEqual(notes, [])

  def test_empty_200_body_is_an_empty_list(self):
    ctx = _paged_ctx([gcp.Response(200, {}, "{}")])
    notes = []
    items = _list_things(ctx, notes)
    self.assertEqual(items, [])
    self.assertEqual(notes, [])

  def test_too_many_pages_is_a_failure(self):
    ctx = _paged_ctx([_page([1], token="t1"), _page([2], token="t2")])
    notes = []
    with mock.patch.object(discovery, "_MAX_PAGES", 2):
      items = _list_things(ctx, notes)
    self.assertIsNone(items)
    self.assertIn("exceeded safety limit of 2 pages", notes[0])


class RegionListFieldsTest(unittest.TestCase):
  """A list that can't be read is marked unreadable, not left looking empty."""

  def test_unreadable_reasoning_engines_are_marked(self):
    ctx = _paged_ctx([
        gcp.Response(
            200,
            {"reasoningEngines": [{"name": "e1"}], "nextPageToken": "t"},
            "",
        ),
        gcp.Response(500, None, "boom"),
    ])
    proj = discovery.RegionTopology()
    discovery._discover_reasoning_engines(ctx, proj)
    self.assertEqual(proj.reasoning_engines, [])
    self.assertEqual(proj.unreadable, {"reasoning_engines"})
    self.assertEqual(len(proj.notes), 1)

  def test_agents_follow_pagination(self):
    ctx = _paged_ctx([
        gcp.Response(
            200, {"agents": [{"name": "a1"}], "nextPageToken": "t"}, ""
        ),
        gcp.Response(200, {"agents": [{"name": "a2"}]}, ""),
    ])
    proj = discovery.RegionTopology()
    discovery._discover_agents(ctx, proj)
    self.assertEqual([a["name"] for a in proj.agents], ["a1", "a2"])
    self.assertEqual(proj.unreadable, set())

  def test_list_agents_helper_returns_items(self):
    ctx = _paged_ctx([
        gcp.Response(200, {"agents": [{"name": "a1"}]}, ""),
    ])
    agents, note = discovery.list_agents(ctx)
    self.assertEqual(agents, [{"name": "a1"}])
    self.assertIsNone(note)

  def test_list_agents_helper_returns_none_and_note_on_failure(self):
    ctx = _paged_ctx([gcp.Response(403, None, "denied")])
    agents, note = discovery.list_agents(ctx)
    self.assertIsNone(agents)
    self.assertIn("Could not list agents", note)

  def test_list_sgp_policies_helper_returns_items(self):
    ctx = _paged_ctx([
        gcp.Response(200, {"semanticGovernancePolicies": [{"name": "p1"}]}, ""),
    ])
    policies, note = discovery.list_sgp_policies(ctx)
    self.assertEqual(policies, [{"name": "p1"}])
    self.assertIsNone(note)

  def test_unreadable_enabled_services_are_marked(self):
    ctx = _paged_ctx([gcp.Response(403, None, "denied")])
    proj = discovery.RegionTopology()
    discovery._discover_enabled_services(ctx, proj)
    self.assertEqual(proj.enabled_services, set())
    self.assertEqual(proj.unreadable, {"enabled_services"})

  def test_unreadable_engine_is_marked_in_unreadable(self):
    ctx = _ctx(gcp.Response(403, None, "denied"))
    proj = discovery.RegionTopology()
    discovery._discover_engine(ctx, proj)
    self.assertIsNone(proj.engine)
    self.assertIsNone(proj.engine_state)
    self.assertEqual(proj.unreadable, {"engine"})
    self.assertTrue(any("Could not read SGP Engine" in n for n in proj.notes))

  def test_missing_engine_404_is_not_marked_in_unreadable(self):
    ctx = _ctx(gcp.Response(404, None, "not found"))
    proj = discovery.RegionTopology()
    discovery._discover_engine(ctx, proj)
    self.assertIsNone(proj.engine)
    self.assertIsNone(proj.engine_state)
    self.assertEqual(proj.unreadable, set())
    self.assertTrue(any("HTTP 404" in n for n in proj.notes))


def _gw_ctx(by_substring):
  return types.SimpleNamespace(
      project="p",
      region="r",
      gateway_name=None,
      client=fakes.UrlFakeClient(by_substring),
  )


_DENIED = gcp.Response(403, None, "denied")
_SERVICE_DISABLED = gcp.Response(
    403,
    None,
    '{"error": {"status": "PERMISSION_DENIED", "details": [{"reason":'
    ' "SERVICE_DISABLED"}]}}',
)


def _private_zone(name):
  return {
      "name": name,
      "dnsName": f"{name}.example.",
      "visibility": "private",
      "privateVisibilityConfig": {
          "networks": [{"networkUrl": "projects/p/global/networks/vpc"}]
      },
  }


class ListPagesTest(unittest.TestCase):
  """404 and page-token handling."""

  def test_a_404_means_none_exist(self):
    ctx = _paged_ctx([gcp.Response(404, None, "")])
    notes = []
    self.assertEqual(_list_things(ctx, notes), [])
    self.assertEqual(notes, [])

  def test_page_tokens_are_url_encoded(self):
    ctx = _paged_ctx([_page([1], token="a+b/c="), _page([2])])
    _list_things(ctx, [])
    self.assertEqual(
        ctx.client.urls[1], "https://example.com/things?pageToken=a%2Bb%2Fc%3D"
    )

  def test_authz_extensions_are_listed_from_v1(self):
    ctx = _paged_ctx([gcp.Response(200, {"authzExtensions": []}, "")])
    _, note = discovery.list_authz_extensions(ctx)
    self.assertEqual(
        ctx.client.urls,
        [
            "https://networkservices.googleapis.com/v1/projects/p/locations/r"
            "/authzExtensions"
        ],
    )
    self.assertIsNone(note)


class GatewayListFieldsTest(unittest.TestCase):
  """Gateway lists follow the same complete-or-unreadable rule."""

  def test_unreadable_firewalls_are_marked(self):
    gw = discovery.GatewayTopology(vpc_name="vpc")
    discovery._discover_firewalls(_gw_ctx({"/firewalls": _DENIED}), gw)
    self.assertEqual(gw.firewalls, [])
    self.assertEqual(gw.unreadable, {"firewalls"})
    self.assertEqual(len(gw.notes), 1)

  def test_unreadable_forwarding_rules_leave_no_psc_ip(self):
    ctx = _gw_ctx({
        "/forwardingRules": _DENIED,
        "/addresses": gcp.Response(200, {"items": []}, ""),
    })
    gw = discovery.GatewayTopology(vpc_name="vpc")
    discovery._discover_psc_and_addresses(ctx, gw)
    self.assertIsNone(gw.psc_ip)
    self.assertEqual(gw.unreadable, {"psc_rules"})

  def test_unreadable_zone_list_makes_records_unreadable_too(self):
    gw = discovery.GatewayTopology(vpc_name="vpc")
    discovery._discover_dns(_gw_ctx({"/managedZones": _DENIED}), gw)
    self.assertEqual(gw.unreadable, {"private_zones", "a_records"})

  def test_disabled_dns_api_marks_zones_and_records_disabled(self):
    gw = discovery.GatewayTopology(vpc_name="vpc")
    discovery._discover_dns(_gw_ctx({"/managedZones": _SERVICE_DISABLED}), gw)
    self.assertEqual(gw.unreadable, {"private_zones", "a_records"})
    self.assertEqual(gw.disabled, {"private_zones", "a_records"})

  def test_denied_zone_list_is_not_marked_disabled(self):
    gw = discovery.GatewayTopology(vpc_name="vpc")
    discovery._discover_dns(_gw_ctx({"/managedZones": _DENIED}), gw)
    self.assertEqual(gw.disabled, set())

  def test_unreadable_network_attachment_is_marked(self):
    gw = discovery.GatewayTopology(egress_attachment_ref="projects/p/na")
    discovery._discover_network_attachment(_gw_ctx({"/na": _DENIED}), gw)
    self.assertEqual(gw.unreadable, {"network_attachment"})
    self.assertEqual(len(gw.notes), 1)

  def test_missing_network_attachment_is_only_noted(self):
    gw = discovery.GatewayTopology(egress_attachment_ref="projects/p/na")
    discovery._discover_network_attachment(
        _gw_ctx({"/na": gcp.Response(404, None, "")}), gw
    )
    self.assertEqual(gw.unreadable, set())
    self.assertEqual(len(gw.notes), 1)

  def test_full_url_network_attachment_is_supported(self):
    full_url = (
        "https://compute.googleapis.com/compute/v1/projects/p/regions/r"
        "/networkAttachments/na"
    )
    gw = discovery.GatewayTopology(egress_attachment_ref=full_url)
    called_urls = []
    fake_client = mock.MagicMock()

    def fake_get(u):
      called_urls.append(u)
      return gcp.Response(
          200,
          {
              "name": "na",
              "connectionPreference": "ACCEPT_AUTOMATIC",
              "region": "regions/r",
          },
          "{}",
      )

    fake_client.get.side_effect = fake_get
    ctx = types.SimpleNamespace(project="p", region="r", client=fake_client)
    discovery._discover_network_attachment(ctx, gw)
    self.assertEqual(called_urls, [full_url])
    self.assertEqual(gw.na_connection_preference, "ACCEPT_AUTOMATIC")
    self.assertEqual(gw.na_region, "r")

  def test_unreadable_subnet_is_marked(self):
    gw = discovery.GatewayTopology(
        network_attachment={
            "subnetworks": ["https://example.com/subnetworks/s"]
        }
    )
    discovery._discover_subnet_and_vpc(_gw_ctx({"/subnetworks/s": _DENIED}), gw)
    self.assertEqual(gw.unreadable, {"subnet"})

  def test_one_unreadable_zone_discards_every_record(self):
    ctx = _gw_ctx({
        "/managedZones/z1/rrsets": gcp.Response(
            200, {"rrsets": [{"type": "A", "name": "h.", "rrdatas": ["1"]}]}, ""
        ),
        "/managedZones/z2/rrsets": gcp.Response(500, None, "boom"),
        "/managedZones": gcp.Response(
            200,
            {"managedZones": [_private_zone("z1"), _private_zone("z2")]},
            "",
        ),
    })
    gw = discovery.GatewayTopology(vpc_name="vpc")
    discovery._discover_dns(ctx, gw)
    self.assertEqual(len(gw.private_zones), 2)
    self.assertEqual(gw.a_records, [])
    self.assertEqual(gw.unreadable, {"a_records"})

  def test_empty_authz_policy_response_is_none_not_an_error(self):
    ctx = _gw_ctx({
        "authzPolicies": gcp.Response(200, {}, "{}"),
        "authzExtensions": gcp.Response(200, {}, "{}"),
    })
    gw = discovery.GatewayTopology(gateway_name="gw")
    discovery._discover_authz(ctx, gw)
    self.assertEqual(gw.authz_policies, [])
    self.assertEqual(gw.unreadable, set())
    self.assertEqual(gw.notes, [])


class FindEgressGatewayTest(unittest.TestCase):

  def test_returns_the_first_egress_gateway(self):
    other = {
        "name": "other-gw",
        "googleManaged": {"governedAccessPath": "SOME_OTHER_PATH"},
    }
    egress = {
        "name": "egress-gw",
        "googleManaged": {"governedAccessPath": "AGENT_TO_ANYWHERE"},
    }
    self.assertIs(discovery.find_egress_gateway([other, egress]), egress)

  def test_returns_none_without_an_egress_gateway(self):
    self.assertIsNone(discovery.find_egress_gateway([{"name": "gw"}]))


class IdentityTest(unittest.TestCase):

  IDENTITY = (
      "principal://agents.global.org-1.system.id.goog/resources/aiplatform/"
      "projects/123/locations/us-central1/reasoningEngines/3236"
  )

  def test_engine_id_and_agent_name(self):
    self.assertEqual(discovery.engine_id_from_identity(self.IDENTITY), "3236")
    self.assertIsNone(discovery.engine_id_from_identity("user:x"))
    self.assertEqual(
        discovery.agent_name(self.IDENTITY, {"3236": "shop"}), "shop"
    )
    self.assertEqual(discovery.agent_name("user:x", {}), "user:x")

  def test_display_names_by_basename(self):
    names = discovery.display_names_by_basename(
        [{"name": "a/b/c1", "displayName": "one"}, {"name": "a/b/c2"}, {}]
    )
    self.assertEqual(names, {"c1": "one", "c2": "c2"})


class UsesGoogleManagedBindingTest(unittest.TestCase):

  def test_absent_empty_or_non_dict_returns_false(self):
    self.assertFalse(discovery.uses_google_managed_binding(None))
    self.assertFalse(discovery.uses_google_managed_binding({}))
    self.assertFalse(discovery.uses_google_managed_binding({"state": "ACTIVE"}))
    self.assertFalse(
        discovery.uses_google_managed_binding(
            {"state": "ACTIVE", "gatewayConfigs": {}}
        )
    )
    self.assertFalse(
        discovery.uses_google_managed_binding(
            {"state": "ACTIVE", "gatewayConfigs": None}
        )
    )
    self.assertFalse(
        discovery.uses_google_managed_binding(
            {"state": "ACTIVE", "gatewayConfigs": []}
        )
    )
    self.assertFalse(
        discovery.uses_google_managed_binding(cast(Any, "unexpected"))
    )
    self.assertFalse(discovery.uses_google_managed_binding(cast(Any, [])))

  def test_inactive_engine_with_stale_gateway_configs_returns_false(self):
    self.assertFalse(
        discovery.uses_google_managed_binding({
            "state": "INACTIVE",
            "gatewayConfigs": {"gw1": {"network": "projects/p/networks/n"}},
        })
    )

  def test_non_empty_gateway_configs_returns_true_for_live_states(self):
    self.assertTrue(
        discovery.uses_google_managed_binding({
            "state": "ACTIVE",
            "gatewayConfigs": {"gw1": {"network": "projects/p/networks/n"}},
        })
    )
    self.assertTrue(
        discovery.uses_google_managed_binding(
            {"state": "PROVISIONING", "gatewayConfigs": {"gw1": {}}}
        )
    )
    self.assertTrue(
        discovery.uses_google_managed_binding({
            "state": "DEPROVISIONING",
            "gatewayConfigs": {"gw1": {"network": "projects/p/networks/n"}},
        })
    )
    self.assertTrue(
        discovery.uses_google_managed_binding({
            "state": "FAILED",
            "gatewayConfigs": {"gw1": {"network": "projects/p/networks/n"}},
        })
    )


if __name__ == "__main__":
  unittest.main()
