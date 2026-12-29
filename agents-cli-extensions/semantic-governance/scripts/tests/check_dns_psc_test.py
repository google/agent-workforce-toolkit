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

"""Tests for check_dns_psc helpers."""

# pylint: disable=protected-access

import types
import unittest

import check_dns_psc
from sgplib import discovery


class ExtensionHostnamesTest(unittest.TestCase):

  def test_distinct_in_first_seen_order_without_trailing_dots(self):
    gw = discovery.GatewayTopology(
        authz_extensions=[
            {"service": "b.example.", "authority": "a.example"},
            {"service": "a.example.", "authority": None},
            {"authority": "b.example"},
        ]
    )
    self.assertEqual(
        check_dns_psc._extension_hostnames(gw), ["b.example", "a.example"]
    )

  def test_strips_ports_and_parses_uris(self):
    gw = discovery.GatewayTopology(
        authz_extensions=[
            {
                "service": "https://service.sgp.local:443/ext",
                "authority": "auth.sgp.local:8443",
            },
            {"service": "plain.sgp.local:443"},
        ]
    )
    self.assertEqual(
        check_dns_psc._extension_hostnames(gw),
        ["service.sgp.local", "auth.sgp.local", "plain.sgp.local"],
    )


class DnsFixTest(unittest.TestCase):

  def test_dns_fix_matches_private_zone_by_domain(self):
    ctx = types.SimpleNamespace(project="p")
    gw = discovery.GatewayTopology(
        psc_ip="10.0.0.5",
        private_zones=[
            {"name": "unrelated-zone", "dnsName": "other.corp."},
            {"name": "sgp-zone", "dnsName": "internal.sgp.local."},
        ],
    )
    cmd = check_dns_psc._dns_fix(
        ctx, gw, "sgp-service.us-central1.internal.sgp.local", exists=False
    )
    self.assertIn("--zone=sgp-zone", cmd)
    self.assertIn("--rrdatas=10.0.0.5", cmd)

  def test_dns_fix_falls_back_when_no_private_zone_matches(self):
    ctx = types.SimpleNamespace(project="p")
    gw = discovery.GatewayTopology(
        psc_ip="10.0.0.5",
        private_zones=[
            {"name": "unrelated-zone", "dnsName": "other.corp."},
        ],
    )
    msg = check_dns_psc._dns_fix(
        ctx, gw, "sgp-service.us-central1.internal.sgp.local", exists=False
    )
    self.assertEqual(
        msg,
        "Point an A record for sgp-service.us-central1.internal.sgp.local at "
        "the PSC endpoint IP.",
    )

  def test_dns_fix_ignores_a_record_in_an_unrelated_zone(self):
    ctx = types.SimpleNamespace(project="p")
    gw = discovery.GatewayTopology(
        psc_ip="10.11.12.5",
        private_zones=[
            {"name": "customer-zone", "dnsName": "corp.example."},
            {"name": "sgp-zone", "dnsName": "internal.sgp.local."},
        ],
        a_records=[{
            "zone": "customer-zone",
            "name": "db.corp.example.",
            "rrdatas": ["10.1.1.1"],
        }],
    )
    cmd = check_dns_psc._dns_fix(
        ctx, gw, "sgp-service.us-central1.internal.sgp.local", exists=False
    )
    self.assertIn("--zone=sgp-zone", cmd)

  def test_dns_fix_uses_the_zone_of_the_existing_record(self):
    ctx = types.SimpleNamespace(project="p")
    host = "sgp-service.us-central1.internal.sgp.local"
    gw = discovery.GatewayTopology(
        psc_ip="10.11.12.5",
        private_zones=[
            {"name": "customer-zone", "dnsName": "corp.example."},
            {"name": "sgp-zone", "dnsName": "internal.sgp.local."},
        ],
        a_records=[
            {"zone": "customer-zone", "name": "db.corp.example."},
            {"zone": "sgp-zone", "name": f"{host}.", "rrdatas": ["10.9.9.9"]},
        ],
    )
    cmd = check_dns_psc._dns_fix(ctx, gw, host, exists=True)
    self.assertIn("--zone=sgp-zone", cmd)

  def test_dns_fix_prefers_the_most_specific_zone(self):
    ctx = types.SimpleNamespace(project="p")
    gw = discovery.GatewayTopology(
        psc_ip="10.0.0.5",
        private_zones=[
            {"name": "broad-zone", "dnsName": "sgp.local."},
            {"name": "narrow-zone", "dnsName": "internal.sgp.local."},
        ],
    )
    cmd = check_dns_psc._dns_fix(
        ctx, gw, "sgp-service.us-central1.internal.sgp.local", exists=False
    )
    self.assertIn("--zone=narrow-zone", cmd)


class CheckPscTest(unittest.TestCase):

  def test_check_psc_emits_info_for_unreserved_dynamic_ip(self):
    gw = discovery.GatewayTopology(
        gateway_name="gw1",
        psc_rules=[{"name": "rule-1"}],
        psc_ip="10.0.0.9",
        psc_target="projects/p/regions/r/serviceAttachments/sa",
        addresses=[],
    )
    rep = check_dns_psc.report_mod.Report()
    check_dns_psc._check_psc(gw, rep)
    counts = rep.counts()
    self.assertEqual(counts[check_dns_psc.Status.PASS], 1)
    self.assertEqual(counts[check_dns_psc.Status.INFO], 1)
    self.assertEqual(counts[check_dns_psc.Status.WARN], 0)

  def test_check_psc_emits_pass_for_reserved_static_ip(self):
    gw = discovery.GatewayTopology(
        gateway_name="gw1",
        psc_rules=[{"name": "rule-1"}],
        psc_ip="10.0.0.9",
        psc_target="projects/p/regions/r/serviceAttachments/sa",
        addresses=[{"name": "reserved-ip-1", "address": "10.0.0.9"}],
    )
    rep = check_dns_psc.report_mod.Report()
    check_dns_psc._check_psc(gw, rep)
    counts = rep.counts()
    self.assertEqual(counts[check_dns_psc.Status.PASS], 2)
    self.assertEqual(counts[check_dns_psc.Status.INFO], 0)
    self.assertEqual(counts[check_dns_psc.Status.WARN], 0)


if __name__ == "__main__":
  unittest.main()
