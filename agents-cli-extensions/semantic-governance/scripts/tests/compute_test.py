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

"""Tests for sgplib.compute: operation waits, other regions, CIDR conflicts."""

import unittest

import fakes
from sgplib import compute
from sgplib import gcp


def _op(status, **extra):
  return gcp.Response(200, {"name": "op-1", "status": status, **extra}, "")


class WaitForOperationTest(unittest.TestCase):

  def _wait(self, op_resp, polls=(), timeout_s=30):
    client = fakes.SequenceClient(polls)
    return compute.wait_for_operation(
        client, "p", op_resp, timeout_s=timeout_s, interval_s=0
    )

  def test_polls_until_done(self):
    ok, _ = self._wait(_op("RUNNING"), [_op("RUNNING"), _op("DONE")])
    self.assertTrue(ok)

  def test_failed_call_is_a_failure(self):
    ok, msg = self._wait(gcp.Response(500, None, "boom"))
    self.assertFalse(ok)
    self.assertIn("HTTP 500", msg)

  def test_operation_error_is_a_failure_even_when_done_at_once(self):
    ok, msg = self._wait(_op("DONE", error={"errors": ["quota"]}))
    self.assertFalse(ok)
    self.assertIn("quota", msg)

  def test_timeout_is_a_failure(self):
    ok, msg = self._wait(_op("RUNNING"), timeout_s=0)
    self.assertFalse(ok)
    self.assertIn("timed out", msg)

  def test_response_without_an_operation_needs_no_wait(self):
    ok, _ = self._wait(gcp.Response(200, {}, ""))
    self.assertTrue(ok)


class OtherRegionsHaveSubnetsTest(unittest.TestCase):

  def _check(self, items):
    client = fakes.SequenceClient([gcp.Response(200, {"items": items}, "")])
    return compute.other_regions_have_subnets(
        client, "p", "us-central1", "agent-network"
    )

  def test_a_match_on_a_later_page_counts(self):
    other = {
        "regions/europe-west1": {
            "subnetworks": [{"network": "global/networks/agent-network"}]
        }
    }
    client = fakes.SequenceClient([
        gcp.Response(200, {"items": {}, "nextPageToken": "p2"}, ""),
        gcp.Response(200, {"items": other}, ""),
    ])
    self.assertTrue(
        compute.other_regions_have_subnets(
            client, "p", "us-central1", "agent-network"
        )
    )

  def test_subnet_in_another_region_counts(self):
    self.assertTrue(
        self._check({
            "regions/europe-west1": {
                "subnetworks": [{"network": "global/networks/agent-network"}]
            }
        })
    )

  def test_subnets_in_this_region_or_other_networks_do_not_count(self):
    self.assertFalse(
        self._check({
            "regions/us-central1": {
                "subnetworks": [{"network": "global/networks/agent-network"}]
            },
            "regions/europe-west1": {
                "subnetworks": [{"network": "global/networks/other"}]
            },
        })
    )


class IsCidrConflictTest(unittest.TestCase):

  def test_is_cidr_conflict(self):
    self.assertFalse(compute.is_cidr_conflict(gcp.Response(200, {}, "")))
    self.assertFalse(compute.is_cidr_conflict(gcp.Response(500, {}, "error")))
    # Non-conflict 400 validation errors should return False.
    self.assertFalse(
        compute.is_cidr_conflict(
            gcp.Response(
                400, {}, "Invalid value for field ipCidrRange: 'bad-cidr'"
            )
        )
    )
    self.assertFalse(
        compute.is_cidr_conflict(
            gcp.Response(400, {}, "Subnetwork prefix length must be <= 29")
        )
    )
    # Generic 409 conflict errors without CIDR overlap terms should return
    # False.
    self.assertFalse(
        compute.is_cidr_conflict(
            gcp.Response(409, {}, "Resource already exists")
        )
    )
    # Overlap / collision indicators should return True.
    self.assertTrue(
        compute.is_cidr_conflict(
            gcp.Response(
                400,
                {},
                "IP range 10.11.12.0/24 overlaps with subnetwork 'other-sub'",
            )
        )
    )
    self.assertTrue(
        compute.is_cidr_conflict(
            gcp.Response(
                400,
                {},
                "Subnet IP range conflicts with existing peer network",
            )
        )
    )
    self.assertTrue(
        compute.is_cidr_conflict(
            gcp.Response(
                409,
                {},
                "IP range overlaps with auto-allocated reserved range",
            )
        )
    )


if __name__ == "__main__":
  unittest.main()
