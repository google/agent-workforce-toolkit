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


"""Tests for check_gateway_network.py: firewall range coverage."""

# pylint: disable=protected-access

import unittest

import check_gateway_network


class CoversTest(unittest.TestCase):

  def test_a_range_inside_a_source_range_is_covered(self):
    self.assertTrue(
        check_gateway_network._covers(["10.0.0.0/8"], "10.11.13.0/24")
    )

  def test_a_range_outside_every_source_range_is_not(self):
    self.assertFalse(
        check_gateway_network._covers(["192.168.0.0/16"], "10.11.13.0/24")
    )

  def test_ipv4_and_ipv6_never_cover_each_other(self):
    self.assertFalse(check_gateway_network._covers(["::/0"], "10.0.0.0/24"))
    self.assertFalse(
        check_gateway_network._covers(["0.0.0.0/0"], "2001:db8::/64")
    )

  def test_ipv6_inside_ipv6_is_covered(self):
    self.assertTrue(
        check_gateway_network._covers(["2001:db8::/32"], "2001:db8:1::/48")
    )

  def test_unparseable_ranges_are_skipped(self):
    self.assertTrue(
        check_gateway_network._covers(["bogus", "10.0.0.0/8"], "10.1.0.0/16")
    )
    self.assertFalse(check_gateway_network._covers(["10.0.0.0/8"], "bogus"))


if __name__ == "__main__":
  unittest.main()
