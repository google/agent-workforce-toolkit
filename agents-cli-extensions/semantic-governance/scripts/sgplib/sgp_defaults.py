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

"""Default resource names that setup creates and teardown removes."""

GATEWAY = "sgp-agent-gateway"
NETWORK = "agent-network"
SUBNET = "agent-subnet"
PROXY_SUBNET = "agent-proxy-subnet"
NW_ATTACHMENT = "sgp-nw-attachment"
DNS_ZONE = "sgp-private-zone"
PSC_IP = "sgp-psc-ip"
PSC_ENDPOINT = "sgp-psc-endpoint"
AUTHZ_EXTENSION = "sgp-extension"
AUTHZ_POLICY = "sgp-authz-policy"
ALLOW_POLICY = "allow-policy"
FIREWALL_PROXY_TO_BACKENDS = "allow-proxy-to-backends"
FIREWALL_HEALTH_CHECKS = "allow-health-checks"
FIREWALL_INTERNAL = "allow-internal"
# Setup creates these and teardown deletes them, so both build the names here.
FIREWALL_RULES = (
    FIREWALL_PROXY_TO_BACKENDS,
    FIREWALL_HEALTH_CHECKS,
    FIREWALL_INTERNAL,
)


def regional_firewall_name(rule: str, region: str) -> str:
  """Names the per-region copy of a firewall rule in FIREWALL_RULES."""
  return f"{rule}-{region}"


# Fully qualified, with the trailing dot that Cloud DNS uses.
DNS_DOMAIN = "internal.sgp.local."


def in_sgp_dns_domain(host: object) -> bool:
  """Returns True if `host` is DNS_DOMAIN or a name under it."""
  fqdn = f"{str(host or '').rstrip('.')}."
  return fqdn == DNS_DOMAIN or fqdn.endswith(f".{DNS_DOMAIN}")


# Google Cloud Load Balancing / Agent Gateway health check IP ranges.
# Source: https://cloud.google.com/load-balancing/docs/health-checks
HEALTH_CHECK_RANGES = ("35.191.0.0/16", "130.211.0.0/22")
