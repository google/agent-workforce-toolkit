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

"""Collects the support-bundle content that assess itself does not need.

That is: the versions and identity behind the run, the Agent Registry
entries (MCP servers, which policies refer to by id; endpoints; bindings),
and a reduced view of the deployed agents that leaves out environment
variable values.
"""

from __future__ import annotations

import dataclasses
import json
import platform
import subprocess
import sys
from typing import Any

from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import gcp
from sgplib import version

PERSONAL_DATA_NOTICE = (
    "It contains personal information and sensitive data: your account"
    " email, the text of your policies, the URLs of your MCP servers and"
    " other registered endpoints, and verdict rationales that can quote what"
    " your users asked. Treat it appropriately, and review it before you"
    " share it."
)


def _run_quietly(cmd: list[str]) -> str | None:
  """Returns a command's stdout, or None if it cannot be run."""
  try:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )
  except (OSError, subprocess.TimeoutExpired):
    return None
  return proc.stdout if proc.returncode == 0 else None


def agents_cli_version() -> str | None:
  """Parses `agents-cli, version 1.9.0`."""
  out = _run_quietly(["agents-cli", "--version"])
  return out.split()[-1] if out and out.split() else None


def gcloud_version() -> str | None:
  try:
    proc = gcp.gcloud(["version", "--format=json"])
  except OSError:
    return None
  if proc.returncode != 0:
    return None
  try:
    return json.loads(proc.stdout).get("Google Cloud SDK")
  except (ValueError, AttributeError):
    return None


def environment(ctx: ctx_mod.Context) -> dict[str, Any]:
  """Returns the versions, caller, and command line behind this run."""
  return {
      "extension_version": version.VERSION,
      "agents_cli_version": agents_cli_version(),
      "gcloud_version": gcloud_version(),
      "python_version": platform.python_version(),
      "platform": platform.platform(),
      "caller": ctx.client.caller_identity(),
      "argv": sys.argv[1:],
  }


def registry(ctx: ctx_mod.Context) -> dict[str, Any]:
  """Returns the Agent Registry entries that agents reach through a gateway.

  MCP servers let policy scopes, stored as ids, be read as names; endpoints
  show which other destinations are registered; bindings show which agent
  is connected to which target, and with what auth provider.

  Args:
    ctx: The project/region to query.

  Returns:
    Each collection, with a note per collection when it couldn't be read.
  """
  servers, mcp_note = disc.list_mcp_servers(ctx)
  out: dict[str, Any] = {
      "mcp_servers": [dataclasses.asdict(s) for s in servers],
      "mcp_servers_note": mcp_note,
  }
  for collection in ("endpoints", "bindings"):
    items, note = disc.list_registry_collection(ctx, collection)
    out[collection] = items
    out[f"{collection}_note"] = note
  return out


def _names(entries: list[dict[str, Any]] | None) -> list[str]:
  return sorted(e.get("name", "") for e in entries or [])


def reduce_reasoning_engine(engine: dict[str, Any]) -> dict[str, Any]:
  """Keeps what identifies a deployed agent and how it reaches the gateway.

  Environment variables appear by name only, because a value can hold a
  secret. The agent card is left out here; the Agent Registry entry for the
  same agent carries it once.

  Args:
    engine: A reasoningEngines resource.

  Returns:
    The reduced view.
  """
  spec = engine.get("spec") or {}
  deployment = spec.get("deploymentSpec") or {}
  return {
      "name": engine.get("name"),
      "displayName": engine.get("displayName"),
      "createTime": engine.get("createTime"),
      "updateTime": engine.get("updateTime"),
      "agentFramework": spec.get("agentFramework"),
      "identityType": spec.get("identityType"),
      "effectiveIdentity": spec.get("effectiveIdentity"),
      "pythonVersion": (spec.get("packageSpec") or {}).get("pythonVersion"),
      "agentGatewayConfig": deployment.get("agentGatewayConfig"),
      "envNames": _names(deployment.get("env")),
      "secretEnvNames": _names(deployment.get("secretEnv")),
  }
