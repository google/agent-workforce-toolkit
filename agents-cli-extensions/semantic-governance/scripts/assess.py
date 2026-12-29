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

"""SGP setup assessment -- one consolidated read-only report.

Discovers the live SGP topology once and runs every check: project-level
singletons (required APIs, the SGP Engine, governance policies, agents and their
reasoning engines, the metrics dashboard) plus, for each Agent Gateway in the
region, its networking, DNS<->PSC consistency, authz policies/extension, and
Agent Registry binding.

Usage:
  agents-cli sgp assess --project PROJECT --region REGION
                        [--color | --no-color]
                        [--json]
                        [--gateway-name GATEWAY_NAME]
                        [--support-bundle [PATH]]

If --gateway-name is omitted, every Agent Gateway in the region is assessed.
Exit code is non-zero if any check FAILs.

This command checks for problems: a missing SGP Engine is a FAIL. Use it to
check SGP health or to diagnose a problem.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import re
import sys
from typing import Any
import zipfile

import bundle_activity
import check_agents
import check_apis
import check_authz
import check_dashboard
import check_dns_psc
import check_engine
import check_gateway_network
import check_iam
import check_policies
from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import report as report_mod
from sgplib import runner
import support_bundle

_PROJECT_CHECKS: list[runner.ProjectCheckFn] = [
    check_apis.check_apis,
    check_iam.check_iam,
    check_engine.check_engine,
    check_policies.check_policies,
    check_agents.check_agents,
]

_GATEWAY_CHECKS: list[runner.GatewayCheckFn] = [
    check_gateway_network.check_gateway_network,
    check_dns_psc.check_dns_psc,
    check_authz.check_authz,
]


_HELP = "Assess SGP networking, engine, authz and policies for known problems."


def _add_assess_args(parser: argparse.ArgumentParser) -> None:
  """Registers common and assess-specific CLI flags."""
  ctx_mod.add_common_args(parser)
  ctx_mod.add_gateway_name_arg(
      parser,
      "Agent Gateway to assess. If omitted, every Agent Gateway in the region"
      " is assessed.",
  )
  parser.add_argument(
      "--support-bundle",
      nargs="?",
      const="AUTO",
      default=None,
      metavar="PATH",
      help=(
          "Generate a multi-file .zip support bundle archive containing the"
          " human-readable summary, structured check findings, discovered SGP"
          " topology state (engine, policies, agents, gateways), Agent Registry"
          " data, and recent activity over the past 7 days (policy changes,"
          " rollout status, recent verdicts, and metrics). Omit PATH to"
          " auto-generate a timestamped .zip filename in the current directory,"
          " or pass '-' to emit a pasteable JSON bundle to stdout."
      ),
  )


def register(subparsers: argparse._SubParsersAction) -> None:
  """Registers the `assess` namespace on the root parser."""
  parser = subparsers.add_parser(
      "assess",
      help=_HELP,
      description=__doc__,
      formatter_class=argparse.RawDescriptionHelpFormatter,
  )
  _add_assess_args(parser)
  parser.set_defaults(func=run)


def _build_bundle_payloads(
    ctx: ctx_mod.Context,
    proj: disc.RegionTopology,
    gateways: list[disc.GatewayTopology],
    rep: report_mod.Report,
    timestamp_iso: str,
) -> dict[str, Any]:
  """Constructs the structured JSON sections for a support bundle."""
  metadata = {
      "timestamp": timestamp_iso,
      "project": ctx.project,
      "region": ctx.region,
      "gateway_filter": ctx.gateway_name,
      "cli": "agents-cli sgp assess",
      **support_bundle.environment(ctx),
  }
  engine_data = {
      "engine": proj.engine,
      "engine_state": proj.engine_state,
      "engine_psc_attachment": proj.engine_psc_attachment,
      "engine_endpoint": proj.engine_endpoint,
      "enabled_services": sorted(proj.enabled_services),
      "unreadable": sorted(proj.unreadable),
      "notes": proj.notes,
  }
  agents_data = {
      "registry_ref": proj.registry_ref,
      "agents": proj.agents,
      "reasoning_engines": [
          support_bundle.reduce_reasoning_engine(e)
          for e in proj.reasoning_engines
      ],
  }
  gateways_map = {
      gw.label: {**dataclasses.asdict(gw), "unreadable": sorted(gw.unreadable)}
      for gw in gateways
  }
  return {
      "metadata": metadata,
      "report": rep.to_dict(),
      "engine": engine_data,
      "policies": proj.sgp_policies,
      "agents": agents_data,
      "registry": support_bundle.registry(ctx),
      "activity": bundle_activity.collect(ctx, proj.reasoning_engines),
      "gateways": gateways_map,
  }


_BUNDLE_JSON_FILES = (
    "metadata",
    "report",
    "engine",
    "policies",
    "agents",
    "registry",
    "activity",
)


def _gateway_file_names(labels) -> list[str]:
  """Returns a distinct, file-safe name for each gateway label."""
  seen: set[str] = set()
  names = []
  for label in labels:
    base_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", label) or "gateway"
    name = base_name
    counter = 1
    while name in seen:
      name = f"{base_name}_{counter}"
      counter += 1
    seen.add(name)
    names.append(name)
  return names


def _as_json_file(payload) -> str:
  return json.dumps(payload, indent=2, default=str) + "\n"


def _write_support_bundle(
    ctx: ctx_mod.Context,
    proj: disc.RegionTopology,
    gateways: list[disc.GatewayTopology],
    rep: report_mod.Report,
    bundle_arg: str,
) -> bool:
  """Writes a multi-file .zip support bundle, or prints it as JSON.

  Returns:
    False if the bundle file could not be written.
  """
  now = datetime.datetime.now(datetime.timezone.utc)
  timestamp_iso = now.isoformat()
  payloads = _build_bundle_payloads(ctx, proj, gateways, rep, timestamp_iso)

  if bundle_arg == "-":
    print(json.dumps(payloads, indent=2, default=str))
    sys.stderr.write(
        f"The support bundle above. {support_bundle.PERSONAL_DATA_NOTICE}\n"
    )
    return True

  if bundle_arg == "AUTO":
    ts_slug = now.strftime("%Y%m%d-%H%M%S")
    zip_path = (
        f"sgp-support-bundle-{ctx.project}-{ctx.region}-{ts_slug}"
        "-contains-pii.zip"
    )
  else:
    zip_path = bundle_arg

  gateway_payloads = payloads["gateways"]
  try:
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
      zf.writestr(
          "SUMMARY.txt",
          f"This support bundle is for Semantic Governance in {ctx.project} /"
          f" {ctx.region}. {support_bundle.PERSONAL_DATA_NOTICE}\n\n"
          + rep.render_text(color=False)
          + "\n",
      )
      for key in _BUNDLE_JSON_FILES:
        zf.writestr(f"{key}.json", _as_json_file(payloads[key]))
      file_names = _gateway_file_names(gateway_payloads)
      for file_name, gw_dict in zip(file_names, gateway_payloads.values()):
        zf.writestr(f"gateways/{file_name}.json", _as_json_file(gw_dict))
  except OSError as e:
    sys.stderr.write(
        f"ERROR: Failed to write support bundle '{zip_path}': {e}\n"
    )
    return False
  sys.stderr.write(
      f"Support bundle written to: {zip_path}\n"
      f"{support_bundle.PERSONAL_DATA_NOTICE}\n"
  )
  return True


def run_all_checks(
    ctx: ctx_mod.Context,
) -> tuple[disc.RegionTopology, list[disc.GatewayTopology], report_mod.Report]:
  """Discovers topology and runs all project- and gateway-scoped checks."""
  proj, gateways = runner.discover_all(ctx)
  rep = report_mod.Report()

  runner.add_target_info(ctx, gateways, rep)
  for project_check in _PROJECT_CHECKS:
    project_check(ctx, proj, rep)
  # Needs both the engine (project) and the gateways to decide attachment.
  check_engine.check_engine_attachment(ctx, proj, gateways, rep)

  runner.add_missing_gateways(ctx, proj, gateways, rep)
  for gw in gateways:
    for gateway_check in _GATEWAY_CHECKS:
      gateway_check(ctx, proj, gw, rep)
  # The dashboard is optional, so it reports after everything SGP needs.
  check_dashboard.check_dashboard(ctx, proj, rep)

  runner.add_notes(proj, gateways, rep)
  return proj, gateways, rep


def run(args: argparse.Namespace) -> int:
  """Discovers the topology, runs all checks, emits the report.

  Args:
    args: Parsed arguments carrying at least the common context flags.

  Returns:
    A process exit code -- non-zero if any check FAILed, or if a requested
    support bundle file could not be written.
  """
  ctx = ctx_mod.context_from_args(args)
  proj, gateways, rep = run_all_checks(ctx)

  bundle_arg = args.support_bundle
  if bundle_arg == "-":
    _write_support_bundle(ctx, proj, gateways, rep, bundle_arg)
    return rep.exit_code()

  runner.emit(ctx, rep)

  if bundle_arg is not None:
    if not _write_support_bundle(ctx, proj, gateways, rep, bundle_arg):
      return rep.exit_code() or 1
  elif rep.exit_code() != 0 and not ctx.as_json:
    cmd = (
        f"agents-cli sgp assess --project={ctx.project}"
        f" --region={ctx.region} --support-bundle"
    )
    print(
        "\n💡 Support Escalation: To generate a diagnostic support bundle for"
        f" ticket escalation, run:\n   {cmd}"
    )

  return rep.exit_code()
