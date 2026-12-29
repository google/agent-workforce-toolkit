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

"""Read and toggle SGP dry-run enforcement for a project/region.

In dry-run, SGP still evaluates every request and still writes a verdict to the
log, but a DENY does not block anything. It is how you find out what a policy
set would do before letting it do it.

The switch is `sgpEnforcementMode` in the `metadata` map of the authz extension
that tethers the SGP Engine to the Agent Gateway. It is a property of the
engine attachment, not of any single policy, so enabling dry run suspends
enforcement of *every* policy the engine evaluates at once.

Usage:
  agents-cli sgp dryrun status  --project=PROJECT --region=REGION
  agents-cli sgp dryrun enable  --project=PROJECT --region=REGION
  agents-cli sgp dryrun disable --project=PROJECT --region=REGION
"""

from __future__ import annotations

import argparse
import json
from typing import Any

from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import gcp
from sgplib import sgp_defaults as defaults

_MODE_KEY = "sgpEnforcementMode"
_DRY_RUN = "DRY_RUN"
_LRO_TIMEOUT_S = 360


class Error(Exception):
  """The extension could not be located or updated."""


def current_mode(extension: dict[str, Any]) -> str | None:
  """Returns the enforcement mode, or None when the key is absent.

  Absent is the normal enforcing state -- the key only exists while dry-run is
  on, which is why disabling removes it rather than setting it to a value.

  Args:
    extension: The authz extension as stored.

  Returns:
    The mode string, or None when enforcement is on.
  """
  return (extension.get("metadata") or {}).get(_MODE_KEY)


def _short_names(extensions: list[dict[str, Any]]) -> str:
  names = ", ".join(gcp.basename(e.get("name")) or "?" for e in extensions)
  return names or "none"


def _is_sgp_extension(extension: dict[str, Any]) -> bool:
  # Setup points SGP's extension at a host in the SGP DNS domain, and teardown
  # identifies it the same way. The mode key means nothing to other extensions.
  return defaults.in_sgp_dns_domain(extension.get("service"))


def _named_extension(
    extensions: list[dict[str, Any]], wanted: str
) -> dict[str, Any]:
  """Returns the extension named `wanted`; it must exist and be SGP's."""
  for ext in extensions:
    if gcp.basename(ext.get("name")) != wanted:
      continue
    if not _is_sgp_extension(ext):
      raise Error(
          f"Authz extension '{wanted}' is not SGP's: its service"
          f" {ext.get('service')!r} is not in {defaults.DNS_DOMAIN}"
      )
    return ext
  raise Error(
      f"No authz extension '{wanted}'. Found: {_short_names(extensions)}"
  )


def _default_extension(
    ctx: ctx_mod.Context, extensions: list[dict[str, Any]]
) -> dict[str, Any]:
  """Returns the only SGP extension, or `sgp-extension` among several."""
  sgp = [e for e in extensions if _is_sgp_extension(e)]
  if len(sgp) == 1:
    return sgp[0]
  if not sgp:
    raise Error(
        f"No SGP authz extension in {ctx.project}/{ctx.region} (found:"
        f" {_short_names(extensions)}). SGP enforcement is configured on the"
        " extension tethering the SGP Engine to an Agent Gateway, whose"
        f" service is in {defaults.DNS_DOMAIN}; without one there is nothing"
        " to toggle."
    )
  for ext in sgp:
    if gcp.basename(ext.get("name")) == defaults.AUTHZ_EXTENSION:
      return ext
  raise Error(
      f"{len(sgp)} SGP authz extensions in this region ({_short_names(sgp)})."
      " Pass --extension to choose one."
  )


def resolve_extension(
    ctx: ctx_mod.Context, wanted: str | None = None
) -> tuple[dict[str, Any], str]:
  """Finds SGP's authz extension, the one that carries the mode key.

  Without `wanted`, the only SGP extension is chosen; if there are several,
  the one named `sgp-extension` is.

  Args:
    ctx: The run context.
    wanted: Extension short name. It must be an SGP extension.

  Returns:
    (extension, base_url) where base_url is the API the extension is served by.

  Raises:
    Error: If the listing fails, or no single SGP extension can be chosen.
  """
  extensions, note = disc.list_authz_extensions(ctx)
  if note:
    raise Error(note)
  if wanted:
    extension = _named_extension(extensions, wanted)
  else:
    extension = _default_extension(ctx, extensions)
  return extension, disc.NETSERVICES_V1


def next_metadata(extension: dict[str, Any], enable: bool) -> dict[str, str]:
  """Builds the replacement metadata map.

  `?updateMask=metadata` replaces the whole map, and the extension carries
  unrelated `apigee-*` keys that make it work. Dropping them would break
  request processing, so this preserves everything and changes one key.

  Args:
    extension: The extension as currently stored.
    enable: True to turn dry-run on, False to return to enforcing.

  Returns:
    The metadata map to send.
  """
  metadata = dict(extension.get("metadata") or {})
  if enable:
    metadata[_MODE_KEY] = _DRY_RUN
  else:
    metadata.pop(_MODE_KEY, None)
  return metadata


def _print_json(result: dict[str, Any]) -> None:
  print(json.dumps(result, indent=2, sort_keys=True))


def _fail(ctx: ctx_mod.Context, message: str) -> int:
  return ctx_mod.print_error(ctx.as_json, message)


def _log(ctx: ctx_mod.Context, message: str) -> None:
  if not ctx.as_json:
    print(message)


def _mode_result(
    ctx: ctx_mod.Context, short: str | None, mode: str | None
) -> dict[str, Any]:
  return {
      "project": ctx.project,
      "region": ctx.region,
      "authzExtension": short,
      "sgpEnforcementMode": mode,
      "dryRun": mode == _DRY_RUN,
  }


def _apply(args: argparse.Namespace, enable: bool) -> int:
  """Shared implementation of `enable` and `disable`."""
  ctx = ctx_mod.context_from_args(args)
  try:
    extension, base = resolve_extension(ctx, args.extension)
  except Error as e:
    return _fail(ctx, str(e))

  name = extension.get("name") or ""
  short = gcp.basename(name)
  wanted = _DRY_RUN if enable else None
  result = _mode_result(ctx, short, wanted)
  if current_mode(extension) == wanted:
    state = "dry-run" if enable else "enforcing"
    _log(ctx, f"Already {state}: {short} in {ctx.project}/{ctx.region}.")
    if ctx.as_json:
      _print_json(dict(result, changed=False, done=True))
    return 0

  if enable:
    action_desc = (
        "turn on SGP dry run (suspends enforcement region-wide for all policies"
        f" in {ctx.project}/{ctx.region})"
    )
  else:
    action_desc = (
        "turn on SGP enforcement (a DENY will block requests in"
        f" {ctx.project}/{ctx.region})"
    )
  subcmd = "enable" if enable else "disable"
  cmd_str = (
      f"agents-cli sgp dryrun {subcmd} --project={ctx.project}"
      f" --region={ctx.region}"
  )
  if not ctx_mod.confirm_significant(
      action_desc,
      cmd_str,
      yes=getattr(args, "yes", False),
      as_json=ctx.as_json,
  ):
    return 1

  resp = ctx.client.patch(
      f"{base}/{name}?updateMask=metadata",
      {"metadata": next_metadata(extension, enable)},
      user_project=True,
  )
  if not resp.ok:
    return _fail(
        ctx,
        gcp.format_http_error(
            resp, f"could not update {short}", client=ctx.client
        ),
    )

  target = "DRY_RUN" if enable else "ENFORCE (key removed)"
  if args.no_wait:
    op_name = (resp.data or {}).get("name") or ""
    operation = op_name if "operations/" in op_name else None
    _log(
        ctx,
        f"Update accepted for {short}: {_MODE_KEY} -> {target}. Not waiting"
        " for it to take effect."
        + (f" Operation: {operation}" if operation else ""),
    )
    if ctx.as_json:
      _print_json(dict(result, changed=True, done=False, operation=operation))
    return 0

  _log(ctx, f"Updating {short} (waits up to {_LRO_TIMEOUT_S}s)...")
  try:
    gcp.wait_lro(
        ctx.client, resp, base, f"Updating {short}", timeout_s=_LRO_TIMEOUT_S
    )
  except gcp.OperationError as e:
    return _fail(ctx, str(e))
  if ctx.as_json:
    _print_json(dict(result, changed=True, done=True))
    return 0
  print(f"Patched {short}: {_MODE_KEY} -> {target}")
  if enable:
    print(
        "Dry-run is ON: policies still evaluate and still log verdicts, but a"
        " DENY no longer blocks."
    )
  else:
    print("Enforcement is ON: a DENY now blocks.")
  return 0


def run_status(args: argparse.Namespace) -> int:
  """Prints the current enforcement mode. Exits 0 on success, 1 on error."""
  ctx = ctx_mod.context_from_args(args)
  try:
    extension, _ = resolve_extension(ctx, args.extension)
  except Error as e:
    return _fail(ctx, str(e))

  mode = current_mode(extension)
  short = gcp.basename(extension.get("name"))
  if ctx.as_json:
    _print_json(_mode_result(ctx, short, mode))
    return 0

  print(f"Project: {ctx.project}    Region: {ctx.region}")
  print(f"Authz extension: {short}")
  if mode == _DRY_RUN:
    print(
        "Enforcement: DRY_RUN -- policies evaluate and log, but do not block."
    )
  elif mode:
    print(f"Enforcement: {mode} (unrecognised value).")
  else:
    print("Enforcement: ENFORCE -- a DENY blocks the request.")
  return 0


def run_enable(args: argparse.Namespace) -> int:
  """Turns dry-run on for the whole gateway."""
  return _apply(args, enable=True)


def run_disable(args: argparse.Namespace) -> int:
  """Returns the gateway to enforcing."""
  return _apply(args, enable=False)


def _add_args(parser: argparse.ArgumentParser, mutating: bool) -> None:
  """Adds shared flags; `mutating` adds the ones only enable/disable need."""
  parser.add_argument(
      "--extension",
      help=(
          "SGP authz extension short name; needed only if the region has"
          " several SGP extensions and none is named"
          f" {defaults.AUTHZ_EXTENSION}."
      ),
  )
  if mutating:
    parser.add_argument(
        "--no-wait",
        action="store_true",
        help="Return once the patch is accepted, without polling the LRO.",
    )
    # Toggling dry-run mode changes enforcement region-wide, so _apply
    # gates execution via confirm_significant.
    ctx_mod.add_confirmation_args(parser)
  ctx_mod.add_common_args(parser)


def _configure_subcommands(
    parser: argparse.ArgumentParser,
) -> argparse._SubParsersAction:
  """Registers the dryrun subcommands onto parser and returns them."""
  commands = parser.add_subparsers(
      dest="dryrun_command", required=True, metavar="<command>"
  )
  status = commands.add_parser("status", help="Show the enforcement mode.")
  _add_args(status, mutating=False)
  status.set_defaults(func=run_status)

  enable = commands.add_parser(
      "enable", help="Evaluate and log, but stop blocking."
  )
  _add_args(enable, mutating=True)
  enable.set_defaults(func=run_enable)

  disable = commands.add_parser("disable", help="Return to blocking on DENY.")
  _add_args(disable, mutating=True)
  disable.set_defaults(func=run_disable)
  return commands


def register(subparsers: argparse._SubParsersAction) -> None:
  """Registers the `dryrun` namespace on the root parser."""
  parser = subparsers.add_parser(
      "dryrun",
      help="Read or toggle SGP dry-run enforcement on the SGP Engine.",
      description=__doc__,
      formatter_class=argparse.RawDescriptionHelpFormatter,
  )
  _configure_subcommands(parser)
