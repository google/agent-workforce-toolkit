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

"""CLI argument wiring and the shared run Context for the sgp commands."""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from typing import Any

from . import gcp


@dataclasses.dataclass
class Context:
  """Everything a check needs to talk to one project/region."""

  project: str
  region: str
  gateway_name: str | None
  client: gcp.GcpClient
  color: bool | None = None
  as_json: bool = False


def add_common_args(parser: argparse.ArgumentParser) -> None:
  """Adds the arguments shared by every sgp command."""
  parser.add_argument("--project", required=True, help="GCP project ID.")
  # --region is distinct from, not a synonym for, Agent Platform's --location
  parser.add_argument(
      "--region",
      required=True,
      help="Region of the Agent Gateway / SGP networking (e.g. us-central1).",
  )
  color = parser.add_mutually_exclusive_group()
  color.add_argument(
      "--color",
      dest="color",
      action="store_true",
      default=None,
      help="Force colored output.",
  )
  color.add_argument(
      "--no-color",
      dest="color",
      action="store_false",
      help="Disable colored output.",
  )
  parser.add_argument(
      "--json",
      dest="as_json",
      action="store_true",
      help="Emit the report as JSON instead of text.",
  )


def print_status(status: str, **fields: Any) -> None:
  """Prints the one JSON document that a --json command writes to stdout.

  Every status document goes through here, so they share one shape: an
  upper-case `status` and the command's fields.

  Args:
    status: Upper-case outcome, for example DELETED, ERROR, or PLAN.
    **fields: The rest of the document.
  """
  print(json.dumps({"status": status, **fields}, indent=2, sort_keys=True))


def print_error(as_json: bool, message: str, **fields: Any) -> int:
  """Reports a failed command, and returns exit code 1.

  With --json, the error is a status document on stdout, so a program reads
  one stream whatever the outcome. Without it, the error goes to stderr.

  Args:
    as_json: True if the command was run with --json.
    message: What went wrong.
    **fields: Extra fields for the JSON document.

  Returns:
    1.
  """
  if as_json:
    print_status("ERROR", error=message, **fields)
  else:
    print(f"ERROR: {message}", file=sys.stderr)
  return 1


def add_confirmation_args(parser: argparse.ArgumentParser) -> None:
  """Adds confirmation flags (-y, --yes, --auto-approve) to a parser."""
  parser.add_argument(
      "-y",
      "--yes",
      "--auto-approve",
      dest="yes",
      action="store_true",
      default=False,
      help=(
          "Bypass interactive confirmation prompt for actions that require"
          " confirmation."
      ),
  )


def ask_yes_no(question: str) -> bool:
  """Asks a [y/N] question on stderr and returns True only for y or yes."""
  sys.stderr.write(f"{question} [y/N]: ")
  sys.stderr.flush()
  try:
    reply = sys.stdin.readline().strip().lower()
  except KeyboardInterrupt:
    reply = ""
  if reply in ("y", "yes"):
    return True
  sys.stderr.write("Aborted.\n")
  return False


def confirm_significant(
    action_desc: str,
    command_name: str,
    yes: bool = False,
    as_json: bool = False,
    **fields: Any,
) -> bool:
  """Guards significant actions with an interactive prompt or a refusal.

  Follows agents-cli confirm_trust behavior:
    - If yes is True (-y/--yes/--auto-approve), proceeds immediately.
    - With --json, refuses with a CONFIRMATION_REQUIRED document on stdout.
      JSON output is for programs, so it never prompts.
    - If stdin is a TTY, prompts [y/N] on stderr.
    - If stdin is NOT a TTY (e.g. AI coding agent or evalin sweep), refuses
      execution and instructs the agent to ask the user first.

  Args:
    action_desc: Human-readable description of what will be done.
    command_name: CLI command string (e.g. 'agents-cli sgp teardown').
    yes: True if confirmation was explicitly passed on the command line.
    as_json: True if the command was run with --json.
    **fields: Extra fields for the CONFIRMATION_REQUIRED document, such as
      the plan.

  Returns:
    True if the action is approved, False if aborted or refused.
  """
  if yes:
    return True
  if as_json:
    print_status(
        "CONFIRMATION_REQUIRED",
        error=(
            f"'{command_name}' requires confirmation ({action_desc})."
            " Re-run with --yes (or -y) after the user approves."
        ),
        **fields,
    )
    return False
  if not sys.stdin.isatty():
    sys.stderr.write(
        f"ERROR: '{command_name}' requires confirmation ({action_desc}). "
        "Ask the user for confirmation first, then re-run with --yes (or -y).\n"
    )
    return False
  return ask_yes_no(f"Confirm this action? {action_desc}")


def add_gateway_name_arg(
    parser: argparse.ArgumentParser, help_text: str
) -> None:
  """Adds --gateway-name, for the commands that act on one Agent Gateway."""
  parser.add_argument("--gateway-name", default=None, help=help_text)


def context_from_args(args: argparse.Namespace) -> Context:
  """Builds a Context (and its authenticated client) from parsed args."""
  client = gcp.GcpClient(args.project)
  return Context(
      project=args.project,
      region=args.region,
      gateway_name=getattr(args, "gateway_name", None),
      client=client,
      color=args.color,
      as_json=args.as_json,
  )
