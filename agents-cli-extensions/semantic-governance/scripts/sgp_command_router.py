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

"""sgp_command_router -- inspect and manage SGP setups on Agent Gateway.

Namespaces (subcommand groups):

  agents   Inventory agents and show which are governed by an SGP policy.
  assess   Assess networking, the SGP Engine, authz and policies against a
           list of known problems. Exits non-zero on any FAIL.
  dryrun   Read or toggle SGP dry-run enforcement on the authz extension.
  mcp      List, inspect (get-toolspec), register and unregister MCP servers.
  metrics  Volume, verdict split, token cost and latency, aggregated.
  policy   Create, read, review, update, delete SGP policies; show history.
  setup    Provision Day-0 / Day-1 SGP infrastructure on a project/region.
  teardown Tear down SGP infrastructure in reverse dependency order.
  verdicts Read what the policy engine actually decided.

Usage:
  agents-cli sgp <namespace> [options]
  agents-cli sgp <namespace> -h
  agents-cli sgp help <namespace>

Requires only the Python standard library plus a configured `gcloud` for
credentials (with opportunistic `google.auth` ADC support when available). Keep
third-party dependencies optional so the tool runs standalone on any
workstation.
"""

from __future__ import annotations

import argparse
import io
import os
import sys


def _require_python(version_info=sys.version_info) -> None:
  """Exits with a usage error if Python is older than 3.11."""
  if version_info >= (3, 11):
    return
  version = ".".join(str(part) for part in version_info[:3])
  sys.stderr.write(
      "agents-cli sgp: requires Python 3.11 or newer;"
      f" 'python3' is {version} ({sys.executable})\n"
  )
  raise SystemExit(2)


# agents-cli runs whatever `python3` is on PATH. Check it before importing the
# namespaces, so an old Python gets this message rather than an error from deep
# inside one of them.
_require_python()

# pylint: disable=wrong-import-position
import agents
import assess
import dryrun
import mcp
import metrics
import policy
import setup
from sgplib import context as ctx_mod
from sgplib import gcp
import teardown
import verdicts

# pylint: enable=wrong-import-position

# Force UTF-8 output streams on Windows so Unicode symbols (✓, ✗, →, ▸) never
# raise UnicodeEncodeError on default cp1252 terminals.
for _stream in (sys.stdout, sys.stderr):
  if isinstance(_stream, io.TextIOWrapper):
    try:
      _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # pylint: disable=broad-exception-caught
      pass

_VERBOSE_FLAGS = frozenset({"-v", "--verbose", "--log-http"})
# main() removes these from argv before parsing, so they work in any
# position, including after a subcommand whose parser does not define them.
# The root parser registers them only so that `-h` lists them.


def _build_parser() -> argparse.ArgumentParser:
  """Builds the root parser with every namespace registered."""
  parser = argparse.ArgumentParser(
      prog="agents-cli sgp",
      description=(
          "Inspect and manage Semantic Governance Policy (SGP) setups on"
          " Agent Gateway. Run `agents-cli sgp <namespace> -h` or"
          " `agents-cli sgp help <namespace>` for namespace-specific options."
      ),
  )
  parser.add_argument(
      "-v",
      "--verbose",
      "--log-http",
      dest="verbose",
      action="store_true",
      help="Emit outbound gcloud and HTTP request trace logs to stderr",
  )
  _register_namespaces(parser)
  return parser


def _register_namespaces(
    parser: argparse.ArgumentParser,
) -> argparse._SubParsersAction:
  """Attaches every namespace to a parser and returns them."""
  subparsers = parser.add_subparsers(
      dest="namespace",
      required=True,
      metavar="<namespace>",
  )
  agents.register(subparsers)
  assess.register(subparsers)
  dryrun.register(subparsers)
  mcp.register(subparsers)
  metrics.register(subparsers)
  policy.register(subparsers)
  setup.register(subparsers)
  teardown.register(subparsers)
  verdicts.register(subparsers)
  return subparsers


def main(argv: list[str] | None = None) -> int:
  """Parses arguments and dispatches to the selected namespace handler."""
  raw_args = list(sys.argv[1:] if argv is None else argv)

  verbose_env = os.environ.get("SGP_VERBOSE", "").lower() in (
      "1",
      "true",
      "yes",
  )
  verbose_flag = any(arg in _VERBOSE_FLAGS for arg in raw_args)
  cleaned_args = [arg for arg in raw_args if arg not in _VERBOSE_FLAGS]
  gcp.set_verbose(verbose_env or verbose_flag)

  parser = _build_parser()

  if not cleaned_args:
    parser.print_help()
    return 0

  if cleaned_args[0] == "help":
    if len(cleaned_args) == 1:
      parser.print_help()
      return 0
    cleaned_args = cleaned_args[1:] + ["-h"]

  args = parser.parse_args(cleaned_args)
  try:
    return args.func(args)
  except KeyboardInterrupt:
    sys.stderr.write("\nInterrupted.\n")
    return 130
  except Exception as e:  # pylint: disable=broad-exception-caught
    return ctx_mod.print_error(getattr(args, "as_json", False), str(e))


if __name__ == "__main__":
  sys.exit(main())
