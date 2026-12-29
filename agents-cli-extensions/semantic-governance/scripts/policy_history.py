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

"""`policy history`: who created, updated or deleted a policy, and when.

Reads the Admin Activity audit log, which records every policy change made
with any tool, including failed attempts.
"""

from __future__ import annotations

import argparse
import json
from typing import Any

from sgplib import context as ctx_mod
from sgplib import logread
from sgplib import policy_changes
from sgplib import timespec

_DEFAULT_SINCE = "7d"


def add_args(parser: argparse.ArgumentParser) -> None:
  """Adds the flags for `policy history`."""
  parser.add_argument(
      "--since",
      default=_DEFAULT_SINCE,
      help=(
          "How far back to look: 30m, 12h, 7d, or RFC3339. Default"
          f" {_DEFAULT_SINCE}."
      ),
  )
  parser.add_argument("--policy", help="Only changes to this policy id.")
  ctx_mod.add_common_args(parser)


def render(
    ctx: ctx_mod.Context,
    changes: list[policy_changes.PolicyChange],
    report: dict[str, Any],
    since: str,
) -> str:
  """Renders the changes oldest first, then a one-line summary."""
  out = [
      f"Project: {ctx.project}    Region: {ctx.region}",
      f"Window: since {since}",
      "",
  ]
  if not changes:
    out.append(
        "No policy changes in this window. Try a longer --since; the audit"
        " log keeps policy changes for 400 days."
    )
    return "\n".join(out)
  for change in changes:
    out.extend(policy_changes.render_change(change))
  failed = sum(1 for c in changes if c.failed)
  out.append("")
  out.append(
      f"{len(changes) - failed} change(s) and {failed} failed call(s); a"
      " failed call changed nothing."
  )
  note = logread.read_limit_note(report, "audit entries")
  if note:
    out.append(note)
  return "\n".join(out)


def run_history(args: argparse.Namespace) -> int:
  """Prints the policy changes in the window. Exits 1 if they are unreadable."""
  ctx = ctx_mod.context_from_args(args)
  try:
    since = timespec.parse_since(args.since)[0]
  except ValueError as e:
    return ctx_mod.print_error(ctx.as_json, f"Cannot read --since: {e}")
  changes, report, err = policy_changes.read_changes(
      ctx, since, policy_id=args.policy
  )
  if err:
    return ctx_mod.print_error(ctx.as_json, err)
  policy_changes.resolve_names(ctx, changes)
  if ctx.as_json:
    print(
        json.dumps(
            {
                "project": ctx.project,
                "region": ctx.region,
                "since": since,
                "changes": [c.as_dict() for c in changes],
                **report,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0
  print(render(ctx, changes, report, since))
  return 0
