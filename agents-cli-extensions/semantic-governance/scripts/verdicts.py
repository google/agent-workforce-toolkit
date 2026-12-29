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

"""Read the SGP verdict log: the decisions the policy engine made.

Every evaluation writes one entry recording the verdict, the tool it applied
to, and the engine's rationale in plain English. The log shows whether a policy
allowed a request or never evaluated it.

Usage:
  agents-cli sgp verdicts list --project=PROJECT --region=REGION
  agents-cli sgp verdicts list --project=P --region=R --verdict=DENY
  agents-cli sgp verdicts list --project=P --region=R --since=2h --full
  agents-cli sgp verdicts list --project=P --region=R --with-policy-changes
  agents-cli sgp verdicts timeline --project=P --region=R --since=2d
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
from typing import Any

from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import logread
from sgplib import policy_changes
from sgplib import timeline
from sgplib import timespec

# The log id is `semantic-governance-policy`. Querying the shorter
# `semantic-governance` returns an empty list rather than an error, which
# looks exactly like "no traffic" -- so it is spelled out once, here.
LOG_ID = "semantic-governance-policy"

# Entries are sparse on a low-traffic project, and a short default window makes
# an idle-looking project indistinguishable from a misconfigured one. The window
# is deliberately wide and always printed.
_DEFAULT_SINCE = "7d"

# Commands that count verdicts read at most this many, newest first, and
# say so when they stop early.
MAX_VERDICTS_READ = 5000


class VerdictError(Exception):
  """A bad flag value, caught before any request is sent."""


@dataclasses.dataclass
class Evaluation:
  """One tool evaluation inside a verdict."""

  tool: str | None = None
  action: str | None = None
  verdict: str | None = None
  rationale: str | None = None


@dataclasses.dataclass
class Verdict:
  """One decision by the policy engine."""

  timestamp: str
  verdict: str
  evaluations: list[Evaluation] = dataclasses.field(default_factory=list)
  tokens: int | None = None
  token_breakdown: dict[str, Any] = dataclasses.field(default_factory=dict)
  # Present only while the engine is in dry run, so a DENY here did not block.
  enforcement_mode: str | None = None

  @property
  def was_enforced(self) -> bool:
    return self.enforcement_mode != "DRY_RUN"

  def as_dict(self) -> dict[str, Any]:
    return {
        "timestamp": self.timestamp,
        "verdict": self.verdict,
        "enforcementMode": self.enforcement_mode,
        "blocked": self.verdict == "DENY" and self.was_enforced,
        "tokenUsage": self.tokens,
        "tokenBreakdown": self.token_breakdown,
        "evaluations": [dataclasses.asdict(e) for e in self.evaluations],
    }


def parse_since(spec: str, now: datetime.datetime | None = None) -> str:
  """Wraps the shared parser so a bad value reads as a VerdictError.

  Args:
    spec: A duration like `90m`, `12h`, `7d`, or an RFC3339 timestamp.
    now: Reference time, for tests.

  Returns:
    An RFC3339 UTC timestamp.

  Raises:
    VerdictError: If the value cannot be read.
  """
  try:
    return timespec.parse_since(spec, now)[0]
  except ValueError as e:
    raise VerdictError(f"Cannot read --since: {e}") from e


def build_filter(project: str, since: str, verdict: str | None = None) -> str:
  """Builds the Cloud Logging filter for verdict entries.

  Args:
    project: Consumer project id.
    since: RFC3339 lower bound on timestamp.
    verdict: Optional ALLOW/DENY to filter server-side.

  Returns:
    The filter expression.
  """
  parts = [
      # No resource.type: entries moved from "global" to "generic_node" in
      # October 2026, and both kinds stay in the log until they expire.
      f'logName="projects/{project}/logs/{LOG_ID}"',
      f'timestamp>="{since}"',
      # The same log also holds policy rollout status entries, which have
      # no verdict field.
      "jsonPayload.verdict:*",
  ]
  if verdict:
    parts.append(f'jsonPayload.verdict="{verdict.upper()}"')
  return " AND ".join(parts)


def decode_entry(raw: dict[str, Any]) -> Verdict:
  """Decodes one Cloud Logging entry into a Verdict.

  Args:
    raw: One element of the `entries` array.

  Returns:
    The decoded verdict; missing fields become None rather than raising, since
    the payload shape is still changing.
  """
  payload = raw.get("jsonPayload") or {}
  evaluations = [
      Evaluation(
          tool=e.get("toolName"),
          action=e.get("actionName"),
          verdict=e.get("verdict"),
          rationale=e.get("rationale"),
      )
      for e in payload.get("evaluations") or []
      if isinstance(e, dict)
  ]
  return Verdict(
      timestamp=payload.get("timestamp") or raw.get("timestamp") or "",
      verdict=payload.get("verdict") or "(unknown)",
      evaluations=evaluations,
      tokens=payload.get("token_usage"),
      token_breakdown=payload.get("token_usage_breakdown") or {},
      enforcement_mode=payload.get("sgpEnforcementMode"),
  )


def fetch(
    ctx: ctx_mod.Context,
    log_filter: str,
    limit: int,
    tool: str | None = None,
    contains: str | None = None,
) -> tuple[list[Verdict], str | None]:
  """Reads verdict entries, newest first.

  Paginates through Cloud Logging entries until `limit` matching verdicts are
  accumulated or the log is exhausted.

  Args:
    ctx: The run context.
    log_filter: A Cloud Logging filter expression.
    limit: Maximum entries to return.
    tool: Optional tool filter applied per page to stop early once limit met.
    contains: Optional rationale substring filter applied per page.

  Returns:
    The decoded verdicts, and an error note when the read failed.
  """
  results: list[Verdict] = []
  page_size = max(limit * 2, 50)
  try:
    for page in logread.pages(
        ctx, log_filter, page_size, "Could not read the verdict log"
    ):
      results.extend(
          apply_client_filters([decode_entry(e) for e in page], tool, contains)
      )
      if len(results) >= limit:
        return results[:limit], None
  except logread.LogReadError as e:
    return [], str(e)
  return results, None


def apply_client_filters(
    verdicts: list[Verdict], tool: str | None, contains: str | None
) -> list[Verdict]:
  """Filters on fields Cloud Logging cannot index for us.

  Args:
    verdicts: Decoded verdicts.
    tool: Keep only verdicts touching this tool name.
    contains: Keep only verdicts whose rationale contains this text.

  Returns:
    The surviving verdicts.
  """
  out = []
  for verdict in verdicts:
    if tool and not any(
        (e.tool or e.action) == tool for e in verdict.evaluations
    ):
      continue
    if contains:
      needle = contains.lower()
      if not any(
          needle in (e.rationale or "").lower() for e in verdict.evaluations
      ):
        continue
    out.append(verdict)
  return out


def _render_verdict(verdict: Verdict, full: bool) -> list[str]:
  suffix = "" if verdict.was_enforced else "   (DRY_RUN -- did not block)"
  out = [f"{verdict.timestamp}  {verdict.verdict}{suffix}"]
  for evaluation in verdict.evaluations:
    tool = evaluation.tool or evaluation.action or "(no tool)"
    out.append(f"  {tool}: {evaluation.rationale or '(no rationale)'}")
  if full and verdict.tokens is not None:
    breakdown = ", ".join(
        f"{k}={v}" for k, v in sorted(verdict.token_breakdown.items())
    )
    out.append(f"  tokens: {verdict.tokens} ({breakdown})")
  return out + [""]


def _newest_first(
    verdicts: list[Verdict], changes: list[policy_changes.PolicyChange]
) -> list[Verdict | policy_changes.PolicyChange]:
  """Merges verdicts and policy changes into one list, newest first."""
  items: list[Verdict | policy_changes.PolicyChange] = [*verdicts, *changes]
  return sorted(
      items, key=lambda i: timespec.sort_key(i.timestamp), reverse=True
  )


def _summary(verdicts: list[Verdict], limit: int | None) -> str:
  counts: dict[str, int] = {}
  for v in verdicts:
    counts[v.verdict] = counts.get(v.verdict, 0) + 1
  counts_summary = ", ".join(
      f"{c} {k}" for k, c in sorted(counts.items(), key=lambda x: (-x[1], x[0]))
  )
  capped = " (capped by --limit; older ones may exist)"
  return (
      f"Showing {len(verdicts)} verdict(s)"
      f"{capped if limit is not None and len(verdicts) >= limit else ''}:"
      f" {counts_summary}."
  )


def render(
    ctx: ctx_mod.Context,
    verdicts: list[Verdict],
    since: str,
    note: str | None = None,
    full: bool = False,
    limit: int | None = None,
    changes: list[policy_changes.PolicyChange] | None = None,
) -> str:
  """Renders verdicts as blocks, since a rationale is a sentence.

  Args:
    ctx: The run context, for the header.
    verdicts: The verdicts to show.
    since: The lower time bound actually used, always shown.
    note: An error note to print instead, if the read failed.
    full: Whether to include token usage.
    limit: The --limit used, to say when it may have hidden older verdicts.
    changes: Policy changes to interleave, or None if they were not asked for.

  Returns:
    The report as a string.
  """
  out = [
      f"Project: {ctx.project}    Scope: global (verdicts are not regional)",
      f"Window: since {since}",
      "",
  ]
  if note:
    out.append(note)
    return "\n".join(out)
  if not verdicts:
    out.append(
        "No verdicts in this window, so SGP evaluated no requests in that"
        " time. This does not mean requests were allowed. On a project with"
        " little traffic, try a longer --since."
    )
    return "\n".join(out)

  for item in _newest_first(verdicts, changes or []):
    if isinstance(item, Verdict):
      out.extend(_render_verdict(item, full))
    else:
      out.extend(policy_changes.render_change(item) + [""])
  out.append(_summary(verdicts, limit))
  if changes is not None:
    failed = sum(1 for c in changes if c.failed)
    out.append(
        f"Interleaved {len(changes) - failed} policy change(s) and {failed}"
        f" failed call(s) in {ctx.region}, made between the oldest and newest"
        " verdict shown."
    )
  return "\n".join(out).rstrip()


def changes_between(
    ctx: ctx_mod.Context, verdicts: list[Verdict]
) -> tuple[list[policy_changes.PolicyChange], str | None]:
  """Reads the policy changes made between the oldest and newest verdict."""
  if not verdicts:
    return [], None
  times = sorted(verdicts, key=lambda v: timespec.sort_key(v.timestamp))
  changes, _, err = policy_changes.read_changes(
      ctx, times[0].timestamp, until=times[-1].timestamp
  )
  policy_changes.resolve_names(ctx, changes)
  return changes, err


def run_list(args: argparse.Namespace) -> int:
  """Prints recent verdicts."""
  try:
    since = parse_since(args.since)
  except VerdictError as e:
    return ctx_mod.print_error(bool(getattr(args, "as_json", False)), str(e))
  ctx = ctx_mod.context_from_args(args)

  verdicts, note = fetch(
      ctx,
      build_filter(ctx.project, since, args.verdict),
      args.limit,
      tool=args.tool,
      contains=args.contains,
  )

  changes = None
  if not note and args.with_policy_changes:
    changes, note = changes_between(ctx, verdicts)
  if note:
    return ctx_mod.print_error(ctx.as_json, note)

  if ctx.as_json:
    report: dict[str, Any] = {
        "project": ctx.project,
        "region": ctx.region,
        "since": since,
        "verdicts": [v.as_dict() for v in verdicts],
    }
    if changes is not None:
      report["policyChanges"] = [c.as_dict() for c in changes]
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0
  print(
      render(
          ctx,
          verdicts,
          since,
          full=args.full,
          limit=args.limit,
          changes=changes,
      )
  )
  return 0


def _timeline_header(
    ctx: ctx_mod.Context,
    start: str,
    report: dict[str, Any],
    failed: int,
    counts: dict[str, int],
) -> list[str]:
  """Says what was read, so the reader can judge what the periods cover."""
  # A verdict can hold several tool evaluations, so the two totals differ.
  out = [
      f"Project: {ctx.project}    Region: {ctx.region}",
      f"Window: since {start}",
      (
          f"Verdicts read: {report['read']}, oldest"
          f" {timespec.to_seconds(report['oldest_read'])}."
      ),
      f"Tool evaluations: {timeline.format_counts(counts) or 'none'}.",
  ]
  note = logread.read_limit_note(report, "verdicts")
  if note:
    out.append(f"{note} The window starts at the oldest verdict read.")
  out.append(
      f"Verdicts are project-wide; policy changes are those in {ctx.region}."
      " Each period starts at a policy change. Counts are per tool"
      " evaluation."
  )
  if failed:
    out.append(
        f"{failed} failed policy call(s) changed nothing and are not shown;"
        " see `policy history`."
    )
  return out + [""]


def _timeline_inputs(
    ctx: ctx_mod.Context, since: str, tool: str | None
) -> tuple[dict[str, Any], str | None]:
  """Reads verdicts, policy changes and agent names for the timeline."""
  entries, err = logread.read_log(
      ctx, build_filter(ctx.project, since), MAX_VERDICTS_READ
  )
  if err:
    return {}, err
  report = logread.read_limit_report(entries, MAX_VERDICTS_READ)
  start = report["oldest_read"] if report["read_limit_reached"] else since
  changes, _, err = policy_changes.read_changes(ctx, start)
  if err:
    return {}, err
  good = policy_changes.successful(changes)
  policy_changes.resolve_names(ctx, good)
  names = disc.display_names_by_basename(
      disc.list_reasoning_engines(ctx).items or []
  )
  verdicts = []
  for entry in entries:
    identity = (entry.get("jsonPayload") or {}).get("agentIdentity") or ""
    verdict = decode_entry(entry)
    if apply_client_filters([verdict], tool, None):
      verdicts.append((disc.agent_name(identity, names), identity, verdict))
  return {
      "start": start,
      "report": report,
      "changes": good,
      "failed": len(changes) - len(good),
      "verdicts": verdicts,
  }, None


def run_timeline(args: argparse.Namespace) -> int:
  """Prints verdict counts per period between policy changes."""
  ctx = ctx_mod.context_from_args(args)
  try:
    since = parse_since(args.since)
  except VerdictError as e:
    return ctx_mod.print_error(ctx.as_json, str(e))
  data, err = _timeline_inputs(ctx, since, args.tool)
  if err:
    return ctx_mod.print_error(ctx.as_json, err)
  end = datetime.datetime.now(datetime.timezone.utc).strftime(
      "%Y-%m-%dT%H:%M:%SZ"
  )
  periods = timeline.build_periods(
      data["verdicts"], data["changes"], data["start"], end, args.tool
  )
  if ctx.as_json:
    report = {
        "project": ctx.project,
        "region": ctx.region,
        "since": data["start"],
        "until": end,
        "verdictsRead": data["report"],
        "failedPolicyCalls": data["failed"],
        "evaluationTotals": timeline.totals(periods),
        "periods": [p.as_dict() for p in periods],
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0
  header = _timeline_header(
      ctx,
      data["start"],
      data["report"],
      data["failed"],
      timeline.totals(periods),
  )
  print("\n".join(header + timeline.render(periods)).rstrip())
  return 0


def _add_timeline_args(parser: argparse.ArgumentParser) -> None:
  """Adds the flags for `verdicts timeline`."""
  _add_since_arg(parser)
  parser.add_argument("--tool", help="Only evaluations of this tool name.")
  ctx_mod.add_common_args(parser)


def _add_since_arg(parser: argparse.ArgumentParser) -> None:
  parser.add_argument(
      "--since",
      default=_DEFAULT_SINCE,
      help=(
          "How far back to look: 30m, 12h, 7d, or RFC3339. Default"
          f" {_DEFAULT_SINCE}."
      ),
  )


def _add_list_args(parser: argparse.ArgumentParser) -> None:
  """Adds the flags for `verdicts list`."""
  parser.add_argument(
      "--verdict",
      choices=["ALLOW", "DENY", "allow", "deny"],
      help="Only this verdict.",
  )
  _add_since_arg(parser)
  parser.add_argument(
      "--limit", type=int, default=20, help="Maximum verdicts to show."
  )
  parser.add_argument("--tool", help="Only verdicts touching this tool name.")
  parser.add_argument(
      "--contains",
      help=(
          "Only verdicts whose rationale contains this text. This is the"
          " closest thing to filtering by policy: the log records no policy"
          " id, only the engine's prose."
      ),
  )
  parser.add_argument(
      "--full", action="store_true", help="Include token usage."
  )
  parser.add_argument(
      "--with-policy-changes",
      action="store_true",
      help=(
          "Interleave the policy changes in --region made between the oldest"
          " and newest verdict shown, from the Admin Activity audit log."
      ),
  )
  ctx_mod.add_common_args(parser)


def register(subparsers: argparse._SubParsersAction) -> None:
  """Registers the `verdicts` namespace on the root parser."""
  parser = subparsers.add_parser(
      "verdicts",
      help="Read the decisions the policy engine made.",
      description=__doc__,
      formatter_class=argparse.RawDescriptionHelpFormatter,
  )
  commands = parser.add_subparsers(
      dest="verdicts_command", required=True, metavar="<command>"
  )
  list_parser = commands.add_parser(
      "list", help="Recent verdicts, newest first."
  )
  _add_list_args(list_parser)
  list_parser.set_defaults(func=run_list)
  timeline_parser = commands.add_parser(
      "timeline",
      help="Verdict counts per agent and tool between policy changes.",
  )
  _add_timeline_args(timeline_parser)
  timeline_parser.set_defaults(func=run_timeline)
