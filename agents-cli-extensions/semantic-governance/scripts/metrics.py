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

"""Aggregate SGP activity from Cloud Monitoring: volume, tokens and latency.

It shows how much traffic SGP saw, what fraction it evaluated, how the
verdicts split, how many tokens it consumed, and its latency.

Inspected and evaluated requests are reported separately because they count
different things. Agent Gateway hands the SGP Engine every model-to-agent
response it intercepts -- those are *inspected* requests. The engine only calls
the judge when a response contains tool calls; a purely generative reply is
passed through unevaluated. So `evaluated / inspected` is the tool-call rate,
and token consumption scales with tool-calling turns rather than with traffic.
Per-policy dry-run evaluations (`policy_dry_run=true`) are reported separately
from enforcing evaluations so observe-only policies do not skew tool-call or
deny rates.

`create-dashboard` creates a Cloud Monitoring dashboard of these metrics for
one region, with the fixed id sgp-quickstart-REGION. If that dashboard already
exists, it changes nothing. `delete-dashboard` deletes that dashboard, but
only if it carries the label managed-by=agents-cli-sgp. `get-dashboard`
reports whether the dashboard exists, who created it, and its version.

Usage:
  agents-cli sgp metrics get-summary --project=PROJECT --region=REGION
  agents-cli sgp metrics get-summary --project=P --region=R --since=24h
  agents-cli sgp metrics get-dashboard --project=P --region=R
  agents-cli sgp metrics create-dashboard --project=P --region=R
                                          [--display-name=NAME] [--plan]
  agents-cli sgp metrics delete-dashboard --project=P --region=R [--yes]
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
from typing import Any
import urllib.parse

from sgplib import context as ctx_mod
from sgplib import dashboard
from sgplib import discovery as disc
from sgplib import plan as plan_mod
from sgplib import timespec

_MONITORING = "https://monitoring.googleapis.com/v3"
_PREFIX = "aiplatform.googleapis.com/semantic_governance"

# Sparse traffic makes a narrow window indistinguishable from a broken setup,
# so the default is wide and the window is always printed.
_DEFAULT_SINCE = "7d"


def build_url(
    project: str,
    metric: str,
    start: str,
    end: str,
    group_by: list[str],
    aligner: str,
    reducer: str | None,
    region: str | None = None,
) -> str:
  """Builds a Monitoring v3 timeSeries.list URL.

  The alignment period is the whole window, so each series collapses to a
  single point: these are DELTA metrics and the question is always "how many
  in total", never a shape over time.

  Args:
    project: Consumer project id.
    metric: Short metric name under the semantic_governance prefix.
    start: RFC3339 window start.
    end: RFC3339 window end.
    group_by: Label fields to group by.
    aligner: perSeriesAligner -- ALIGN_SUM for counts, ALIGN_DELTA for
      distributions.
    reducer: crossSeriesReducer, or None to leave series unmerged. Distributions
      must not be cross-reduced; doing so returns no data.
    region: Consumer region, e.g. us-central1.

  Returns:
    The full request URL.
  """
  span = datetime.datetime.fromisoformat(end) - datetime.datetime.fromisoformat(
      start
  )
  filter_expr = f'metric.type="{_PREFIX}/{metric}"'
  if region:
    filter_expr += f' AND resource.labels.location="{region}"'
  params = [
      ("filter", filter_expr),
      ("interval.startTime", start),
      ("interval.endTime", end),
      ("aggregation.alignmentPeriod", f"{max(int(span.total_seconds()), 60)}s"),
      ("aggregation.perSeriesAligner", aligner),
  ]
  if reducer:
    params.append(("aggregation.crossSeriesReducer", reducer))
  params += [("aggregation.groupByFields", g) for g in group_by]
  query = urllib.parse.urlencode(params)
  return f"{_MONITORING}/projects/{project}/timeSeries?{query}"


def sum_counts(series: list[dict[str, Any]], label: str) -> dict[str, int]:
  """Totals an INT64 metric per value of one label.

  Args:
    series: The `timeSeries` array.
    label: The metric label to key on.

  Returns:
    Label value -> total; an absent label becomes the key "(none)".
  """
  out: dict[str, int] = {}
  for entry in series:
    key = (entry.get("metric", {}).get("labels") or {}).get(label) or "(none)"
    total = sum(
        int(p.get("value", {}).get("int64Value", 0))
        for p in entry.get("points") or []
    )
    out[key] = out.get(key, 0) + total
  return out


def _is_dry_run(labels: dict[str, Any]) -> bool:
  """Returns whether a series represents a per-policy dry-run evaluation."""
  raw = labels.get("policy_dry_run")
  if isinstance(raw, bool):
    return raw
  return str(raw).lower() == "true"


def split_evaluation_counts(
    series: list[dict[str, Any]],
) -> tuple[dict[str, int], dict[str, int]]:
  """Splits `evaluation_count` totals into enforcing and per-policy dry-run.

  Series without `policy_dry_run` (written before the label was introduced) are
  counted as enforcing so historical windows stay complete.

  Args:
    series: The `timeSeries` array for `evaluation_count`.

  Returns:
    (enforcing, dry_run) maps of `final_verdict` -> non-zero total.
  """
  enforcing: dict[str, int] = {}
  dry_run: dict[str, int] = {}
  for entry in series:
    labels = entry.get("metric", {}).get("labels") or {}
    verdict = labels.get("final_verdict") or "(none)"
    total = sum(
        int(p.get("value", {}).get("int64Value", 0))
        for p in entry.get("points") or []
    )
    if not total:
      continue
    target = dry_run if _is_dry_run(labels) else enforcing
    target[verdict] = target.get(verdict, 0) + total
  return enforcing, dry_run


def bucket_bounds(options: dict[str, Any]) -> list[float]:
  """Returns the upper bounds of a distribution's finite buckets.

  Cloud Monitoring expresses bucket layout three ways; all three reduce to an
  ordered list of upper bounds, with an implicit underflow bucket below the
  first and an overflow bucket above the last.

  Args:
    options: The `bucketOptions` object.

  Returns:
    Upper bounds in order, empty if the layout is unrecognised.
  """
  if "explicitBuckets" in options:
    return [float(b) for b in options["explicitBuckets"].get("bounds") or []]
  if "linearBuckets" in options:
    spec = options["linearBuckets"]
    n = int(spec.get("numFiniteBuckets", 0))
    offset = float(spec.get("offset", 0))
    width = float(spec.get("width", 0))
    return [offset + width * i for i in range(n + 1)]
  if "exponentialBuckets" in options:
    spec = options["exponentialBuckets"]
    n = int(spec.get("numFiniteBuckets", 0))
    scale = float(spec.get("scale", 0))
    growth = float(spec.get("growthFactor", 0))
    return [scale * (growth**i) for i in range(n + 1)]
  return []


def merge_histogram(
    series: list[dict[str, Any]],
) -> tuple[list[float], list[int]]:
  """Sums bucket counts across every point and series.

  Args:
    series: The `timeSeries` array for a DISTRIBUTION metric.

  Returns:
    (bounds, counts) where counts has one more element than bounds.
  """
  bounds: list[float] = []
  counts: list[int] = []
  for entry in series:
    for point in entry.get("points") or []:
      dist = point.get("value", {}).get("distributionValue") or {}
      these = bucket_bounds(dist.get("bucketOptions") or {})
      if not these:
        continue
      if not bounds:
        bounds = these
        counts = [0] * (len(bounds) + 1)
      elif these != bounds:
        # Layouts differ between points; a merged histogram would be wrong.
        continue
      for i, raw in enumerate(dist.get("bucketCounts") or []):
        if i < len(counts):
          counts[i] += int(raw or 0)
  return bounds, counts


def percentile(
    bounds: list[float], counts: list[int], pct: float
) -> float | None:
  """Estimates a percentile from a bucketed histogram.

  Interpolates linearly inside the bucket that contains the target rank. The
  result is an estimate bounded by the bucket width, not an exact value -- with
  a ladder as coarse as 250/500/750 that matters, so treat it as indicative.

  Args:
    bounds: Upper bounds of the finite buckets.
    counts: Per-bucket counts, one longer than bounds.
    pct: The percentile, 0-100.

  Returns:
    The estimate, or None when the histogram is empty.
  """
  total = sum(counts)
  if not total or not bounds:
    return None
  target = total * pct / 100.0
  seen = 0
  for i, count in enumerate(counts):
    if not count:
      continue
    if seen + count >= target:
      lower = bounds[i - 1] if i > 0 else 0.0
      upper = bounds[i] if i < len(bounds) else lower
      if upper <= lower:
        return lower
      within = (target - seen) / count
      return lower + (upper - lower) * within
    seen += count
  return bounds[-1]


def mean_distribution(series: list[dict[str, Any]]) -> tuple[float, int]:
  """Combines distribution points into a count-weighted mean.

  Args:
    series: The `timeSeries` array for a DISTRIBUTION metric.

  Returns:
    (mean, count); mean is 0.0 when there are no observations.
  """
  total = 0.0
  count = 0
  for entry in series:
    for point in entry.get("points") or []:
      dist = point.get("value", {}).get("distributionValue") or {}
      n = int(dist.get("count", 0) or 0)
      if n:
        total += float(dist.get("mean", 0) or 0) * n
        count += n
  return (total / count if count else 0.0), count


@dataclasses.dataclass
class Summary:
  """Everything the summary reports, already aggregated."""

  inspected: int = 0
  verdicts: dict[str, int] = dataclasses.field(default_factory=dict)
  dry_run_verdicts: dict[str, int] = dataclasses.field(default_factory=dict)
  tokens: dict[str, int] = dataclasses.field(default_factory=dict)
  # Latency in seconds. Percentiles are estimated from the histogram buckets,
  # so they can be no finer than the bucket layout the producer sends.
  eval_latency: dict[str, float] = dataclasses.field(default_factory=dict)
  request_latency: dict[str, float] = dataclasses.field(default_factory=dict)
  notes: list[str] = dataclasses.field(default_factory=list)

  @property
  def evaluated(self) -> int:
    return sum(self.verdicts.values())

  @property
  def dry_run_evaluated(self) -> int:
    return sum(self.dry_run_verdicts.values())

  @property
  def tool_call_rate(self) -> float | None:
    """Evaluated over inspected: the share of turns that called a tool."""
    if not self.inspected:
      return None
    return self.evaluated / self.inspected

  @property
  def deny_rate(self) -> float | None:
    if not self.evaluated:
      return None
    return self.verdicts.get("DENY", 0) / self.evaluated

  @property
  def total_tokens(self) -> int:
    return sum(self.tokens.values())

  @property
  def tokens_per_evaluation(self) -> float | None:
    if not self.evaluated:
      return None
    return self.total_tokens / self.evaluated

  def as_dict(self) -> dict[str, Any]:
    return {
        "inspectedRequests": self.inspected,
        "evaluations": self.evaluated,
        "verdicts": self.verdicts,
        "dryRunEvaluations": self.dry_run_evaluated,
        "dryRunVerdicts": self.dry_run_verdicts,
        "toolCallRate": self.tool_call_rate,
        "denyRate": self.deny_rate,
        "tokens": self.tokens,
        "totalTokens": self.total_tokens,
        "tokensPerEvaluation": self.tokens_per_evaluation,
        "evaluationLatency": self.eval_latency,
        "requestLatency": self.request_latency,
        "notes": self.notes,
    }


def collect(
    ctx: ctx_mod.Context, start: str, end: str
) -> tuple[Summary, str | None]:
  """Queries all five SGP metrics and aggregates them.

  A metric that returns nothing is recorded as a note rather than as zero:
  "never reported" and "reported zero" are different states and conflating
  them is how a broken pipeline gets read as an idle project.

  Args:
    ctx: The run context.
    start: RFC3339 window start.
    end: RFC3339 window end.

  Returns:
    A tuple of (aggregated summary, error string or None).
  """
  summary = Summary()

  def series(metric, group_by, aligner, reducer):
    url = build_url(
        ctx.project,
        metric,
        start,
        end,
        group_by,
        aligner,
        reducer,
        region=ctx.region,
    )
    listing = disc.list_pages(
        ctx, url, "timeSeries", f"time series of metric {metric}", True
    )
    return listing.items, listing.note

  evaluations, err = series(
      "evaluation_count",
      ["metric.label.final_verdict", "metric.label.policy_dry_run"],
      "ALIGN_SUM",
      "REDUCE_SUM",
  )
  if err:
    return summary, err
  if evaluations is not None:
    summary.verdicts, summary.dry_run_verdicts = split_evaluation_counts(
        evaluations
    )
    if not evaluations:
      summary.notes.append("evaluation_count: no data in this window")

  requests, err = series("request_count", [], "ALIGN_SUM", "REDUCE_SUM")
  if err:
    return summary, err
  if requests is not None:
    summary.inspected = sum(sum_counts(requests, "status").values())
    if not requests:
      summary.notes.append("request_count: no data in this window")

  tokens, err = series(
      "evaluation_token_count",
      ["metric.label.category"],
      "ALIGN_SUM",
      "REDUCE_SUM",
  )
  if err:
    return summary, err
  if tokens is not None:
    summary.tokens = {
        k: v for k, v in sum_counts(tokens, "category").items() if v
    }

  # Distributions must not be cross-reduced, so no reducer here.
  for metric, target in (
      ("evaluation_latencies", "eval_latency"),
      ("request_latencies", "request_latency"),
  ):
    data, err = series(metric, [], "ALIGN_DELTA", None)
    if err:
      return summary, err
    if not data:
      continue
    mean, count = mean_distribution(data)
    bounds, counts = merge_histogram(data)
    stats = {"mean": mean, "count": count}
    for pct in (50, 95, 99):
      value = percentile(bounds, counts, pct)
      if value is not None:
        stats[f"p{pct}"] = value
    setattr(summary, target, stats)
  return summary, None


def render(ctx: ctx_mod.Context, summary: Summary, since: str) -> str:
  """Renders the summary, stating the window and the inspected/evaluated gap.

  Args:
    ctx: The run context, for the header.
    summary: The aggregated metrics.
    since: The window start actually used.

  Returns:
    The report as a string.
  """
  out = [
      f"Project: {ctx.project}    Region: {ctx.region}",
      f"Window: since {since}",
      "",
  ]
  if (
      not summary.inspected
      and not summary.evaluated
      and not summary.dry_run_evaluated
  ):
    out.append(
        "No SGP activity in this window: no requests reached the SGP Engine."
        " This does not mean requests were allowed. On a project with little"
        " traffic, try a longer --since."
    )
    out += [f"  {n}" for n in summary.notes]
    return "\n".join(out)

  rate = summary.tool_call_rate
  out.append(f"Inspected:  {summary.inspected} request(s) handed to the engine")
  share = f"  ({rate:.0%} of inspected)" if rate is not None else ""
  out.append(f"Evaluated:  {summary.evaluated}{share}")
  for verdict in sorted(summary.verdicts):
    out.append(f"    {verdict:<8}{summary.verdicts[verdict]}")
  if rate is not None and summary.inspected > summary.evaluated:
    skipped = summary.inspected - summary.evaluated
    if summary.dry_run_evaluated:
      out.append(
          f"    {skipped} inspected request(s) had no enforcing evaluation (no"
          " tool call, or observe-only dry-run policies only)."
      )
    else:
      out.append(
          f"    {skipped} inspected request(s) contained no tool call, so the"
          " judge was never invoked."
      )
  deny = summary.deny_rate
  if deny is not None:
    out.append(f"    deny rate {deny:.0%}")
  if summary.dry_run_evaluated:
    dry_parts = ", ".join(
        f"{k} {v}" for k, v in sorted(summary.dry_run_verdicts.items())
    )
    out.append(
        f"Dry-run:    {summary.dry_run_evaluated} observe-only evaluation(s)"
        f" ({dry_parts}); excluded from rates above"
    )

  if summary.tokens:
    out.append("")
    parts = ", ".join(f"{k} {v:,}" for k, v in sorted(summary.tokens.items()))
    out.append(f"Tokens:     {summary.total_tokens:,} ({parts})")
    per = summary.tokens_per_evaluation
    if per:
      if summary.dry_run_evaluated:
        out.append(
            f"            ~{per:,.0f} per enforcing evaluation (token totals"
            " include per-policy dry-run evaluations)"
        )
      else:
        out.append(
            f"            ~{per:,.0f} per evaluation -- consumption tracks"
            " tool-calling turns, not traffic"
        )
    elif summary.dry_run_evaluated:
      out.append(
          "            token totals include per-policy dry-run evaluations"
      )

  if summary.eval_latency or summary.request_latency:
    out.append("")
    out.append("Latency (seconds)")
    for label, stats in (
        ("evaluation", summary.eval_latency),
        ("request", summary.request_latency),
    ):
      if not stats:
        continue
      pcts = " ".join(
          f"p{p}={stats[f'p{p}']:.2f}" for p in (50, 95, 99) if f"p{p}" in stats
      )
      out.append(
          f"  {label:<11} n={stats['count']:<5} mean={stats['mean']:.2f}"
          f"  {pcts}"
      )
  if summary.notes:
    out.append("")
    for note in summary.notes:
      out.append(f"note: {note}")
  return "\n".join(out)


def run_summary(args: argparse.Namespace) -> int:
  """Prints the aggregate summary."""
  try:
    since, _ = timespec.parse_since(args.since)
  except ValueError as e:
    return ctx_mod.print_error(
        bool(getattr(args, "as_json", False)), f"--since: {e}"
    )
  ctx = ctx_mod.context_from_args(args)
  end = datetime.datetime.now(datetime.timezone.utc).strftime(
      "%Y-%m-%dT%H:%M:%SZ"
  )
  summary, err = collect(ctx, since, end)
  if err:
    return ctx_mod.print_error(ctx.as_json, err)

  if ctx.as_json:
    payload = summary.as_dict()
    payload.update(
        {"project": ctx.project, "region": ctx.region, "since": since}
    )
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0
  print(render(ctx, summary, since))
  return 0


def _dashboard_payload(
    ctx: ctx_mod.Context, display_name: str
) -> dict[str, Any]:
  return {
      "project": ctx.project,
      "region": ctx.region,
      "dashboardId": dashboard.dashboard_id(ctx.region),
      "displayName": display_name,
      "url": dashboard.console_url(ctx.project, ctx.region),
  }


# Who `createdBy` names when the dashboard carries this extension's label.
_CREATOR = "agents-cli sgp"


def _found_payload(
    ctx: ctx_mod.Context, found: dict[str, Any]
) -> dict[str, Any]:
  managed = dashboard.is_managed(found)
  return {
      **_dashboard_payload(ctx, found.get("displayName", "")),
      "createdBy": _CREATOR if managed else None,
      "version": dashboard.version_of(found) if managed else None,
      "currentVersion": dashboard.VERSION,
  }


def _render_found(ctx: ctx_mod.Context, payload: dict[str, Any]) -> None:
  """Prints the dashboard get-dashboard found, and how to update it."""
  rows = [
      f"  Project      : {payload['project']}",
      f"  Region       : {payload['region']}",
      f"  Dashboard    : {payload['dashboardId']}",
      f"  Display name : {payload['displayName']}",
  ]
  version = payload["version"]
  managed = payload["createdBy"] is not None
  outdated = managed and version != dashboard.VERSION
  if not managed:
    rows.append("  Created by   : not this extension")
  else:
    rows.append(f"  Created by   : {_CREATOR}")
    if outdated:
      rows.append(
          f"  Version      : {version or 'none'} (older; current is"
          f" {dashboard.VERSION})"
      )
    else:
      rows.append(f"  Version      : {version} (current)")
  plan_mod.print_framed("SGP Metrics Dashboard", [rows])
  print(f"\nConsole: {payload['url']}")
  if not managed:
    print(
        f"It lacks the label {dashboard.MANAGED_BY_LABEL}="
        f"{dashboard.MANAGED_BY_VALUE}, so delete-dashboard leaves it alone."
    )
  elif outdated:
    print(
        "To update it, run:"
        f" {dashboard.command(ctx.project, ctx.region, 'delete')}, then:"
        f" {dashboard.command(ctx.project, ctx.region, 'create')}"
    )


def _report_not_found(ctx: ctx_mod.Context) -> int:
  """Prints that the region has no dashboard, and how to create one."""
  create = dashboard.command(ctx.project, ctx.region, "create")
  dashboard_id = dashboard.dashboard_id(ctx.region)
  if ctx.as_json:
    ctx_mod.print_status(
        "NOT_FOUND",
        project=ctx.project,
        region=ctx.region,
        dashboardId=dashboard_id,
        createCommand=create,
    )
    return 0
  print(
      f"No SGP metrics dashboard ({dashboard_id}) in"
      f" {ctx.project} / {ctx.region}."
  )
  print(f"To create one, run: {create}")
  return 0


def run_get_dashboard(args: argparse.Namespace) -> int:
  """Reports the region's dashboard: whether it exists, and its version."""
  ctx = ctx_mod.context_from_args(args)
  lookup = dashboard.get(ctx.client, ctx.project, ctx.region)
  if lookup.error:
    return ctx_mod.print_error(ctx.as_json, lookup.error)
  if lookup.dashboard is None:
    return _report_not_found(ctx)
  payload = _found_payload(ctx, lookup.dashboard)
  if ctx.as_json:
    ctx_mod.print_status("FOUND", **payload)
  else:
    _render_found(ctx, payload)
  return 0


def _create_status(
    ctx: ctx_mod.Context, body: dict[str, Any], plan: bool
) -> tuple[str, str]:
  """Creates the dashboard unless it exists or this is a plan.

  Args:
    ctx: The run context.
    body: The dashboard to create.
    plan: Whether to stop before creating it.

  Returns:
    (status, display name): status is EXISTS, PLAN, or CREATED; the display
    name is the existing dashboard's when it exists.

  Raises:
    dashboard.DashboardError: The read or the create failed.
  """
  lookup = dashboard.get(ctx.client, ctx.project, ctx.region)
  if lookup.error:
    raise dashboard.DashboardError(lookup.error)
  if lookup.dashboard is not None:
    return "EXISTS", lookup.dashboard.get("displayName", "")
  if plan:
    return "PLAN", body["displayName"]
  if not dashboard.create(ctx.client, ctx.project, body):
    return "EXISTS", body["displayName"]
  return "CREATED", body["displayName"]


_CREATE_TITLES = {
    "CREATED": "SGP Metrics Dashboard Created",
    "EXISTS": "SGP Metrics Dashboard Already Exists",
}


def _render_create_result(status: str, payload: dict[str, Any]) -> None:
  """Prints what create-dashboard did, framed like the setup summary."""
  rows = [
      f"  Project      : {payload['project']}",
      f"  Region       : {payload['region']}",
      f"  Dashboard    : {payload['dashboardId']}",
      f"  Display name : {payload['displayName']}",
  ]
  if status == "CREATED":
    rows.append(f"  Panels       : {payload['panels']}")
  plan_mod.print_framed(_CREATE_TITLES[status], [rows])
  print(f"\nConsole: {payload['url']}")
  if status == "CREATED":
    print(
        "The panels show SGP metrics for the time range you select; data from"
        " new traffic can take a few minutes to appear."
    )
  else:
    print("Nothing was changed.")


_PLAN_ACTIONS = {"PLAN": "CREATE (none exists)", "EXISTS": "EXISTS (no change)"}


def _dashboard_plan(
    ctx: ctx_mod.Context, body: dict[str, Any], status: str, display_name: str
) -> dict[str, Any]:
  """Returns what create-dashboard would do, without the side effects."""
  dashboard_id = dashboard.dashboard_id(ctx.region)
  plan: dict[str, Any] = {
      "project": ctx.project,
      "region": ctx.region,
      "resources": [{
          "resource": "Metrics Dashboard",
          "name": dashboard_id,
          "action": _PLAN_ACTIONS[status],
      }],
      "displayName": display_name,
  }
  if status == "EXISTS":
    # Only an existing dashboard has a console page to link to.
    plan["url"] = dashboard.console_url(ctx.project, ctx.region)
  else:
    plan["labels"] = body["labels"]
    plan["panels"] = [
        {"title": title, "chartType": chart_type}
        for title, chart_type in dashboard.panels(body)
    ]
    plan["requiredRole"] = dashboard.EDITOR_ROLE
  return plan


def _render_dashboard_plan(plan: dict[str, Any]) -> None:
  """Prints the create-dashboard plan below the shared plan header."""
  title = "SGP Metrics Dashboard Execution Plan"
  details = [f"  Display name : {plan['displayName']}"]
  if "url" in plan:
    plan_mod.print_plan(title, plan, details)
    # The link stays outside the frame; it is long and the frame would
    # stretch to fit it.
    print(f"\nConsole: {plan['url']}")
    print("Nothing was changed, and a real run would change nothing.")
    return
  labels = ", ".join(f"{k}={v}" for k, v in sorted(plan["labels"].items()))
  details.append(f"  Labels       : {labels}")
  details.append(f"  Panels ({len(plan['panels'])})  :")
  title_width = max(len(panel["title"]) for panel in plan["panels"])
  details.extend(
      f"    - {panel['title']:<{title_width}}  [{panel['chartType']}]"
      for panel in plan["panels"]
  )
  details.append(f"  Needs        : {plan['requiredRole']}")
  plan_mod.print_plan(title, plan, details)
  print("\nNothing was changed. Run without --plan to create it.")


def run_create_dashboard(args: argparse.Namespace) -> int:
  """Creates the region's quickstart dashboard if it doesn't exist."""
  ctx = ctx_mod.context_from_args(args)
  body = dashboard.build(ctx.project, ctx.region, args.display_name)
  try:
    status, display_name = _create_status(ctx, body, args.plan)
  except dashboard.DashboardError as e:
    return ctx_mod.print_error(ctx.as_json, str(e))
  if args.plan:
    plan = _dashboard_plan(ctx, body, status, display_name)
    if ctx.as_json:
      ctx_mod.print_status(status, **plan)
    else:
      _render_dashboard_plan(plan)
    return 0
  payload = _dashboard_payload(ctx, display_name)
  payload["panels"] = dashboard.panel_count(body)
  if ctx.as_json:
    ctx_mod.print_status(status, **payload)
    return 0
  _render_create_result(status, payload)
  return 0


_DELETE_MESSAGES = {
    "DELETED": "Deleted dashboard {dashboardId} from project {project}.",
    "ABSENT": (
        "No dashboard {dashboardId} in project {project}; nothing to delete."
    ),
}


def _confirm_delete(ctx: ctx_mod.Context, args: argparse.Namespace) -> bool:
  """Returns whether the user approved the delete."""
  if args.yes:
    return True
  dashboard_id = dashboard.dashboard_id(ctx.region)
  return ctx_mod.confirm_significant(
      f"deleting dashboard {dashboard_id} from project {ctx.project}",
      "agents-cli sgp metrics delete-dashboard",
      as_json=ctx.as_json,
  )


def _report_delete(ctx: ctx_mod.Context, outcome: str) -> int:
  """Prints the outcome of delete-dashboard and returns 0."""
  payload = _dashboard_payload(ctx, "")
  del payload["displayName"]
  status = outcome.upper()
  if outcome == dashboard.UNMANAGED:
    message = dashboard.unmanaged_note(ctx.project, ctx.region)
  else:
    message = _DELETE_MESSAGES[status].format(**payload)
  if ctx.as_json:
    ctx_mod.print_status(status, **payload, message=message)
  else:
    print(message)
  return 0


def run_delete_dashboard(args: argparse.Namespace) -> int:
  """Deletes the region's quickstart dashboard if this extension made it."""
  ctx = ctx_mod.context_from_args(args)
  lookup = dashboard.get(ctx.client, ctx.project, ctx.region)
  if lookup.error:
    return ctx_mod.print_error(ctx.as_json, lookup.error)
  if lookup.dashboard is None:
    return _report_delete(ctx, dashboard.ABSENT)
  if not dashboard.is_managed(lookup.dashboard):
    return _report_delete(ctx, dashboard.UNMANAGED)
  if not _confirm_delete(ctx, args):
    return 1
  try:
    outcome = dashboard.delete_managed(ctx.client, ctx.project, ctx.region)
  except dashboard.DashboardError as e:
    return ctx_mod.print_error(ctx.as_json, str(e))
  return _report_delete(ctx, outcome)


def _add_summary_args(parser: argparse.ArgumentParser) -> None:
  """Adds the flags for `metrics get-summary`."""
  parser.add_argument(
      "--since",
      default=_DEFAULT_SINCE,
      help=f"Window: 30m, 12h, 7d, or RFC3339. Default {_DEFAULT_SINCE}.",
  )
  ctx_mod.add_common_args(parser)


def _add_create_dashboard_args(parser: argparse.ArgumentParser) -> None:
  """Adds the flags for `metrics create-dashboard`."""
  parser.add_argument(
      "--display-name",
      default=None,
      help="Dashboard title. Default: 'Semantic Governance (REGION)'.",
  )
  parser.add_argument(
      "--plan",
      action="store_true",
      default=False,
      help="Show what would be created, and create nothing.",
  )
  ctx_mod.add_common_args(parser)


def register(subparsers: argparse._SubParsersAction) -> None:
  """Registers the `metrics` namespace on the root parser."""
  parser = subparsers.add_parser(
      "metrics",
      help="Volume, verdict split, token consumption and latency, aggregated.",
      description=__doc__,
      formatter_class=argparse.RawDescriptionHelpFormatter,
  )
  _configure_subcommands(parser)


def _configure_subcommands(
    parser: argparse.ArgumentParser,
) -> argparse._SubParsersAction:
  """Attaches the `metrics` subcommands to a parser and returns them."""
  commands = parser.add_subparsers(
      dest="metrics_command", required=True, metavar="<command>"
  )
  summary = commands.add_parser("get-summary", help="Aggregate SGP activity.")
  _add_summary_args(summary)
  summary.set_defaults(func=run_summary)

  get = commands.add_parser(
      "get-dashboard",
      help="Show whether the region has an SGP dashboard, and its version.",
  )
  ctx_mod.add_common_args(get)
  get.set_defaults(func=run_get_dashboard)

  create = commands.add_parser(
      "create-dashboard",
      help="Create a Cloud Monitoring dashboard of SGP metrics for the region.",
  )
  _add_create_dashboard_args(create)
  create.set_defaults(func=run_create_dashboard)

  delete = commands.add_parser(
      "delete-dashboard",
      help="Delete the region's SGP dashboard, if this extension created it.",
  )
  ctx_mod.add_common_args(delete)
  ctx_mod.add_confirmation_args(delete)
  delete.set_defaults(func=run_delete_dashboard)
  return commands
