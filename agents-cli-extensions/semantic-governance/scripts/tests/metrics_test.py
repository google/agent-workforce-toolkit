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

"""Tests for the `metrics` namespace: aggregation, rates and histograms."""

import argparse
import io
import json
import unittest
from unittest import mock
import urllib.parse

import fakes
import metrics as verdict_metrics
from sgplib import context as ctx_mod
from sgplib import dashboard
from sgplib import gcp


class MetricsAggregationTest(unittest.TestCase):
  """Shapes taken from real responses in a live test project."""

  EVALS = [
      {
          "metric": {"labels": {"final_verdict": "ALLOW"}},
          "points": [{"value": {"int64Value": "2"}}],
      },
      {
          "metric": {"labels": {"final_verdict": "DENY"}},
          "points": [{"value": {"int64Value": "1"}}],
      },
  ]
  DIST = [{
      "metric": {"labels": {}},
      "points": [
          {"value": {"distributionValue": {"count": "2", "mean": 1.0}}},
          {"value": {"distributionValue": {"count": "1", "mean": 4.0}}},
      ],
  }]

  def test_sum_counts_groups_by_label(self):
    self.assertEqual(
        verdict_metrics.sum_counts(self.EVALS, "final_verdict"),
        {"ALLOW": 2, "DENY": 1},
    )

  def test_split_evaluation_counts_separates_enforcing_legacy_and_dry_run(self):
    series = [
        # Legacy point written before policy_dry_run existed -> enforcing.
        {
            "metric": {"labels": {"final_verdict": "ALLOW"}},
            "points": [{"value": {"int64Value": "4"}}],
        },
        # Explicit false (string and bool) -> merged into enforcing.
        {
            "metric": {
                "labels": {"final_verdict": "ALLOW", "policy_dry_run": "false"}
            },
            "points": [{"value": {"int64Value": "3"}}],
        },
        {
            "metric": {
                "labels": {"final_verdict": "DENY", "policy_dry_run": False}
            },
            "points": [{"value": {"int64Value": "2"}}],
        },
        {
            "metric": {
                "labels": {"final_verdict": "ERROR", "policy_dry_run": "false"}
            },
            "points": [{"value": {"int64Value": "1"}}],
        },
        # Per-policy dry-run (string and bool) -> dry_run.
        {
            "metric": {
                "labels": {"final_verdict": "DENY", "policy_dry_run": "true"}
            },
            "points": [{"value": {"int64Value": "5"}}],
        },
        {
            "metric": {
                "labels": {"final_verdict": "DROPPED", "policy_dry_run": True}
            },
            "points": [{"value": {"int64Value": "2"}}],
        },
        # Zero-count series are omitted.
        {
            "metric": {
                "labels": {"final_verdict": "ALLOW", "policy_dry_run": "true"}
            },
            "points": [{"value": {"int64Value": "0"}}],
        },
    ]
    enforcing, dry_run = verdict_metrics.split_evaluation_counts(series)
    self.assertEqual(enforcing, {"ALLOW": 7, "DENY": 2, "ERROR": 1})
    self.assertEqual(dry_run, {"DENY": 5, "DROPPED": 2})

  def test_distribution_mean_is_count_weighted(self):
    # (1.0*2 + 4.0*1) / 3 == 2.0, not the unweighted 2.5.
    mean, count = verdict_metrics.mean_distribution(self.DIST)
    self.assertEqual(count, 3)
    self.assertAlmostEqual(mean, 2.0)

  def test_empty_distribution_is_zero_not_a_crash(self):
    self.assertEqual(verdict_metrics.mean_distribution([]), (0.0, 0))

  def test_tool_call_rate_is_evaluated_over_inspected(self):
    s = verdict_metrics.Summary(inspected=9, verdicts={"ALLOW": 2, "DENY": 1})
    self.assertEqual(s.evaluated, 3)
    self.assertAlmostEqual(s.tool_call_rate, 1 / 3)
    self.assertAlmostEqual(s.deny_rate, 1 / 3)

  def test_dry_run_evaluations_do_not_skew_rates(self):
    s = verdict_metrics.Summary(
        inspected=5,
        verdicts={"ALLOW": 3, "DENY": 1, "ERROR": 1},
        dry_run_verdicts={"DENY": 4, "DROPPED": 1},
        tokens={"input": 1000},
    )
    self.assertEqual(s.evaluated, 5)
    self.assertEqual(s.dry_run_evaluated, 5)
    self.assertLessEqual(s.tool_call_rate, 1.0)
    self.assertAlmostEqual(s.tool_call_rate, 1.0)
    self.assertAlmostEqual(s.deny_rate, 1 / 5)
    self.assertAlmostEqual(s.tokens_per_evaluation, 200.0)
    as_dict = s.as_dict()
    self.assertEqual(as_dict["evaluations"], 5)
    self.assertEqual(as_dict["verdicts"], {"ALLOW": 3, "DENY": 1, "ERROR": 1})
    self.assertEqual(as_dict["dryRunEvaluations"], 5)
    self.assertEqual(as_dict["dryRunVerdicts"], {"DENY": 4, "DROPPED": 1})

  def test_rates_are_none_rather_than_zero_when_undefined(self):
    # Nothing inspected is not a 0% tool-call rate; it is unknown.
    s = verdict_metrics.Summary()
    self.assertIsNone(s.tool_call_rate)
    self.assertIsNone(s.deny_rate)
    self.assertIsNone(s.tokens_per_evaluation)

  def test_tokens_per_evaluation(self):
    s = verdict_metrics.Summary(
        verdicts={"ALLOW": 2, "DENY": 1},
        tokens={"input": 5870, "output": 213},
    )
    self.assertEqual(s.total_tokens, 6083)
    self.assertAlmostEqual(s.tokens_per_evaluation, 6083 / 3)

  def test_url_uses_whole_window_and_repeats_group_by(self):
    url = verdict_metrics.build_url(
        "p",
        "evaluation_count",
        "2026-08-01T00:00:00Z",
        "2026-08-02T00:00:00Z",
        ["metric.label.final_verdict"],
        "ALIGN_SUM",
        "REDUCE_SUM",
        region="us-central1",
    )
    self.assertIn("alignmentPeriod=86400s", url)
    self.assertIn("perSeriesAligner=ALIGN_SUM", url)
    self.assertIn("crossSeriesReducer=REDUCE_SUM", url)
    self.assertIn("groupByFields=metric.label.final_verdict", url)
    self.assertIn(
        'resource.labels.location="us-central1"', urllib.parse.unquote(url)
    )

  def test_distribution_url_omits_the_cross_series_reducer(self):
    # Cross-reducing a DISTRIBUTION returns no data at all.
    url = verdict_metrics.build_url(
        "p",
        "evaluation_latencies",
        "2026-08-01T00:00:00Z",
        "2026-08-02T00:00:00Z",
        [],
        "ALIGN_DELTA",
        None,
        region="us-central1",
    )
    self.assertNotIn("crossSeriesReducer", url)
    self.assertIn(
        'resource.labels.location="us-central1"', urllib.parse.unquote(url)
    )

  def test_url_accepts_rfc3339_with_fractional_seconds(self):
    url = verdict_metrics.build_url(
        "p",
        "evaluation_count",
        "2026-08-21T03:21:45.511664Z",
        "2026-08-21T04:21:45.511664Z",
        [],
        "ALIGN_SUM",
        "REDUCE_SUM",
    )
    self.assertIn("alignmentPeriod=3600s", url)


class HistogramTest(unittest.TestCase):
  """Percentiles come from buckets already in the response -- no extra calls."""

  BOUNDS = [1, 5, 10, 25, 50, 100, 250, 500, 750, 1500]

  def _series(self, counts, bounds=None):
    return [{
        "points": [{
            "value": {
                "distributionValue": {
                    "count": str(sum(counts)),
                    "mean": 0.0,
                    "bucketOptions": {
                        "explicitBuckets": {"bounds": bounds or self.BOUNDS}
                    },
                    "bucketCounts": [str(c) for c in counts],
                }
            }
        }]
    }]

  def test_explicit_bounds(self):
    self.assertEqual(
        verdict_metrics.bucket_bounds(
            {"explicitBuckets": {"bounds": [1, 5, 10]}}
        ),
        [1.0, 5.0, 10.0],
    )

  def test_linear_bounds(self):
    self.assertEqual(
        verdict_metrics.bucket_bounds(
            {"linearBuckets": {"numFiniteBuckets": 3, "offset": 0, "width": 10}}
        ),
        [0.0, 10.0, 20.0, 30.0],
    )

  def test_exponential_bounds(self):
    self.assertEqual(
        verdict_metrics.bucket_bounds({
            "exponentialBuckets": {
                "numFiniteBuckets": 3,
                "scale": 1,
                "growthFactor": 10,
            }
        }),
        [1.0, 10.0, 100.0, 1000.0],
    )

  def test_unknown_layout_yields_no_bounds(self):
    self.assertEqual(verdict_metrics.bucket_bounds({}), [])

  def test_histogram_merges_across_points(self):
    series = self._series([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    series[0]["points"].append(series[0]["points"][0])
    bounds, counts = verdict_metrics.merge_histogram(series)
    self.assertEqual(bounds, [float(b) for b in self.BOUNDS])
    self.assertEqual(counts[0], 2)

  def test_percentile_interpolates_inside_the_bucket(self):
    # 10 observations all in [1, 5): the median sits halfway across it.
    bounds, counts = verdict_metrics.merge_histogram(
        self._series([0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    )
    self.assertAlmostEqual(verdict_metrics.percentile(bounds, counts, 50), 3.0)

  def test_percentile_finds_the_right_bucket(self):
    # 90 in [0,1), 10 in [5,10): p95 must land in the upper bucket.
    bounds, counts = verdict_metrics.merge_histogram(
        self._series([90, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0])
    )
    p50 = verdict_metrics.percentile(bounds, counts, 50)
    p95 = verdict_metrics.percentile(bounds, counts, 95)
    self.assertLess(p50, 1.0)
    self.assertGreaterEqual(p95, 5.0)
    self.assertLessEqual(p95, 10.0)

  def test_empty_histogram_is_none_not_zero(self):
    # Zero latency and no data are different claims.
    self.assertIsNone(verdict_metrics.percentile([1, 5], [0, 0, 0], 50))
    self.assertIsNone(verdict_metrics.percentile([], [], 50))


class MetricsExecutionTest(unittest.TestCase):
  """Tests for collect(), pagination, HTTP error handling, and run_summary()."""

  def _make_context(self, client, as_json=False):
    return ctx_mod.Context(
        project="test-project",
        region="us-central1",
        gateway_name=None,
        client=client,
        as_json=as_json,
    )

  def test_collect_paginates_across_pages(self):
    client = mock.MagicMock()
    # 1. evaluation_count: 2 pages
    p1 = gcp.Response(
        200,
        {
            "timeSeries": [{
                "metric": {"labels": {"final_verdict": "ALLOW"}},
                "points": [{"value": {"int64Value": "2"}}],
            }],
            "nextPageToken": "page-2-token",
        },
        "",
    )
    p2 = gcp.Response(
        200,
        {
            "timeSeries": [{
                "metric": {"labels": {"final_verdict": "DENY"}},
                "points": [{"value": {"int64Value": "1"}}],
            }],
        },
        "",
    )
    # Subsequent calls (request_count, tokens, eval_latencies,
    # request_latencies) return empty
    empty_resp = gcp.Response(200, {"timeSeries": []}, "")
    client.get.side_effect = [
        p1,
        p2,
        empty_resp,
        empty_resp,
        empty_resp,
        empty_resp,
    ]

    ctx = self._make_context(client)
    summary, err = verdict_metrics.collect(
        ctx, "2026-08-01T00:00:00Z", "2026-08-02T00:00:00Z"
    )
    self.assertIsNone(err)
    self.assertEqual(summary.verdicts, {"ALLOW": 2, "DENY": 1})
    self.assertEqual(client.get.call_count, 6)
    # Verify second get had pageToken
    second_url = client.get.call_args_list[1][0][0]
    self.assertIn("pageToken=page-2-token", second_url)

  def test_collect_stops_and_returns_error_on_http_failure(self):
    client = mock.MagicMock()
    fail_resp = gcp.Response(
        403,
        {"error": {"message": "Permission denied"}},
        "Permission denied",
    )
    client.get.return_value = fail_resp

    ctx = self._make_context(client)
    _, err = verdict_metrics.collect(
        ctx, "2026-08-01T00:00:00Z", "2026-08-02T00:00:00Z"
    )
    self.assertIn(
        "Could not list time series of metric evaluation_count (HTTP 403)", err
    )
    client.get.assert_called_once()

  def test_collect_stops_at_the_page_limit(self):
    client = mock.MagicMock()
    client.get.return_value = gcp.Response(
        200, {"timeSeries": [], "nextPageToken": "again"}, "{}"
    )
    ctx = self._make_context(client)
    _, err = verdict_metrics.collect(
        ctx, "2026-08-01T00:00:00Z", "2026-08-02T00:00:00Z"
    )
    self.assertIn("safety limit", err)

  def test_run_summary_handles_invalid_since(self):
    args = argparse.Namespace(
        project="test-project",
        region="us-central1",
        gateway_name=None,
        color=None,
        as_json=False,
        since="invalid-since",
    )
    stderr = io.StringIO()
    stdout = io.StringIO()
    with mock.patch("sys.stderr", stderr), mock.patch("sys.stdout", stdout):
      ret = verdict_metrics.run_summary(args)
    self.assertEqual(ret, 1)
    self.assertEqual(stdout.getvalue(), "")
    self.assertIn("ERROR: --since:", stderr.getvalue())

  def test_run_summary_handles_invalid_since_as_json(self):
    args = argparse.Namespace(
        project="test-project",
        region="us-central1",
        gateway_name=None,
        color=None,
        as_json=True,
        since="invalid-since",
    )
    stderr = io.StringIO()
    stdout = io.StringIO()
    with mock.patch("sys.stderr", stderr), mock.patch("sys.stdout", stdout):
      ret = verdict_metrics.run_summary(args)
    self.assertEqual(ret, 1)
    self.assertEqual(stderr.getvalue(), "")
    err_json = json.loads(stdout.getvalue())
    self.assertEqual(err_json["status"], "ERROR")
    self.assertIn("invalid", err_json.get("error", "").lower())

  def test_run_summary_exits_1_on_api_error_text_and_json(self):
    args = argparse.Namespace(
        project="test-project",
        region="us-central1",
        gateway_name=None,
        color=None,
        as_json=False,
        since="1h",
    )
    client = mock.MagicMock()
    fail_resp = gcp.Response(500, None, "Server error")
    client.get.return_value = fail_resp

    stderr = io.StringIO()
    stdout = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args") as mock_ctx,
        mock.patch("sys.stderr", stderr),
        mock.patch("sys.stdout", stdout),
    ):
      mock_ctx.return_value = self._make_context(client, as_json=False)
      ret = verdict_metrics.run_summary(args)

    self.assertEqual(ret, 1)
    self.assertEqual(stdout.getvalue(), "")
    self.assertIn(
        "ERROR: Could not list time series of metric evaluation_count",
        stderr.getvalue(),
    )

    # JSON mode
    args.as_json = True
    stderr_json = io.StringIO()
    stdout_json = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args") as mock_ctx,
        mock.patch("sys.stderr", stderr_json),
        mock.patch("sys.stdout", stdout_json),
    ):
      mock_ctx.return_value = self._make_context(client, as_json=True)
      ret = verdict_metrics.run_summary(args)

    self.assertEqual(ret, 1)
    self.assertEqual(stderr_json.getvalue(), "")
    err_json = json.loads(stdout_json.getvalue())
    self.assertEqual(err_json["status"], "ERROR")
    self.assertIn(
        "Could not list time series of metric evaluation_count",
        err_json.get("error", ""),
    )

  def test_run_summary_success_renders_text_and_json(self):
    args = argparse.Namespace(
        project="test-project",
        region="us-central1",
        gateway_name=None,
        color=None,
        as_json=False,
        since="1h",
    )
    client = mock.MagicMock()
    evals = gcp.Response(
        200,
        {
            "timeSeries": [
                {
                    "metric": {"labels": {"final_verdict": "ALLOW"}},
                    "points": [{"value": {"int64Value": "2"}}],
                },
                {
                    "metric": {"labels": {"final_verdict": "DENY"}},
                    "points": [{"value": {"int64Value": "1"}}],
                },
            ]
        },
        "",
    )
    requests = gcp.Response(
        200,
        {
            "timeSeries": [{
                "metric": {"labels": {"status": "SUCCESS"}},
                "points": [{"value": {"int64Value": "9"}}],
            }]
        },
        "",
    )
    tokens = gcp.Response(
        200,
        {
            "timeSeries": [{
                "metric": {"labels": {"category": "input"}},
                "points": [{"value": {"int64Value": "100"}}],
            }]
        },
        "",
    )
    empty = gcp.Response(200, {"timeSeries": []}, "")
    client.get.side_effect = [evals, requests, tokens, empty, empty]

    stdout = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args") as mock_ctx,
        mock.patch("sys.stdout", stdout),
    ):
      mock_ctx.return_value = self._make_context(client, as_json=False)
      ret = verdict_metrics.run_summary(args)

    self.assertEqual(ret, 0)
    out = stdout.getvalue()
    self.assertIn("Project: test-project", out)
    self.assertIn("Region: us-central1", out)
    self.assertIn("Inspected:  9 request(s)", out)
    self.assertIn("Evaluated:  3  (33% of inspected)", out)
    self.assertIn("ALLOW   2", out)
    self.assertIn("DENY    1", out)

    # Now verify --json output
    args.as_json = True
    client.get.side_effect = [evals, requests, tokens, empty, empty]
    stdout_json = io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args") as mock_ctx,
        mock.patch("sys.stdout", stdout_json),
    ):
      mock_ctx.return_value = self._make_context(client, as_json=True)
      ret = verdict_metrics.run_summary(args)

    self.assertEqual(ret, 0)
    parsed = json.loads(stdout_json.getvalue())
    self.assertEqual(parsed["project"], "test-project")
    self.assertEqual(parsed["region"], "us-central1")
    self.assertEqual(parsed["inspectedRequests"], 9)
    self.assertEqual(parsed["evaluations"], 3)
    self.assertEqual(parsed["verdicts"], {"ALLOW": 2, "DENY": 1})
    self.assertEqual(parsed["dryRunEvaluations"], 0)
    self.assertEqual(parsed["dryRunVerdicts"], {})
    self.assertEqual(parsed["tokens"], {"input": 100})

  def test_collect_groups_by_policy_dry_run_and_renders_separate_breakdown(
      self,
  ):
    client = mock.MagicMock()
    evals = gcp.Response(
        200,
        {
            "timeSeries": [
                {
                    "metric": {
                        "labels": {
                            "final_verdict": "ALLOW",
                            "policy_dry_run": "false",
                        }
                    },
                    "points": [{"value": {"int64Value": "3"}}],
                },
                {
                    "metric": {
                        "labels": {
                            "final_verdict": "ERROR",
                            "policy_dry_run": "false",
                        }
                    },
                    "points": [{"value": {"int64Value": "1"}}],
                },
                {
                    "metric": {
                        "labels": {
                            "final_verdict": "DENY",
                            "policy_dry_run": "true",
                        }
                    },
                    "points": [{"value": {"int64Value": "4"}}],
                },
            ]
        },
        "",
    )
    requests = gcp.Response(
        200,
        {
            "timeSeries": [{
                "metric": {"labels": {"status": "OK"}},
                "points": [{"value": {"int64Value": "4"}}],
            }]
        },
        "",
    )
    tokens = gcp.Response(
        200,
        {
            "timeSeries": [{
                "metric": {"labels": {"category": "input"}},
                "points": [{"value": {"int64Value": "800"}}],
            }]
        },
        "",
    )
    empty = gcp.Response(200, {"timeSeries": []}, "")
    client.get.side_effect = [evals, requests, tokens, empty, empty]

    ctx = self._make_context(client)
    summary, err = verdict_metrics.collect(
        ctx, "2026-08-01T00:00:00Z", "2026-08-02T00:00:00Z"
    )
    self.assertIsNone(err)
    first_url = client.get.call_args_list[0][0][0]
    self.assertIn("groupByFields=metric.label.final_verdict", first_url)
    self.assertIn("groupByFields=metric.label.policy_dry_run", first_url)
    self.assertEqual(summary.verdicts, {"ALLOW": 3, "ERROR": 1})
    self.assertEqual(summary.dry_run_verdicts, {"DENY": 4})
    self.assertAlmostEqual(summary.tool_call_rate, 1.0)
    self.assertAlmostEqual(summary.deny_rate, 0.0)

    rendered = verdict_metrics.render(ctx, summary, "2026-08-01T00:00:00Z")
    self.assertIn("Evaluated:  4  (100% of inspected)", rendered)
    self.assertIn("ALLOW   3", rendered)
    self.assertIn("ERROR   1", rendered)
    self.assertIn("deny rate 0%", rendered)
    self.assertIn(
        "Dry-run:    4 observe-only evaluation(s) (DENY 4); excluded from"
        " rates above",
        rendered,
    )
    self.assertIn(
        "~200 per enforcing evaluation (token totals include per-policy"
        " dry-run evaluations)",
        rendered,
    )

  def test_render_with_only_dry_run_activity_does_not_claim_no_activity(self):
    ctx = self._make_context(mock.MagicMock())
    summary = verdict_metrics.Summary(
        dry_run_verdicts={"DENY": 2, "DROPPED": 1},
        tokens={"input": 500},
    )
    rendered = verdict_metrics.render(ctx, summary, "2026-08-01T00:00:00Z")
    self.assertNotIn("No SGP activity", rendered)
    self.assertIn(
        "Dry-run:    3 observe-only evaluation(s) (DENY 2, DROPPED 1);"
        " excluded from rates above",
        rendered,
    )
    self.assertIn(
        "token totals include per-policy dry-run evaluations", rendered
    )

  def test_render_inspected_with_dry_run_only_notes_no_enforcing_eval(self):
    ctx = self._make_context(mock.MagicMock())
    summary = verdict_metrics.Summary(
        inspected=4,
        dry_run_verdicts={"DENY": 3, "ALLOW": 1},
        tokens={"input": 600},
    )
    rendered = verdict_metrics.render(ctx, summary, "2026-08-01T00:00:00Z")
    self.assertNotIn("judge was never invoked", rendered)
    self.assertIn(
        "4 inspected request(s) had no enforcing evaluation (no tool call,"
        " or observe-only dry-run policies only).",
        rendered,
    )
    self.assertIn(
        "Dry-run:    4 observe-only evaluation(s) (ALLOW 1, DENY 3);"
        " excluded from rates above",
        rendered,
    )


class MetricsParserTest(unittest.TestCase):
  """The `metrics` subcommands and their names."""

  def setUp(self):
    super().setUp()
    self.parser = argparse.ArgumentParser()
    verdict_metrics.register(self.parser.add_subparsers())

  def _parse(self, *argv):
    return self.parser.parse_args(
        ["metrics", *argv, "--project=p", "--region=r"]
    )

  def test_get_summary_runs_the_summary(self):
    args = self._parse("get-summary")
    self.assertIs(args.func, verdict_metrics.run_summary)

  def test_get_dashboard_runs_the_lookup(self):
    args = self._parse("get-dashboard")
    self.assertIs(args.func, verdict_metrics.run_get_dashboard)

  def test_create_dashboard_flags(self):
    args = self._parse("create-dashboard", "--display-name=D", "--plan")
    self.assertIs(args.func, verdict_metrics.run_create_dashboard)
    self.assertEqual(args.display_name, "D")
    self.assertTrue(args.plan)

  def test_delete_dashboard_flags(self):
    args = self._parse("delete-dashboard", "--yes")
    self.assertIs(args.func, verdict_metrics.run_delete_dashboard)
    self.assertTrue(args.yes)

  def test_old_summary_name_is_rejected(self):
    with mock.patch("sys.stderr", io.StringIO()):
      with self.assertRaises(SystemExit):
        self._parse("summary")


def _dashboard_args(**overrides):
  """Returns parsed-args for a dashboard command, with overrides applied."""
  args = argparse.Namespace(
      project="p",
      region="us-east1",
      color=None,
      as_json=False,
      display_name=None,
      plan=False,
      yes=False,
  )
  for key, value in overrides.items():
    setattr(args, key, value)
  return args


def _ok(data):
  return gcp.Response(200, data, json.dumps(data))


_DENIED = gcp.Response(
    403, {"error": {"message": "Permission denied"}}, "Permission denied"
)


class DashboardCommandTestBase(unittest.TestCase):
  """Runs a dashboard command against a RecordingClient."""

  def _run(self, run_fn, client, **overrides):
    """Returns (exit code, stdout, stderr) from one run of the command."""
    args = _dashboard_args(**overrides)
    ctx = ctx_mod.Context(
        project="p",
        region="us-east1",
        gateway_name=None,
        client=client,
        as_json=args.as_json,
    )
    stdout, stderr = io.StringIO(), io.StringIO()
    with (
        mock.patch("sgplib.context.context_from_args", return_value=ctx),
        mock.patch("sys.stdout", stdout),
        mock.patch("sys.stderr", stderr),
    ):
      rc = run_fn(args)
    return rc, stdout.getvalue(), stderr.getvalue()


class CreateDashboardTest(DashboardCommandTestBase):
  """`metrics create-dashboard` is create-only."""

  def _create(self, client, **overrides):
    return self._run(verdict_metrics.run_create_dashboard, client, **overrides)

  def test_creates_when_absent(self):
    client = fakes.RecordingClient(post=_ok({}))
    rc, out, _ = self._create(client)
    self.assertEqual(rc, 0)
    self.assertEqual(client.methods(), ["GET", "POST"])
    body = client.calls[1][2]
    self.assertEqual(body["displayName"], "Semantic Governance (us-east1)")
    self.assertIn("SGP Metrics Dashboard Created", out)
    self.assertIn("  Dashboard    : sgp-quickstart-us-east1", out)
    self.assertIn("  Panels       : 12", out)
    self.assertIn(f"\nConsole: {dashboard.console_url('p', 'us-east1')}", out)
    self.assertIn(
        "The panels show SGP metrics for the time range you select; data from"
        " new traffic can take a few minutes to appear.",
        out,
    )

  def test_custom_display_name(self):
    client = fakes.RecordingClient(post=_ok({}))
    self._create(client, display_name="Mine")
    self.assertEqual(client.calls[1][2]["displayName"], "Mine")

  def test_existing_dashboard_is_left_unchanged(self):
    existing = {"name": "x", "displayName": "Theirs"}
    client = fakes.RecordingClient(get=_ok(existing))
    rc, out, _ = self._create(client)
    self.assertEqual(rc, 0)
    self.assertEqual(client.methods(), ["GET"])
    self.assertIn("SGP Metrics Dashboard Already Exists", out)
    self.assertIn("  Display name : Theirs", out)
    self.assertNotIn("Panels", out)
    self.assertIn(f"\nConsole: {dashboard.console_url('p', 'us-east1')}", out)
    self.assertIn("Nothing was changed.", out)

  def test_409_on_create_reports_it_exists(self):
    client = fakes.RecordingClient(post=gcp.Response(409, None, "exists"))
    rc, out, _ = self._create(client)
    self.assertEqual(rc, 0)
    self.assertIn("SGP Metrics Dashboard Already Exists", out)

  def test_plan_creates_nothing_and_describes_the_dashboard(self):
    client = fakes.RecordingClient()
    rc, out, _ = self._create(client, plan=True)
    self.assertEqual(rc, 0)
    self.assertEqual(client.methods(), ["GET"])
    self.assertIn("SGP Metrics Dashboard Execution Plan", out)
    self.assertIn("sgp-quickstart-us-east1", out)
    self.assertIn("CREATE (none exists)", out)
    self.assertIn("managed-by=agents-cli-sgp", out)
    self.assertIn("sgp-dashboard-version=2", out)
    self.assertRegex(out, r"- Evaluations / min \(total\) +\[scorecard\]\n")
    self.assertRegex(out, r"- Verdict distribution +\[pie\]\n")
    chart_columns = {
        line.index("[")
        for line in out.splitlines()
        if line.startswith("    - ")
    }
    self.assertEqual(len(chart_columns), 1, "chart types are not aligned")
    self.assertIn(dashboard.EDITOR_ROLE, out)
    self.assertIn("=\n\nNothing was changed.", out)
    # No dashboard yet, so no console link to a page that doesn't exist.
    self.assertNotIn(dashboard.console_url("p", "us-east1"), out)

  def test_plan_for_existing_dashboard_links_to_it(self):
    client = fakes.RecordingClient(get=_ok({"name": "x", "displayName": "T"}))
    rc, out, _ = self._create(client, plan=True)
    self.assertEqual(rc, 0)
    self.assertEqual(client.methods(), ["GET"])
    self.assertIn("EXISTS (no change)", out)
    self.assertIn(dashboard.console_url("p", "us-east1"), out)
    self.assertNotIn("Panels", out)

  def test_plan_json(self):
    client = fakes.RecordingClient()
    rc, out, _ = self._create(client, plan=True, as_json=True)
    self.assertEqual(rc, 0)
    parsed = json.loads(out)
    self.assertEqual(parsed["status"], "PLAN")
    self.assertEqual(
        parsed["resources"],
        [{
            "resource": "Metrics Dashboard",
            "name": "sgp-quickstart-us-east1",
            "action": "CREATE (none exists)",
        }],
    )
    self.assertEqual(len(parsed["panels"]), 12)
    self.assertEqual(
        parsed["panels"][0],
        {"title": "Evaluations / min (total)", "chartType": "scorecard"},
    )
    self.assertEqual(parsed["requiredRole"], dashboard.EDITOR_ROLE)
    self.assertNotIn("url", parsed)

  def test_json(self):
    client = fakes.RecordingClient(post=_ok({}))
    rc, out, _ = self._create(client, as_json=True)
    self.assertEqual(rc, 0)
    parsed = json.loads(out)
    self.assertEqual(parsed["status"], "CREATED")
    self.assertEqual(parsed["dashboardId"], "sgp-quickstart-us-east1")
    self.assertEqual(parsed["panels"], 12)
    self.assertEqual(parsed["url"], dashboard.console_url("p", "us-east1"))

  def test_403_on_create_names_the_role_and_exits_1(self):
    client = fakes.RecordingClient(post=_DENIED)
    rc, out, err = self._create(client)
    self.assertEqual(rc, 1)
    self.assertEqual(out, "")
    self.assertIn(dashboard.EDITOR_ROLE, err)

  def test_403_on_read_exits_1_before_creating(self):
    client = fakes.RecordingClient(get=_DENIED)
    rc, out, err = self._create(client, as_json=True)
    self.assertEqual(rc, 1)
    self.assertEqual(client.methods(), ["GET"])
    self.assertEqual(err, "")
    doc = json.loads(out)
    self.assertEqual(doc["status"], "ERROR")
    self.assertIn(dashboard.VIEWER_ROLE, doc["error"])


def _managed():
  return {
      "name": "x",
      "labels": {dashboard.MANAGED_BY_LABEL: dashboard.MANAGED_BY_VALUE},
  }


class DeleteDashboardTest(DashboardCommandTestBase):
  """`metrics delete-dashboard` deletes only a dashboard it created."""

  def _delete(self, client, **overrides):
    return self._run(verdict_metrics.run_delete_dashboard, client, **overrides)

  def test_deletes_with_yes(self):
    client = fakes.RecordingClient(get=_ok(_managed()), delete=_ok({}))
    rc, out, _ = self._delete(client, yes=True)
    self.assertEqual(rc, 0)
    self.assertIn("DELETE", client.methods())
    self.assertIn("Deleted dashboard sgp-quickstart-us-east1", out)

  def test_deletes_after_interactive_yes(self):
    client = fakes.RecordingClient(get=_ok(_managed()), delete=_ok({}))
    with mock.patch("sys.stdin", fakes.TtyInput("y\n")):
      rc, _, _ = self._delete(client)
    self.assertEqual(rc, 0)
    self.assertIn("DELETE", client.methods())

  def test_declined_confirmation_deletes_nothing(self):
    client = fakes.RecordingClient(get=_ok(_managed()), delete=_ok({}))
    with mock.patch("sys.stdin", fakes.TtyInput("n\n")):
      rc, _, _ = self._delete(client)
    self.assertEqual(rc, 1)
    self.assertNotIn("DELETE", client.methods())

  def test_json_without_yes_requires_confirmation(self):
    client = fakes.RecordingClient(get=_ok(_managed()), delete=_ok({}))
    rc, out, _ = self._delete(client, as_json=True)
    self.assertEqual(rc, 1)
    self.assertEqual(json.loads(out)["status"], "CONFIRMATION_REQUIRED")
    self.assertNotIn("DELETE", client.methods())

  def test_not_found_exits_0_without_prompting(self):
    client = fakes.RecordingClient()
    rc, out, _ = self._delete(client)
    self.assertEqual(rc, 0)
    self.assertEqual(client.methods(), ["GET"])
    self.assertIn("nothing to delete", out)

  def test_id_without_the_label_is_left_alone(self):
    client = fakes.RecordingClient(get=_ok({"name": "x"}), delete=_ok({}))
    rc, out, _ = self._delete(client, yes=True, as_json=True)
    self.assertEqual(rc, 0)
    self.assertEqual(client.methods(), ["GET"])
    parsed = json.loads(out)
    self.assertEqual(parsed["status"], "UNMANAGED")
    self.assertIn("left alone", parsed["message"])

  def test_403_on_delete_names_the_role(self):
    client = fakes.RecordingClient(get=_ok(_managed()), delete=_DENIED)
    rc, _, err = self._delete(client, yes=True)
    self.assertEqual(rc, 1)
    self.assertIn(dashboard.EDITOR_ROLE, err)

  def test_403_on_read_names_the_viewer_role(self):
    client = fakes.RecordingClient(get=_DENIED)
    rc, _, err = self._delete(client, yes=True)
    self.assertEqual(rc, 1)
    self.assertIn(dashboard.VIEWER_ROLE, err)


class GetDashboardTest(DashboardCommandTestBase):
  """`metrics get-dashboard` only reads, and absence is an answer."""

  def _get(self, client, **overrides):
    return self._run(verdict_metrics.run_get_dashboard, client, **overrides)

  def _versioned(self, version):
    found = _managed()
    found["displayName"] = "Mine"
    found["labels"][dashboard.VERSION_LABEL] = version
    return found

  def test_current_dashboard(self):
    client = fakes.RecordingClient(get=_ok(self._versioned(dashboard.VERSION)))
    rc, out, _ = self._get(client)
    self.assertEqual(rc, 0)
    self.assertEqual(client.methods(), ["GET"])
    self.assertIn("  Dashboard    : sgp-quickstart-us-east1", out)
    self.assertIn("  Display name : Mine", out)
    self.assertIn("  Created by   : agents-cli sgp", out)
    self.assertIn(f"  Version      : {dashboard.VERSION} (current)", out)
    self.assertIn(f"\nConsole: {dashboard.console_url('p', 'us-east1')}", out)
    self.assertNotIn("To update it", out)

  def test_older_version_says_how_to_update(self):
    client = fakes.RecordingClient(get=_ok(self._versioned("1")))
    rc, out, _ = self._get(client)
    self.assertEqual(rc, 0)
    self.assertIn("1 (older; current is 2)", out)
    self.assertIn(
        "To update it, run: agents-cli sgp metrics delete-dashboard"
        " --project=p --region=us-east1, then: agents-cli sgp metrics"
        " create-dashboard --project=p --region=us-east1",
        out,
    )

  def test_unlabelled_dashboard_is_reported_as_not_ours(self):
    client = fakes.RecordingClient(get=_ok({"name": "x", "displayName": "T"}))
    rc, out, _ = self._get(client)
    self.assertEqual(rc, 0)
    self.assertIn("  Created by   : not this extension", out)
    self.assertNotIn("Version", out)

  def test_json_unlabelled_dashboard_has_no_creator(self):
    client = fakes.RecordingClient(get=_ok({"name": "x", "displayName": "T"}))
    _, out, _ = self._get(client, as_json=True)
    parsed = json.loads(out)
    self.assertIsNone(parsed["createdBy"])
    self.assertIsNone(parsed["version"])

  def test_not_found_exits_0_with_create_command(self):
    client = fakes.RecordingClient()
    rc, out, _ = self._get(client)
    self.assertEqual(rc, 0)
    self.assertIn("No SGP metrics dashboard (sgp-quickstart-us-east1)", out)
    self.assertIn(
        "To create one, run: agents-cli sgp metrics create-dashboard"
        " --project=p --region=us-east1",
        out,
    )

  def test_json_found(self):
    client = fakes.RecordingClient(get=_ok(self._versioned(dashboard.VERSION)))
    rc, out, _ = self._get(client, as_json=True)
    self.assertEqual(rc, 0)
    parsed = json.loads(out)
    self.assertEqual(parsed["status"], "FOUND")
    self.assertEqual(parsed["createdBy"], "agents-cli sgp")
    self.assertEqual(parsed["version"], dashboard.VERSION)
    self.assertEqual(parsed["currentVersion"], dashboard.VERSION)
    self.assertEqual(parsed["displayName"], "Mine")

  def test_json_not_found(self):
    rc, out, _ = self._get(fakes.RecordingClient(), as_json=True)
    self.assertEqual(rc, 0)
    parsed = json.loads(out)
    self.assertEqual(parsed["status"], "NOT_FOUND")
    self.assertEqual(parsed["dashboardId"], "sgp-quickstart-us-east1")

  def test_403_names_the_viewer_role_and_exits_1(self):
    rc, _, err = self._get(fakes.RecordingClient(get=_DENIED))
    self.assertEqual(rc, 1)
    self.assertIn(dashboard.VIEWER_ROLE, err)

  def test_disabled_api_is_not_reported_as_absent(self):
    disabled = gcp.Response(403, None, "SERVICE_DISABLED")
    rc, out, err = self._get(fakes.RecordingClient(get=disabled))
    self.assertEqual(rc, 1)
    self.assertIn("disabled", err)
    self.assertNotIn("No SGP metrics dashboard", out)


if __name__ == "__main__":
  unittest.main()
