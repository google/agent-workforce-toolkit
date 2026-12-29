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

"""Tests for sgplib.gcp: LROs, auth fast path, Windows gcloud, and tracing."""

# pylint: disable=protected-access

import io
import json
import os
import subprocess
import sys
import unittest
from unittest import mock
import urllib.error

import fakes
from sgplib import gcp
from sgplib import util
from sgplib import version


class UtilTest(unittest.TestCase):

  def test_validate_resource_id(self):
    self.assertTrue(util.validate_resource_id("valid-id-123"))
    self.assertTrue(util.validate_resource_id("a"))
    self.assertFalse(util.validate_resource_id("123-starts-with-digit"))
    self.assertFalse(util.validate_resource_id("-starts-with-hyphen"))
    self.assertFalse(util.validate_resource_id("ends-with-hyphen-"))
    self.assertFalse(util.validate_resource_id("HAS_UPPERCASE"))
    self.assertFalse(util.validate_resource_id("has spaces"))
    self.assertFalse(util.validate_resource_id("x" * 64))
    self.assertTrue(util.validate_resource_id("x" * 63))

  def test_slugify(self):
    self.assertEqual(util.slugify("My Cool Item"), "my-cool-item")
    self.assertEqual(
        util.slugify("2025 Release", prefix="mcp"), "mcp-2025-release"
    )
    self.assertEqual(util.slugify("!@#$%"), "item")
    self.assertLessEqual(len(util.slugify("x" * 100)), 63)
    self.assertFalse(util.slugify("trailing hyphen-").endswith("-"))

  def test_dig_prefers_the_key_as_given_when_both_spellings_exist(self):
    both = {"displayName": "camel", "display_name": "snake"}
    self.assertEqual(util.dig(both, "displayName"), "camel")
    self.assertEqual(util.dig(both, "display_name"), "snake")

  def test_dig_falls_back_to_the_other_spelling(self):
    self.assertEqual(util.dig({"display_name": "x"}, "displayName"), "x")
    self.assertEqual(util.dig({"a": {"bC": 1}}, "a", "b_c"), 1)


class PollLroTest(unittest.TestCase):

  def test_returns_ok_once_done(self):
    client = fakes.SequenceClient([
        gcp.Response(200, {"done": False}, "{}"),
        gcp.Response(200, {"done": True}, "{}"),
    ])
    ok, message = gcp.poll_lro(
        client, "operations/x", "https://example.test", 30, 0
    )
    self.assertTrue(ok)
    self.assertIn("completed", message)

  def test_operation_error_is_a_failure(self):
    client = fakes.SequenceClient(
        [gcp.Response(200, {"done": True, "error": {"code": 3}}, "{}")]
    )
    ok, message = gcp.poll_lro(
        client, "operations/x", "https://example.test", 30, 0
    )
    self.assertFalse(ok)
    self.assertEqual(message, "operation failed: error code 3")

  def test_operation_error_shows_its_message_not_the_raw_error(self):
    error = {"code": 9, "message": "quota exceeded", "details": [{}]}
    client = fakes.SequenceClient(
        [gcp.Response(200, {"done": True, "error": error}, "{}")]
    )
    _, message = gcp.poll_lro(
        client, "operations/x", "https://example.test", 30, 0
    )
    self.assertEqual(message, "operation failed: quota exceeded")

  def test_operation_error_appends_bad_request_field_violations(self):
    error = {
        "code": 3,
        "message": "Config validation failed",
        "details": [{
            "@type": "type.googleapis.com/google.rpc.BadRequest",
            "fieldViolations": [
                {
                    "field": (
                        "resource.network_config.dns_peering_config"
                        ".target_network"
                    ),
                    "description": "grant it roles/compute.networkViewer",
                },
                {
                    "description": "missing dns.reader",
                },
            ],
        }],
    }
    client = fakes.SequenceClient(
        [gcp.Response(200, {"done": True, "error": error}, "{}")]
    )
    ok, message = gcp.poll_lro(
        client, "operations/x", "https://example.test", 30, 0
    )
    self.assertFalse(ok)
    self.assertEqual(
        message,
        "operation failed: Config validation failed:"
        " resource.network_config.dns_peering_config.target_network:"
        " grant it roles/compute.networkViewer; missing dns.reader",
    )

  def test_operation_error_appends_error_info_reason_once(self):
    error = {
        "code": 7,
        "message": "Permission denied",
        "details": [{
            "@type": "type.googleapis.com/google.rpc.ErrorInfo",
            "reason": "IAM_PERMISSION_DENIED",
        }],
    }
    self.assertEqual(
        gcp._operation_error_message(error),
        "Permission denied: IAM_PERMISSION_DENIED",
    )
    dup_error = {
        "code": 7,
        "message": "IAM_PERMISSION_DENIED on resource",
        "details": [{"reason": "IAM_PERMISSION_DENIED"}],
    }
    self.assertEqual(
        gcp._operation_error_message(dup_error),
        "IAM_PERMISSION_DENIED on resource",
    )

  def test_poll_http_failure_stops_immediately(self):
    client = fakes.SequenceClient([gcp.Response(403, None, "denied")])
    ok, message = gcp.poll_lro(
        client, "operations/x", "https://example.test", 30, 0
    )
    self.assertFalse(ok)
    self.assertIn("403", message)

  def test_timeout_is_reported_not_silently_successful(self):
    client = fakes.SequenceClient(
        [gcp.Response(200, {"done": False}, "{}")] * 50
    )
    ok, message = gcp.poll_lro(
        client, "operations/x", "https://example.test", 0, 0
    )
    self.assertFalse(ok)
    self.assertIn("did not finish", message)


class WaitLroTest(unittest.TestCase):

  _FAILED = {"done": True, "error": {"message": "boom"}}

  def _wait(self, client, data):
    gcp.wait_lro(
        client,
        gcp.Response(200, data, "{}"),
        "https://example.test",
        "Creating x",
        interval_s=0,
    )

  def test_pending_operation_without_done_is_polled(self):
    client = fakes.SequenceClient([gcp.Response(200, self._FAILED, "")])
    with self.assertRaisesRegex(gcp.OperationError, "x failed: .*boom"):
      self._wait(client, {"name": "operations/op"})

  def test_operation_already_failed_raises_without_polling(self):
    with self.assertRaisesRegex(gcp.OperationError, "boom"):
      self._wait(
          fakes.SequenceClient([]), {"name": "operations/op", **self._FAILED}
      )

  def test_response_that_is_not_an_operation_is_ignored(self):
    self._wait(fakes.SequenceClient([]), {"name": "projects/p/things/t"})


class RetryTest(unittest.TestCase):

  def _send(self, method, *outcomes):
    client = gcp.GcpClient(project="test-proj", token="tok")
    url = "https://example.googleapis.com/v1/x"
    with mock.patch.object(gcp, "_RETRY_DELAYS_SECS", (0,)):
      with mock.patch(
          "urllib.request.urlopen", side_effect=outcomes
      ) as mock_open:
        if method == "POST":
          resp = client.post(url, {})
        else:
          resp = client.delete(url)
    return resp.status, mock_open.call_count

  def test_post_is_not_replayed_after_a_5xx_or_no_response(self):
    for failure in (_http_error(502), urllib.error.URLError("reset")):
      with self.subTest(failure):
        status, calls = self._send("POST", failure, _http_ok(b"{}"))
        self.assertNotEqual(status, 200)
        self.assertEqual(calls, 1)

  def test_post_is_retried_after_429(self):
    status, calls = self._send("POST", _http_error(429), _http_ok(b"{}"))
    self.assertEqual((status, calls), (200, 2))

  def test_delete_is_retried_after_a_5xx(self):
    status, calls = self._send("DELETE", _http_error(502), _http_ok(b"{}"))
    self.assertEqual((status, calls), (200, 2))


class MutatingRequestTest(unittest.TestCase):

  def _sent_request(self, method, *args, **kwargs):
    client = gcp.GcpClient(project="p", token="tok", quota_project="qp")
    with mock.patch(
        "urllib.request.urlopen", return_value=_http_ok(b"{}")
    ) as mock_open:
      getattr(client, method)(
          "https://example.googleapis.com/v1/x", *args, **kwargs
      )
    return mock_open.call_args.args[0]

  def test_post_and_patch_send_a_json_body_and_auth_headers(self):
    for method in ("post", "patch"):
      with self.subTest(method):
        req = self._sent_request(method, {"a": 1}, user_project=True)
        self.assertEqual(req.get_method(), method.upper())
        self.assertEqual(json.loads(req.data), {"a": 1})
        self.assertEqual(req.get_header("Content-type"), "application/json")
        self.assertEqual(req.get_header("Authorization"), "Bearer tok")
        self.assertEqual(req.get_header("X-goog-user-project"), "qp")

  def test_delete_sends_no_body(self):
    req = self._sent_request("delete")
    self.assertEqual(req.get_method(), "DELETE")
    self.assertIsNone(req.data)
    self.assertIsNone(req.get_header("Content-type"))
    self.assertIsNone(req.get_header("X-goog-user-project"))

  def test_every_verb_identifies_the_extension(self):
    expected = (
        f"agents-cli-sgp-ext/{version.VERSION} "
        f"Python-urllib/{sys.version_info.major}.{sys.version_info.minor}"
    )
    for method, args in (("get", ()), ("delete", ()), ("post", ({},))):
      with self.subTest(method):
        req = self._sent_request(method, *args)
        self.assertEqual(req.get_header("User-agent"), expected)


class AuthAndSubprocessTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    # gcloud() forwards the module-level token unless the environment already
    # sets one, so pin both to keep results independent of test order and host.
    self.enterContext(mock.patch.object(gcp, "_ACTIVE_TOKEN", None))
    self.enterContext(mock.patch.dict(os.environ))
    os.environ.pop("CLOUDSDK_AUTH_ACCESS_TOKEN", None)

  def tearDown(self):
    super().tearDown()
    gcp.set_verbose(False)

  def test_cloudsdk_disable_prompts_is_set(self):
    self.assertEqual(os.environ.get("CLOUDSDK_CORE_DISABLE_PROMPTS"), "1")

  def test_mint_token_prefers_google_auth_fast_path(self):
    fake_creds = mock.MagicMock()
    fake_creds.valid = True
    fake_creds.token = "fast-adc-token"
    fake_google_auth = mock.MagicMock()
    fake_google_auth.default.return_value = (fake_creds, "my-proj")

    with mock.patch.dict(
        sys.modules,
        {
            "google": mock.MagicMock(auth=fake_google_auth),
            "google.auth": fake_google_auth,
            "google.auth.transport": mock.MagicMock(),
            "google.auth.transport.requests": mock.MagicMock(),
        },
    ):
      with mock.patch("subprocess.run") as mock_subproc:
        token, _, _ = gcp._get_auth_info()
        self.assertEqual(token, "fast-adc-token")
        mock_subproc.assert_not_called()

  def test_mint_token_falls_back_to_gcloud_when_google_auth_fails(self):
    fake_google_auth = mock.MagicMock()
    fake_google_auth.default.side_effect = RuntimeError("no ADC")

    fake_proc = subprocess.CompletedProcess(
        args=["gcloud"],
        returncode=0,
        stdout="gcloud-fallback-token\n",
        stderr="",
    )
    with mock.patch.dict(
        sys.modules,
        {
            "google": mock.MagicMock(auth=fake_google_auth),
            "google.auth": fake_google_auth,
        },
    ):
      with mock.patch("shutil.which", return_value="C:\\CloudSDK\\gcloud.cmd"):
        with mock.patch(
            "subprocess.run", return_value=fake_proc
        ) as mock_subproc:
          token, _, _ = gcp._get_auth_info()
          self.assertEqual(token, "gcloud-fallback-token")
          called_args = mock_subproc.call_args[0][0]
          self.assertEqual(called_args[0], "C:\\CloudSDK\\gcloud.cmd")
          self.assertIn("--quiet", called_args)
          self.assertEqual(mock_subproc.call_args[1].get("encoding"), "utf-8")
          self.assertEqual(mock_subproc.call_args[1].get("errors"), "replace")

  def test_verbose_mode_logs_gcloud_and_http_without_leaking_bearer_token(self):
    gcp.set_verbose(True)
    stderr_buf = io.StringIO()
    fake_proc = subprocess.CompletedProcess(
        args=["gcloud"], returncode=0, stdout="[]", stderr=""
    )
    with mock.patch("sys.stderr", stderr_buf):
      with mock.patch("shutil.which", return_value="/usr/bin/gcloud"):
        with mock.patch("subprocess.run", return_value=fake_proc):
          gcp.gcloud(["compute", "networks", "list"])

      client = gcp.GcpClient(project="test-proj", token="secret-bearer-123")
      fake_http_resp = mock.MagicMock()
      fake_http_resp.status = 200
      fake_http_resp.read.return_value = b'{"ok": true}'
      fake_http_resp.__enter__.return_value = fake_http_resp
      with mock.patch("urllib.request.urlopen", return_value=fake_http_resp):
        client.get("https://example.googleapis.com/v1/items")

    logs = stderr_buf.getvalue()
    self.assertIn("  ▸ /usr/bin/gcloud compute networks list", logs)
    self.assertIn("  ▸ HTTP GET https://example.googleapis.com/v1/items", logs)
    self.assertIn("    ↳ HTTP 200 (", logs)
    self.assertNotIn("secret-bearer-123", logs)

  def test_retries_transient_502_and_summarizes_html_error(self):
    client = gcp.GcpClient(project="test-proj", token="tok")
    url = "https://example.googleapis.com/v1/x"
    html_body = b"<!DOCTYPE html><html>Error 502</html>"

    with mock.patch.object(gcp, "_RETRY_DELAYS_SECS", (0, 0)):
      with mock.patch(
          "urllib.request.urlopen",
          side_effect=[_http_error(502, html_body), _http_ok(b"{}")],
      ) as mock_open:
        resp = client.get(url)
        self.assertEqual(resp.status, 200)
        self.assertEqual(mock_open.call_count, 2)

      with mock.patch(
          "urllib.request.urlopen",
          side_effect=[_http_error(502, html_body) for _ in range(3)],
      ):
        resp_fail = client.get(url)
        self.assertEqual(resp_fail.status, 502)
        self.assertIn("transient upstream error", resp_fail.text)
        self.assertNotIn("<!DOCTYPE html>", resp_fail.text)

  def test_connection_failure_is_retried(self):
    client = gcp.GcpClient(project="test-proj", token="tok")
    with mock.patch.object(gcp, "_RETRY_DELAYS_SECS", (0,)):
      with mock.patch(
          "urllib.request.urlopen",
          side_effect=[urllib.error.URLError("reset"), _http_ok(b"{}")],
      ) as mock_open:
        resp = client.get("https://example.googleapis.com/v1/x")
    self.assertEqual(resp.status, 200)
    self.assertEqual(mock_open.call_count, 2)

  def test_invalid_utf8_in_a_success_body_is_replaced_not_raised(self):
    client = gcp.GcpClient(project="test-proj", token="tok")
    with mock.patch("urllib.request.urlopen", return_value=_http_ok(b"\xff")):
      resp = client.get("https://example.googleapis.com/v1/x")
    self.assertEqual(resp.status, 200)
    self.assertEqual(resp.text, "\ufffd")

  def test_quota_project_precedence_and_warning_suppression(self):
    fake_creds = mock.MagicMock()
    fake_creds.valid = True
    fake_creds.token = "tok"
    fake_creds.quota_project_id = "adc-quota-proj"
    fake_google_auth = mock.MagicMock()
    fake_google_auth.default.return_value = (fake_creds, "default-proj")

    with mock.patch.dict(
        sys.modules,
        {
            "google": mock.MagicMock(auth=fake_google_auth),
            "google.auth": fake_google_auth,
            "google.auth.transport": mock.MagicMock(),
            "google.auth.transport.requests": mock.MagicMock(),
        },
    ):
      with mock.patch.dict(os.environ, {}, clear=False):
        os.environ.pop("GOOGLE_CLOUD_QUOTA_PROJECT", None)
        c1 = gcp.GcpClient(project="target-proj")
        self.assertEqual(c1.quota_project, "adc-quota-proj")

        os.environ["GOOGLE_CLOUD_QUOTA_PROJECT"] = "env-quota-proj"
        c2 = gcp.GcpClient(project="target-proj")
        self.assertEqual(c2.quota_project, "env-quota-proj")

        fake_creds.quota_project_id = None
        os.environ.pop("GOOGLE_CLOUD_QUOTA_PROJECT", None)
        c3 = gcp.GcpClient(project="target-proj")
        self.assertEqual(c3.quota_project, "target-proj")

  def test_format_http_error_on_403_includes_caller_and_quota_project(self):
    client = gcp.GcpClient(
        project="target-proj", token="tok", quota_project="my-quota-proj"
    )
    fake_tokeninfo_resp = mock.MagicMock()
    fake_tokeninfo_resp.read.return_value = (
        b'{"email": "12345-compute@developer.gserviceaccount.com"}'
    )
    fake_tokeninfo_resp.__enter__.return_value = fake_tokeninfo_resp

    err_data = {
        "error": {
            "code": 403,
            "message": "Permission 'agentregistry.mcpServers.list' denied",
        }
    }
    resp = gcp.Response(403, err_data, '{"error": {}}')
    with mock.patch(
        "urllib.request.urlopen", return_value=fake_tokeninfo_resp
    ) as mock_open:
      msg = gcp.format_http_error(resp, "Could not list MCP servers", client)
      # Second call should use cached caller identity
      _ = client.caller_identity()
      self.assertEqual(mock_open.call_count, 1)
    tokeninfo_req = mock_open.call_args[0][0]
    self.assertEqual(tokeninfo_req.get_method(), "POST")
    self.assertEqual(
        tokeninfo_req.full_url, "https://oauth2.googleapis.com/tokeninfo"
    )
    self.assertEqual(tokeninfo_req.data, b"access_token=tok")
    self.assertEqual(tokeninfo_req.get_header("User-agent"), gcp.USER_AGENT)

    self.assertIn("Could not list MCP servers (HTTP 403):", msg)
    self.assertIn(
        "Caller:        12345-compute@developer.gserviceaccount.com", msg
    )
    self.assertIn("Quota project: my-quota-proj", msg)
    self.assertIn(
        "API reason:    Permission 'agentregistry.mcpServers.list' denied", msg
    )

  def test_caller_identity_transient_failure_does_not_cache(self):
    client = gcp.GcpClient(project="my-proj", token="temp-token")
    client._cred_source = "adc"
    fake_tokeninfo_resp = mock.MagicMock()
    fake_tokeninfo_resp.status = 200
    fake_tokeninfo_resp.read.return_value = (
        b'{"email": "user@example.com", "scope": "cloud-platform"}'
    )
    fake_tokeninfo_resp.__enter__.return_value = fake_tokeninfo_resp

    with mock.patch(
        "urllib.request.urlopen",
        side_effect=[
            urllib.error.URLError("connection timeout"),
            fake_tokeninfo_resp,
        ],
    ) as mock_open:
      first = client.caller_identity()
      self.assertEqual(first, "adc")
      self.assertIsNone(client._cached_caller)

      # Second call retries because failure was transient
      second = client.caller_identity()
      self.assertEqual(second, "user@example.com (source: adc)")
      self.assertEqual(client._cached_caller, "user@example.com (source: adc)")
      self.assertEqual(mock_open.call_count, 2)

  def test_verbose_mode_logs_error_body_snippet_on_http_error(self):
    gcp.set_verbose(True)
    stderr_buf = io.StringIO()
    client = gcp.GcpClient(project="test-proj", token="tok")
    http_403 = urllib.error.HTTPError(
        url="https://agentregistry.googleapis.com/v1alpha/mcpServers",
        code=403,
        msg="Forbidden",
        hdrs=None,
        fp=io.BytesIO(
            b'{"error": {"message": "Permission denied on resource"}}'
        ),
    )
    with mock.patch("sys.stderr", stderr_buf):
      with mock.patch("urllib.request.urlopen", side_effect=http_403):
        resp = client.get(
            "https://agentregistry.googleapis.com/v1alpha/mcpServers"
        )
        self.assertEqual(resp.status, 403)

    logs = stderr_buf.getvalue()
    self.assertIn("HTTP 403 (", logs)
    self.assertIn("Permission denied on resource", logs)

  def test_gcloud_passes_cloudsdk_auth_access_token_in_env(self):
    _ = gcp.GcpClient(project="test-proj", token="active-adc-tok-999")
    fake_proc = subprocess.CompletedProcess(
        args=["gcloud"], returncode=0, stdout="ok", stderr=""
    )
    with mock.patch("subprocess.run", return_value=fake_proc) as mock_run:
      gcp.gcloud(["services", "enable", "aiplatform.googleapis.com"])
      env_passed = mock_run.call_args[1].get("env") or {}
      self.assertEqual(
          env_passed.get("CLOUDSDK_AUTH_ACCESS_TOKEN"), "active-adc-tok-999"
      )

  def test_send_user_project_header_behavior(self):
    client = gcp.GcpClient(project="test-proj", token="tok")
    client.quota_project = "my-quota"
    captured_reqs = []

    def fake_send_once(req):
      captured_reqs.append(req)
      return gcp.Response(200, {}, "{}")

    with mock.patch.object(gcp, "_send_once", side_effect=fake_send_once):
      client.get("https://example.com/v1", user_project=True)
      self.assertEqual(
          captured_reqs[-1].get_header("X-goog-user-project"), "my-quota"
      )

      client.get("https://example.com/v2", user_project=False)
      self.assertIsNone(captured_reqs[-1].get_header("X-goog-user-project"))

      client.quota_project = None
      client.get("https://example.com/v3", user_project=True)
      self.assertIsNone(captured_reqs[-1].get_header("X-goog-user-project"))


def _http_error(code, body=b"{}"):
  return urllib.error.HTTPError(
      url="https://example.googleapis.com/v1/x",
      code=code,
      msg="error",
      hdrs=None,
      fp=io.BytesIO(body),
  )


def _http_ok(body):
  resp = mock.MagicMock()
  resp.status = 200
  resp.read.return_value = body
  resp.__enter__.return_value = resp
  return resp


if __name__ == "__main__":
  unittest.main()
