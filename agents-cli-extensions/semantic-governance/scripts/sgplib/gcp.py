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

"""REST + gcloud helpers for the SGP CLI.

Authenticated HTTP GET/POST/PATCH/DELETE calls against Google Cloud REST APIs,
long-running operation polling (`poll_lro`), and `gcloud ...` invocations.

Auth uses a token minted by `google.auth` (when available) or `gcloud`
(Application Default Credentials first, falling back to the active account), so
the scripts run standalone on a customer workstation as well as inside minimal
container environments.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from typing import Any, NamedTuple
import urllib.error
import urllib.parse
import urllib.request
import warnings

from . import util
from . import version

# Identifies the extension to Google APIs. The second token reproduces
# urllib's default ("Python-urllib/<major>.<minor>", as documented for
# urllib.request.Request) so traffic counted by language still counts it.
_PYTHON_VERSION = f"{sys.version_info.major}.{sys.version_info.minor}"
USER_AGENT = (
    f"agents-cli-sgp-ext/{version.VERSION} Python-urllib/{_PYTHON_VERSION}"
)

# Ensure gcloud subprocesses never block on interactive prompts in non-TTY
# agent or CI sessions.
os.environ.setdefault("CLOUDSDK_CORE_DISABLE_PROMPTS", "1")

_VERBOSE = False
_ACTIVE_TOKEN: str | None = None


def set_verbose(enabled: bool) -> None:
  """Turns verbose stderr trace logging of gcloud and HTTP calls on or off."""
  global _VERBOSE
  _VERBOSE = bool(enabled)


def is_verbose() -> bool:
  """Returns True if verbose stderr trace logging is enabled."""
  return _VERBOSE


def _log_verbose(message: str) -> None:
  """Emits a trace line to stderr when verbose mode is active."""
  if is_verbose():
    sys.stderr.write(f"{message}\n")
    sys.stderr.flush()


def _gcloud_bin() -> str:
  """Returns the resolved gcloud binary path (gcloud.cmd on Windows)."""
  return shutil.which("gcloud") or "gcloud"


class Response(NamedTuple):
  """The outcome of a single HTTP request."""

  status: int
  data: dict[str, Any] | None
  text: str

  @property
  def ok(self) -> bool:
    return 200 <= self.status < 300


def _parse(raw: str) -> dict[str, Any] | None:
  try:
    parsed = json.loads(raw)
  except (ValueError, TypeError):
    return None
  return parsed if isinstance(parsed, dict) else None


def _get_auth_info(token: str | None = None) -> tuple[str, str | None, str]:
  """Returns (token, adc_quota_project, cred_source), recording the token.

  This is the only writer of `_ACTIVE_TOKEN`, which `gcloud()` forwards to
  subprocesses.

  Args:
    token: An explicit access token to use instead of minting one.

  Returns:
    A (token, adc_quota_project, cred_source) tuple.
  """
  global _ACTIVE_TOKEN
  if token is not None:
    info = (token, None, "explicit token")
  else:
    info = _mint_token()
  _ACTIVE_TOKEN = info[0]
  return info


def _mint_token() -> tuple[str, str | None, str]:
  """Mints (token, adc_quota_project, cred_source), preferring google.auth.

  google.auth.default() resolves credentials in-process in under 10ms, versus
  400-800ms to spawn gcloud (worse on Windows), and works where gcloud isn't
  installed (minimal containers, Cloud Run, GKE, CI) via the metadata server
  or workload identity.
  """
  try:
    # Optional dependency: imported here so the stdlib-only path still works.
    # pylint: disable=import-outside-toplevel
    import google.auth  # pyright: ignore[reportMissingImports]
    import google.auth.transport.requests  # pyright: ignore[reportMissingImports]
    # pylint: enable=import-outside-toplevel

    with warnings.catch_warnings():
      warnings.filterwarnings(
          "ignore",
          message=".*end user credentials from Google Cloud SDK.*",
          category=UserWarning,
      )
      creds, _ = google.auth.default(
          scopes=["https://www.googleapis.com/auth/cloud-platform"]
      )
    if not creds.valid:
      creds.refresh(google.auth.transport.requests.Request())
    if creds.token:
      cls_name = type(creds).__name__
      sa_email = getattr(
          creds,
          "service_account_email",
          getattr(creds, "_service_account_email", None),
      )
      if sa_email and sa_email != "default":
        source = f"google.auth ({cls_name}: {sa_email})"
      else:
        source = f"google.auth ({cls_name})"
      _log_verbose(f"  ▸ auth: obtained token via {source}")
      return creds.token, getattr(creds, "quota_project_id", None), source
  except Exception:  # pylint: disable=broad-exception-caught
    pass

  gcloud_bin = _gcloud_bin()
  candidates = (
      (
          [
              gcloud_bin,
              "auth",
              "application-default",
              "print-access-token",
              "--quiet",
          ],
          "gcloud auth application-default",
      ),
      (
          [gcloud_bin, "auth", "print-access-token", "--quiet"],
          "gcloud auth (CLI active account)",
      ),
  )
  for args, label in candidates:
    _log_verbose(f"  ▸ {' '.join(args)}")
    result = subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if result.returncode == 0 and result.stdout.strip():
      return result.stdout.strip(), None, label
  raise RuntimeError(
      "Not authenticated to Google Cloud. Run 'gcloud auth login --update-adc'"
      " (or 'agents-cli login') and retry."
  )


def gcloud(
    args: list[str], token: str | None = None
) -> subprocess.CompletedProcess[str]:
  """Runs a gcloud command, passing active OAuth credentials via env."""
  cmd = [_gcloud_bin(), *args]
  _log_verbose(f"  ▸ {' '.join(cmd)}")
  env = None
  tok = token or _ACTIVE_TOKEN
  if tok and "CLOUDSDK_AUTH_ACCESS_TOKEN" not in os.environ:
    env = {**os.environ, "CLOUDSDK_AUTH_ACCESS_TOKEN": tok}
  return subprocess.run(
      cmd,
      env=env,
      capture_output=True,
      text=True,
      encoding="utf-8",
      errors="replace",
      check=False,
  )


# Status 0 stands for no HTTP response: a connection failure or timeout.
_TRANSIENT_HTTP_STATUSES = frozenset({0, 429, 500, 502, 503, 504})
_RETRY_DELAYS_SECS = (2, 5, 10, 20)
_IDEMPOTENT_METHODS = frozenset({"GET", "DELETE"})


def _is_retryable(method: str, status: int) -> bool:
  if method in _IDEMPOTENT_METHODS:
    return status in _TRANSIENT_HTTP_STATUSES
  # A POST or PATCH that got no response or a 5xx may still have been
  # applied, so a replay could fail with 409 or a stale etag. A 429 means the
  # request was rejected before it ran.
  return status == 429


def _clean_error_text(raw: str, status: int) -> str:
  """Replaces HTML error pages (e.g. a proxy's 502) with a concise summary."""
  stripped = (raw or "").lstrip()
  if stripped.startswith(("<!DOCTYPE", "<html", "<HTML")):
    return f"HTTP {status} (transient upstream error)"
  return raw


def format_http_error(
    resp: Response, prefix: str, client: Any | None = None
) -> str:
  """Formats an HTTP error with caller identity and quota project on 401/403."""
  msg = util.dig(resp.data, "error", "message")
  if not msg:
    msg = (resp.text or "").strip() or f"HTTP {resp.status}"
  if resp.status in (401, 403):
    if client is not None and hasattr(client, "caller_identity"):
      caller = client.caller_identity()
    else:
      caller = "unknown"
    quota_proj = (
        getattr(client, "quota_project", None)
        or getattr(client, "project", None)
        or "unknown"
    )
    return (
        f"{prefix} (HTTP {resp.status}):\n"
        f"  Caller:        {caller}\n"
        f"  Quota project: {quota_proj}\n"
        f"  API reason:    {msg}"
    )
  return f"{prefix} (HTTP {resp.status}): {msg}"


def is_service_disabled(resp: Response) -> bool:
  """Returns whether a 403 says the API is disabled (SERVICE_DISABLED)."""
  if resp.status != 403:
    return False
  raw_lower = (resp.text or "").lower()
  return (
      "service_disabled" in raw_lower
      or "has not been used in project" in raw_lower
      or "api has not been used" in raw_lower
  )


def _send_once(req: urllib.request.Request) -> Response:
  """Sends a request once; a connection failure or timeout is status 0."""
  _log_verbose(f"  ▸ HTTP {req.get_method()} {req.full_url}")
  t0 = time.monotonic()
  try:
    with urllib.request.urlopen(req, timeout=60) as resp:
      raw = resp.read().decode("utf-8", "replace")
      elapsed_ms = int((time.monotonic() - t0) * 1000)
      _log_verbose(f"    ↳ HTTP {resp.status} ({elapsed_ms}ms)")
      return Response(resp.status, _parse(raw), raw)
  except urllib.error.HTTPError as e:
    raw = e.read().decode("utf-8", "replace")
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    cleaned = _clean_error_text(raw, e.code)
    snippet = " ".join(cleaned.split())[:240]
    _log_verbose(f"    ↳ HTTP {e.code} ({elapsed_ms}ms): {snippet}")
    return Response(e.code, _parse(raw), cleaned)
  except (urllib.error.URLError, TimeoutError) as e:
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    _log_verbose(f"    ↳ HTTP ERROR ({elapsed_ms}ms): {e}")
    return Response(0, None, str(e))


class GcpClient:
  """A minimal authenticated JSON HTTP client for GCP REST APIs."""

  def __init__(
      self,
      project: str,
      token: str | None = None,
      quota_project: str | None = None,
  ):
    self.project = project
    self._token, adc_quota, self._cred_source = _get_auth_info(token)
    self.quota_project = (
        quota_project
        or os.environ.get("GOOGLE_CLOUD_QUOTA_PROJECT")
        or adc_quota
        or project
    )
    self._cached_caller: str | None = None

  def caller_identity(self) -> str:
    """Returns the authenticated email/identity and credential source."""
    if self._cached_caller is not None:
      return self._cached_caller
    if not self._token:
      return self._cred_source
    ident = None
    try:
      # In the body rather than the query string, which proxies may log.
      req = urllib.request.Request(
          "https://oauth2.googleapis.com/tokeninfo",
          data=urllib.parse.urlencode({"access_token": self._token}).encode(),
          headers={
              "Content-Type": "application/x-www-form-urlencoded",
              "User-Agent": USER_AGENT,
          },
          method="POST",
      )
      with urllib.request.urlopen(req, timeout=5) as resp:
        info = _parse(resp.read().decode("utf-8", "replace"))
        if info:
          ident = info.get("email") or info.get("sub")
    except urllib.error.HTTPError:
      # Token is definitively invalid/expired (e.g. 400 invalid_token).
      self._cached_caller = f"<unauthenticated> (source: {self._cred_source})"
      return self._cached_caller
    except Exception:  # pylint: disable=broad-exception-caught
      # Network error, timeout, or transient DNS failure. Return fallback
      # without caching so subsequent calls can retry.
      return self._cred_source

    if ident:
      self._cached_caller = f"{ident} (source: {self._cred_source})"
    else:
      self._cached_caller = self._cred_source
    return self._cached_caller

  def format_error(self, resp: Response, prefix: str) -> str:
    """Formats an HTTP error using this client's identity and quota project."""
    return format_http_error(resp, prefix, client=self)

  def _send(
      self,
      url: str,
      method: str,
      user_project: bool,
      body: dict[str, Any] | None = None,
  ) -> Response:
    """Performs an authenticated request and parses the JSON body."""
    headers = {
        "Authorization": f"Bearer {self._token}",
        "User-Agent": USER_AGENT,
    }
    if user_project and self.quota_project:
      headers["x-goog-user-project"] = self.quota_project
    payload: bytes | None = None
    if body is not None:
      headers["Content-Type"] = "application/json"
      payload = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url, headers=headers, method=method, data=payload
    )
    attempt = 0
    while True:
      resp = _send_once(req)
      if attempt == len(_RETRY_DELAYS_SECS) or not _is_retryable(
          method, resp.status
      ):
        return resp
      delay = _RETRY_DELAYS_SECS[attempt]
      attempt += 1
      _log_verbose(
          f"    ↳ Transient HTTP {resp.status}; retrying in {delay}s"
          f" ({attempt}/{len(_RETRY_DELAYS_SECS)})..."
      )
      time.sleep(delay)

  def get(self, url: str, user_project: bool = False) -> Response:
    """Performs an authenticated GET and parses the JSON body."""
    return self._send(url, "GET", user_project)

  def post(
      self, url: str, body: dict[str, Any], user_project: bool = False
  ) -> Response:
    """Performs an authenticated POST with a JSON body."""
    return self._send(url, "POST", user_project, body=body)

  def delete(self, url: str, user_project: bool = False) -> Response:
    """Performs an authenticated DELETE."""
    return self._send(url, "DELETE", user_project)

  def patch(
      self, url: str, body: dict[str, Any], user_project: bool = False
  ) -> Response:
    """Performs an authenticated PATCH with a JSON body."""
    return self._send(url, "PATCH", user_project, body=body)


def poll_lro(
    client: GcpClient,
    operation: str,
    base_url: str,
    timeout_s: int = 360,
    interval_s: int = 5,
) -> tuple[bool, str]:
  """Polls a long-running operation to completion.

  Args:
    client: The authenticated client.
    operation: The operation resource name from the mutating response.
    base_url: API base the operation is polled against, e.g.
      `https://networkservices.googleapis.com/v1beta1`.
    timeout_s: Give up after this long.
    interval_s: Seconds between polls.

  Returns:
    (True, message) once the operation reports done without error, else
    (False, message) on operation error, poll failure, or timeout.
  """
  url = f"{base_url}/{operation.lstrip('/')}"
  deadline = time.monotonic() + timeout_s
  while time.monotonic() < deadline:
    resp = client.get(url, user_project=True)
    if not resp.ok:
      return False, f"polling failed (HTTP {resp.status}): {resp.text[:500]}"
    data = resp.data or {}
    if data.get("done"):
      error = data.get("error")
      if error:
        return False, f"operation failed: {_operation_error_message(error)}"
      return True, "operation completed"
    time.sleep(interval_s)
  return False, f"operation did not finish within {timeout_s}s: {operation}"


class OperationError(Exception):
  """Raised when a long-running operation fails or doesn't finish in time."""


def wait_lro(
    client: GcpClient,
    resp: Response,
    base_url: str,
    what: str,
    **poll_kwargs,
) -> None:
  """Waits for the long-running operation a mutating call returned.

  Does nothing if the response isn't an operation.

  Args:
    client: The authenticated client.
    resp: The response to the mutating call.
    base_url: API base the operation is polled against.
    what: What the operation does, for the error message.
    **poll_kwargs: Passed to poll_lro, e.g. timeout_s.

  Raises:
    OperationError: The operation failed or didn't finish in time.
  """
  data = resp.data or {}
  op_name = data.get("name") or ""
  if "operations/" not in op_name:
    return
  # JSON omits `done` while it is false, so only an explicit true means done.
  if not data.get("done"):
    ok, msg = poll_lro(client, op_name, base_url, **poll_kwargs)
    if not ok:
      raise OperationError(f"{what} failed: {msg}")
    return
  if error := data.get("error"):
    raise OperationError(f"{what} failed: {_operation_error_message(error)}")


def _operation_error_message(error: dict[str, Any]) -> str:
  """Formats a google.rpc.Status dict, appending BadRequest/ErrorInfo detail."""
  base = str(error.get("message") or f"error code {error.get('code')}")
  details = error.get("details")
  if not isinstance(details, list):
    return base
  extras: list[str] = []
  for detail in details:
    if not isinstance(detail, dict):
      continue
    violations = detail.get("fieldViolations")
    if isinstance(violations, list):
      for violation in violations:
        if not isinstance(violation, dict):
          continue
        field = str(violation.get("field") or "").strip()
        desc = str(violation.get("description") or "").strip()
        if field and desc:
          extras.append(f"{field}: {desc}")
        elif desc:
          extras.append(desc)
        elif field:
          extras.append(field)
    reason = detail.get("reason")
    if isinstance(reason, str):
      reason = reason.strip()
      if reason and reason not in base and reason not in extras:
        extras.append(reason)
  if not extras:
    return base
  return f"{base}: {'; '.join(extras)}"


def basename(resource: str | None) -> str | None:
  """Returns the last path segment of a resource name or self-link URL."""
  if not resource:
    return None
  return resource.rstrip("/").split("/")[-1]


def normalize_service_attachment(ref: str | None) -> str | None:
  """Reduces a service-attachment ref to its 'projects/.../...' suffix.

  The SGP Engine returns a bare 'projects/.../serviceAttachments/NAME' while a
  forwarding rule target is a full compute self-link; normalizing both to the
  'projects/' suffix makes them directly comparable.

  Args:
    ref: A service-attachment reference or self-link, or None.

  Returns:
    The 'projects/...' suffix, the original value if no such suffix, or None.
  """
  if not ref:
    return None
  idx = ref.find("projects/")
  return ref[idx:] if idx >= 0 else ref.rstrip("/")
