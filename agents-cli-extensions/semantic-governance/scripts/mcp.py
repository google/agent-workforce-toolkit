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

r"""Manage MCP servers registered in the Agent Registry, and their tool specs.

Supports listing registered MCP servers (`mcp list`), inspecting or exporting a
`tools/list` schema from a live MCP server or registry entry (`mcp
get-toolspec`), registering or updating an MCP server in Agent Registry (`mcp
register`), and unregistering an MCP server (`mcp unregister`), which removes
its Agent Registry entry and leaves the server itself running.

Usage:
  agents-cli sgp mcp list --project=PROJECT --region=REGION
  agents-cli sgp mcp list --project=P --region=R --server=code-repo --full
  agents-cli sgp mcp get-toolspec --url=https://example.run.app/mcp \
      > toolspec.json
  agents-cli sgp mcp register my-mcp --project=P --region=R \
      --url=https://example.run.app/mcp
  agents-cli sgp mcp register my-mcp --project=P --region=R \
      --url=https://example.run.app/mcp --toolspec=toolspec.json
  agents-cli sgp mcp unregister my-mcp --project=P --region=R --yes
"""

from __future__ import annotations

import argparse
import json
import shlex
import shutil
import subprocess
import sys
import textwrap
from typing import Any, NamedTuple
import urllib.error
import urllib.parse
import urllib.request

from sgplib import context as ctx_mod
from sgplib import discovery as disc
from sgplib import gcp
from sgplib import util

_MAX_TOOLSPEC_BYTES = 10240


def _slugify_service_id(name: str) -> str:
  """Converts a display name into a valid Agent Registry serviceId."""
  return util.slugify(name, prefix="mcp")


def _normalize_schema_property(
    prop: Any,
    defs: dict[str, Any] | None = None,
    expanding: frozenset[str] = frozenset(),
) -> dict[str, Any]:
  """Keeps standard JSON Schema fields accepted by Agent Registry's ToolSpec.

  `expanding` holds the `$ref` names being expanded on the current path. A
  recursive type (a tree node, say) refers back to itself; at the repeat, the
  property is emitted as a plain object instead of being expanded again.
  """
  if not isinstance(prop, dict):
    return {"type": "string"}
  defs = defs or {}

  if "$ref" in prop and isinstance(prop["$ref"], str):
    ref_name = prop["$ref"].rsplit("/", 1)[-1]
    if ref_name in expanding:
      out: dict[str, Any] = {"type": "object"}
      if isinstance(prop.get("description"), str) and prop["description"]:
        out["description"] = prop["description"]
      return out
    if ref_name in defs and isinstance(defs[ref_name], dict):
      resolved = dict(defs[ref_name])
      if "description" in prop and "description" not in resolved:
        resolved["description"] = prop["description"]
      prop = resolved
      expanding = expanding | {ref_name}

  if "anyOf" in prop and isinstance(prop["anyOf"], list):
    non_null = [
        branch
        for branch in prop["anyOf"]
        if isinstance(branch, dict) and branch.get("type") != "null"
    ]
    if non_null:
      merged = dict(non_null[0])
      if "description" in prop and "description" not in merged:
        merged["description"] = prop["description"]
      return _normalize_schema_property(merged, defs, expanding)

  out = {}
  prop_type = prop.get("type")
  if isinstance(prop_type, str) and prop_type:
    out["type"] = prop_type
  elif isinstance(prop.get("properties"), dict):
    out["type"] = "object"
  else:
    out["type"] = "string"
  desc = prop.get("description")
  if isinstance(desc, str) and desc:
    out["description"] = desc
  if "items" in prop and isinstance(prop["items"], dict):
    out["items"] = _normalize_schema_property(prop["items"], defs, expanding)
  if "properties" in prop and isinstance(prop["properties"], dict):
    out["properties"] = {
        str(k): _normalize_schema_property(v, defs, expanding)
        for k, v in prop["properties"].items()
    }
  required = prop.get("required")
  if isinstance(required, list) and required:
    out["required"] = [str(r) for r in required if isinstance(r, str)]
  if "enum" in prop and isinstance(prop["enum"], list):
    out["enum"] = list(prop["enum"])
  return out


def _normalize_tool(raw_tool: dict[str, Any]) -> dict[str, Any]:
  """Normalizes one MCP tool definition for Agent Registry's McpServerSpec."""
  name = str(raw_tool.get("name") or "").strip()
  if not name:
    raise ValueError("Tool entry is missing a 'name' field.")
  out: dict[str, Any] = {"name": name}
  desc = raw_tool.get("description")
  if isinstance(desc, str) and desc.strip():
    out["description"] = desc.strip()

  schema = raw_tool.get("inputSchema")
  if isinstance(schema, dict):
    defs = schema.get("$defs") or schema.get("definitions") or {}
    if not isinstance(defs, dict):
      defs = {}
    norm_schema: dict[str, Any] = {"type": "object"}
    props = schema.get("properties")
    if isinstance(props, dict):
      norm_schema["properties"] = {
          str(k): _normalize_schema_property(v, defs) for k, v in props.items()
      }
    req = schema.get("required")
    if isinstance(req, list) and req:
      norm_schema["required"] = [str(r) for r in req if isinstance(r, str)]
    out["inputSchema"] = norm_schema
  return out


def _extract_tools_from_payload(payload: Any) -> list[dict[str, Any]]:
  """Extracts and normalizes tools from a toolspec or JSON-RPC payload."""
  raw_tools: Any = None
  if isinstance(payload, list):
    raw_tools = payload
  elif isinstance(payload, dict):
    if isinstance(payload.get("tools"), list):
      raw_tools = payload["tools"]
    elif isinstance(payload.get("result"), dict) and isinstance(
        payload["result"].get("tools"), list
    ):
      raw_tools = payload["result"]["tools"]
    elif isinstance(payload.get("content"), dict) and isinstance(
        payload["content"].get("tools"), list
    ):
      raw_tools = payload["content"]["tools"]
  if raw_tools is None:
    raise ValueError(
        "Expected a JSON object with a 'tools' list (or a JSON array of tools)."
    )
  normalized = [_normalize_tool(t) for t in raw_tools if isinstance(t, dict)]
  return normalized


def _load_tools_from_file(path: str) -> list[dict[str, Any]]:
  """Loads and normalizes tools from a local toolspec JSON file."""
  try:
    with open(path, "r", encoding="utf-8") as f:
      data = json.load(f)
  except OSError as e:
    raise RuntimeError(f"Could not read toolspec file '{path}': {e}") from e
  except ValueError as e:
    raise RuntimeError(f"Invalid JSON in toolspec file '{path}': {e}") from e
  try:
    tools = _extract_tools_from_payload(data)
  except ValueError as e:
    raise RuntimeError(f"Invalid toolspec in '{path}': {e}") from e
  if not tools:
    raise RuntimeError(f"Toolspec file '{path}' contains 0 tools.")
  return tools


def _is_cloud_run_host(url: str) -> bool:
  """Returns whether the URL belongs to a Cloud Run domain."""
  parsed = urllib.parse.urlsplit(url)
  host = (parsed.hostname or "").lower()
  return host.endswith(".run.app")


def _origin_of(url: str) -> str:
  """Returns the scheme://netloc origin of a URL for audience scoping."""
  parsed = urllib.parse.urlsplit(url)
  return f"{parsed.scheme}://{parsed.netloc}"


def _get_identity_token(audience: str | None = None) -> str | None:
  """Mints a Google OIDC identity token via gcloud for Cloud Run."""
  gcloud_bin = shutil.which("gcloud") or "gcloud"
  cmd = [gcloud_bin, "auth", "print-identity-token", "--quiet"]
  if audience:
    cmd.append(f"--audiences={audience}")
  try:
    res = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
        check=False,
    )
    if res.returncode == 0 and res.stdout.strip():
      return res.stdout.strip()
    if res.returncode != 0 and res.stderr:
      sys.stderr.write(
          f"gcloud auth print-identity-token failed: {res.stderr.strip()}\n"
      )
  except (OSError, subprocess.SubprocessError) as e:
    sys.stderr.write(f"Could not run gcloud to print identity token: {e}\n")
  return None


def _mcp_rpc_post(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout: int = 15,
) -> tuple[int, dict[str, str], str]:
  """Sends a single JSON-RPC POST to an MCP endpoint."""
  req = urllib.request.Request(
      url,
      data=json.dumps(payload).encode("utf-8"),
      headers=headers,
      method="POST",
  )
  try:
    with urllib.request.urlopen(req, timeout=timeout) as resp:
      resp_headers = {k.lower(): v for k, v in resp.headers.items()}
      body = resp.read().decode("utf-8", errors="replace")
      return resp.status, resp_headers, body
  except urllib.error.HTTPError as e:
    body = e.read().decode("utf-8", errors="replace")
    return e.code, {}, body
  except (urllib.error.URLError, TimeoutError) as e:
    raise RuntimeError(f"Could not reach MCP server at '{url}': {e}") from e


def _parse_mcp_response_body(raw: str) -> dict[str, Any]:
  """Parses a JSON or SSE (`data: {...}`) response body from an MCP server."""
  stripped = raw.strip()
  if stripped.startswith("{"):
    try:
      data = json.loads(stripped)
      if isinstance(data, dict):
        return data
    except ValueError:
      pass
  for line in raw.splitlines():
    line = line.strip()
    if line.startswith("data:"):
      line = line[5:].strip()
    if line.startswith("{"):
      try:
        data = json.loads(line)
        if isinstance(data, dict) and ("result" in data or "error" in data):
          return data
      except ValueError:
        continue
  raise RuntimeError("Response was not a valid MCP JSON-RPC or SSE message.")


def fetch_tools_from_mcp_url(url: str) -> list[dict[str, Any]]:
  """Queries a live MCP server via JSON-RPC `initialize` + `tools/list`.

  Tries unauthenticated access first; if the server returns HTTP 401 or 403,
  retries automatically with a Google OIDC identity token from `gcloud`.

  Args:
    url: The exact MCP server endpoint URL provided by the caller.

  Returns:
    The normalized list of tool definitions.

  Raises:
    RuntimeError: If the server cannot be reached, rejects the handshake, or
      returns 0 tools.
  """
  headers = {
      "Content-Type": "application/json",
      "Accept": "application/json, text/event-stream",
  }
  init_payload = {
      "jsonrpc": "2.0",
      "id": 1,
      "method": "initialize",
      "params": {
          "protocolVersion": "2025-03-26",
          "capabilities": {},
          "clientInfo": {"name": "agents-cli-sgp", "version": "1.0"},
      },
  }
  status, resp_headers, body = _mcp_rpc_post(url, init_payload, headers)
  if status in (401, 403) and _is_cloud_run_host(url):
    audience = _origin_of(url)
    id_token = _get_identity_token(audience=audience)
    if id_token:
      headers["Authorization"] = f"Bearer {id_token}"
      status, resp_headers, body = _mcp_rpc_post(url, init_payload, headers)

  if not 200 <= status < 300:
    snippet = " ".join(body.split())[:200]
    raise RuntimeError(
        f"MCP initialize handshake failed at '{url}' (HTTP {status})"
        + (f": {snippet}" if snippet else ".")
    )

  session_id = resp_headers.get("mcp-session-id")
  if session_id:
    headers["Mcp-Session-Id"] = session_id

  # Best-effort notifications/initialized per MCP spec.
  try:
    _mcp_rpc_post(
        url,
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        headers,
        timeout=5,
    )
  except RuntimeError:
    pass

  list_payload = {
      "jsonrpc": "2.0",
      "id": 2,
      "method": "tools/list",
      "params": {},
  }
  status, _, body = _mcp_rpc_post(url, list_payload, headers)
  if not 200 <= status < 300:
    snippet = " ".join(body.split())[:200]
    raise RuntimeError(
        f"MCP tools/list call failed at '{url}' (HTTP {status})"
        + (f": {snippet}" if snippet else ".")
    )

  try:
    rpc_msg = _parse_mcp_response_body(body)
  except RuntimeError as e:
    raise RuntimeError(f"Invalid tools/list response from '{url}': {e}") from e

  if "error" in rpc_msg:
    raise RuntimeError(
        f"MCP server at '{url}' returned JSON-RPC error on tools/list:"
        f" {rpc_msg['error']}"
    )

  try:
    tools = _extract_tools_from_payload(rpc_msg)
  except ValueError as e:
    raise RuntimeError(f"Could not parse tools from '{url}': {e}") from e

  if not tools:
    raise RuntimeError(
        f"MCP server at '{url}' returned 0 tools from tools/list; nothing to"
        " register."
    )
  return tools


def _canonical_tools_json(tools: list[dict[str, Any]]) -> str:
  """Returns a deterministic JSON string for comparing tool lists."""
  sorted_tools = sorted(
      [_normalize_tool(t) for t in tools if isinstance(t, dict)],
      key=lambda t: t["name"],
  )
  return json.dumps(sorted_tools, sort_keys=True)


class _ExistingRegistration(NamedTuple):
  url: str | None
  spec_type: str
  tools: list[dict[str, Any]]
  description: str


def _read_existing_registration(
    existing_svc: dict[str, Any],
) -> _ExistingRegistration:
  interfaces = existing_svc.get("interfaces") or [{}]
  spec = existing_svc.get("mcpServerSpec") or {}
  raw_tools = (spec.get("content") or {}).get("tools") or []
  return _ExistingRegistration(
      url=interfaces[0].get("url"),
      spec_type=spec.get("type") or "NO_SPEC",
      tools=[_normalize_tool(t) for t in raw_tools if isinstance(t, dict)],
      description=existing_svc.get("description") or "",
  )


def _describe_registration_diff(
    existing: _ExistingRegistration,
    new_url: str,
    new_tools: list[dict[str, Any]],
    new_description: str,
) -> str:
  """Summarizes what differs between an existing Service entry and new input."""
  parts: list[str] = []
  if (existing.url or "") != new_url:
    parts.append(f"URL: '{existing.url or '(none)'}' -> '{new_url}'")
  if existing.description != new_description:
    parts.append("description changed")
  old_names = {t["name"] for t in existing.tools if t.get("name")}
  new_names = {t["name"] for t in new_tools if t.get("name")}
  if not old_names:
    parts.append(f"tools: currently 0 tools -> {len(new_tools)} tool(s)")
  else:
    added = sorted(new_names - old_names)
    removed = sorted(old_names - new_names)
    if added:
      parts.append(f"added tools: {', '.join(added)}")
    if removed:
      parts.append(f"removed tools: {', '.join(removed)}")
    if (
        not added
        and not removed
        and (
            _canonical_tools_json(existing.tools)
            != _canonical_tools_json(new_tools)
        )
    ):
      parts.append("tool descriptions or input schemas changed")
  return "; ".join(parts) if parts else "configuration changed"


def render_text(
    ctx: ctx_mod.Context,
    servers: list[disc.McpServer],
    note: str | None,
    full: bool = False,
) -> str:
  """Renders the servers, one row each by default.

  The default stays a single line per server because that is what a caller
  choosing `--mcp-server`/`--tool` needs, and long output invites truncation.
  `--full` adds each tool's description and input parameters, which is what
  lets a caller decide whether a constraint is groundable in a real field.

  Args:
    ctx: The run context, for the header.
    servers: The MCP servers to render.
    note: An error note to print instead of the table, if listing failed.
    full: Whether to include tool descriptions and parameters.

  Returns:
    The full report as a string.
  """
  out = [f"Project: {ctx.project}    Region: {ctx.region}", ""]
  if note:
    out.append(note)
    return "\n".join(out)
  if not servers:
    out.append("No MCP servers registered in this project/region.")
    return "\n".join(out)

  if full:
    out.append(_render_full(servers))
  else:
    width = max(len("MCP SERVER"), max(len(s.display_name) for s in servers))
    out.append(f"{'MCP SERVER'.ljust(width)}  TOOLS")
    for server in servers:
      tools = ", ".join(server.tool_names) if server.tools else "(none)"
      out.append(f"{server.display_name.ljust(width)}  {tools}")

  total = sum(len(s.tools) for s in servers)
  out.append("")
  out.append(f"{len(servers)} MCP server(s), {total} tool(s).")
  return "\n".join(out)


def _render_full(servers: list[disc.McpServer]) -> str:
  """Renders each server as a block with per-tool descriptions and params."""
  blocks = []
  for server in servers:
    lines = [server.display_name]
    if server.description:
      lines.append(textwrap.indent(server.description, "  "))
    if not server.tools:
      lines.append("  (no tools)")
    for tool in server.tools:
      lines.append(f"  {tool.name}")
      # Indent every line, so a multi-line description cannot pass for
      # output of this command.
      if tool.description:
        lines.append(textwrap.indent(tool.description, "      "))
      if tool.params:
        lines.append("      params:")
        lines.extend(
            textwrap.indent(p.detail(), "        ") for p in tool.params
        )
    blocks.append("\n".join(lines))
  return "\n\n".join(blocks)


def _render_json(
    ctx: ctx_mod.Context, servers: list[disc.McpServer], note: str | None
) -> str:
  return json.dumps(
      {
          "project": ctx.project,
          "region": ctx.region,
          "mcpServers": [
              {
                  "displayName": s.display_name,
                  "serviceId": s.service_id,
                  "description": s.description,
                  "url": s.url,
                  "tools": [
                      {
                          "name": t.name,
                          "description": t.description,
                          "params": [
                              {
                                  "name": p.name,
                                  "type": p.type,
                                  "required": p.required,
                                  "description": p.description,
                              }
                              for p in t.params
                          ],
                      }
                      for t in s.tools
                  ],
                  "policyRef": s.resource,
              }
              for s in servers
          ],
          "note": note,
      },
      indent=2,
      sort_keys=True,
  )


def register(subparsers: argparse._SubParsersAction) -> None:
  """Registers the `mcp` namespace on the root parser."""
  parser = subparsers.add_parser(
      "mcp",
      help="List, register, export toolspecs, or unregister MCP servers.",
      description=__doc__,
      formatter_class=argparse.RawDescriptionHelpFormatter,
  )
  _configure_subcommands(parser)


def _configure_subcommands(
    parser: argparse.ArgumentParser,
) -> argparse._SubParsersAction:
  """Attaches the four `mcp` subcommands to a parser and returns them."""
  commands = parser.add_subparsers(
      dest="mcp_command", required=True, metavar="<command>"
  )

  list_parser = commands.add_parser(
      "list", help="Table of MCP servers with their tool names."
  )
  _add_list_args(list_parser)
  list_parser.set_defaults(func=run_list)

  get_ts_parser = commands.add_parser(
      "get-toolspec",
      help=(
          "Output the tools/list JSON schema from an MCP URL or registry entry."
      ),
  )
  _add_get_toolspec_args(get_ts_parser)
  get_ts_parser.set_defaults(func=run_get_toolspec)

  reg_parser = commands.add_parser(
      "register",
      help=(
          "Register or update an MCP server and its toolspec in Agent Registry."
      ),
  )
  _add_register_args(reg_parser)
  reg_parser.set_defaults(func=run_register)

  unreg_parser = commands.add_parser(
      "unregister",
      help=(
          "Remove an MCP server's entry from Agent Registry. The server itself"
          " keeps running."
      ),
  )
  _add_unregister_args(unreg_parser)
  unreg_parser.set_defaults(func=run_unregister)
  return commands


def _add_list_args(parser: argparse.ArgumentParser) -> None:
  """Adds the flags for `mcp list`."""
  parser.add_argument(
      "--server", help="Show only this MCP server, by display name."
  )
  parser.add_argument(
      "--full",
      action="store_true",
      help=(
          "Include each tool's description and input parameters, so a policy"
          " constraint can refer to the tool's real fields."
      ),
  )
  ctx_mod.add_common_args(parser)


def _add_get_toolspec_args(parser: argparse.ArgumentParser) -> None:
  """Adds the flags for `mcp get-toolspec`."""
  parser.add_argument(
      "--url",
      help="Live MCP server endpoint URL to query via JSON-RPC tools/list.",
  )
  parser.add_argument(
      "--server",
      help=(
          "Display name or service ID of an MCP server already in Agent"
          " Registry."
      ),
  )
  parser.add_argument(
      "--project",
      help="GCP project ID (required when using --server).",
  )
  parser.add_argument(
      "--region",
      help="GCP region (required when using --server).",
  )


def _add_register_args(parser: argparse.ArgumentParser) -> None:
  """Adds the flags for `mcp register`."""
  parser.add_argument(
      "name",
      help="Display name (or service ID) for the MCP server in Agent Registry.",
  )
  parser.add_argument(
      "--url",
      required=True,
      help="Endpoint URL of the MCP server.",
  )
  parser.add_argument(
      "--toolspec",
      help=(
          "Optional path to a local toolspec JSON file. If omitted, queries"
          " --url live via MCP tools/list."
      ),
  )
  parser.add_argument(
      "--description",
      default="",
      help="Optional human-readable description of the MCP server.",
  )
  ctx_mod.add_confirmation_args(parser)
  ctx_mod.add_common_args(parser)


def _add_unregister_args(parser: argparse.ArgumentParser) -> None:
  """Adds the flags for `mcp unregister`."""
  parser.add_argument(
      "name",
      help="Display name or service ID of the MCP server to unregister.",
  )
  ctx_mod.add_confirmation_args(parser)
  ctx_mod.add_common_args(parser)


def run_list(args: argparse.Namespace) -> int:
  """Prints registered MCP servers. Exits 1 if the listing could not be read."""
  ctx = ctx_mod.context_from_args(args)
  servers, note = disc.list_mcp_servers(ctx)
  if note:
    return ctx_mod.print_error(ctx.as_json, note)
  wanted = getattr(args, "server", None)
  if wanted:
    servers = [
        s
        for s in servers
        if wanted in (s.display_name, s.service_id, gcp.basename(s.resource))
    ]
    if not servers:
      note = f"No MCP server named '{wanted}' in this project/region."
  if ctx.as_json:
    print(_render_json(ctx, servers, note))
  else:
    print(render_text(ctx, servers, note, full=getattr(args, "full", False)))
  return 0


def _match_one_mcp_service(
    services: list[dict[str, Any]], name: str, ctx: ctx_mod.Context
) -> tuple[dict[str, Any] | None, int]:
  """Finds exactly one MCP service matching name by ID or displayName."""
  matches = []
  for svc in services:
    if not svc.get("mcpServerSpec"):
      continue
    cur_id = gcp.basename(svc.get("name"))
    cur_display = svc.get("displayName") or cur_id
    if name in (cur_display, cur_id):
      matches.append(svc)

  if len(matches) > 1:
    descriptors = [
        f"'{s.get('displayName') or gcp.basename(s.get('name'))}'"
        f" (service '{gcp.basename(s.get('name'))}')"
        for s in matches
    ]
    ctx_mod.print_error(
        ctx.as_json,
        f"Ambiguous MCP server name '{name}': matches multiple services:"
        f" {', '.join(descriptors)}. Specify the exact service ID.",
    )
    return None, 1

  if not matches:
    ctx_mod.print_error(
        ctx.as_json,
        f"No MCP server named '{name}' found in Agent Registry"
        f" ({ctx.project}/{ctx.region}).",
    )
    return None, 1

  return matches[0], 0


def run_get_toolspec(args: argparse.Namespace) -> int:
  """Outputs the normalized `{"tools": [...]}` JSON schema to stdout."""
  url = getattr(args, "url", None)
  server = getattr(args, "server", None)
  # get-toolspec always prints JSON, so its errors are JSON too.
  if bool(url) == bool(server):
    return ctx_mod.print_error(
        True,
        "Specify exactly one of --url (to query a live MCP server) or --server"
        " (to read from Agent Registry).",
    )

  if url:
    try:
      tools = fetch_tools_from_mcp_url(url)
    except RuntimeError as e:
      return ctx_mod.print_error(True, str(e))
    print(json.dumps({"tools": tools}, indent=2))
    return 0

  if not getattr(args, "project", None) or not getattr(args, "region", None):
    return ctx_mod.print_error(
        True, "--project and --region are required when using --server."
    )
  assert server  # Exactly one of --url and --server is set; --url returned.
  # get-toolspec always prints JSON, so it defines neither --color nor --json.
  args.color = False
  args.as_json = True
  ctx = ctx_mod.context_from_args(args)
  services = _registry_services_or_report(ctx)
  if services is None:
    return 1
  target_svc, rc = _match_one_mcp_service(services, server, ctx)
  if rc != 0 or target_svc is None:
    return rc
  spec = target_svc.get("mcpServerSpec") or {}
  raw_tools = (spec.get("content") or {}).get("tools") or []
  tools = [_normalize_tool(t) for t in raw_tools if isinstance(t, dict)]
  print(json.dumps({"tools": tools}, indent=2))
  return 0


def _wait_registry_write(
    ctx: ctx_mod.Context, resp: gcp.Response, action_label: str
) -> bool:
  """Checks an Agent Registry write response and waits for LRO completion."""
  if not resp.ok:
    ctx_mod.print_error(
        ctx.as_json,
        gcp.format_http_error(
            resp, f"Could not {action_label}", client=ctx.client
        ),
    )
    return False
  try:
    gcp.wait_lro(
        ctx.client,
        resp,
        disc.registry_base_url(),
        f"Operation to {action_label}",
        timeout_s=120,
        interval_s=2,
    )
    return True
  except gcp.OperationError as e:
    ctx_mod.print_error(ctx.as_json, str(e))
    return False


def _find_referencing_policies(
    ctx: ctx_mod.Context, target_svc: dict[str, Any]
) -> tuple[list[str] | None, str]:
  """Finds SGP policies referencing target_svc; returns (names, '') or err."""
  svc_id = gcp.basename(target_svc.get("name"))
  display = target_svc.get("displayName") or svc_id or ""
  registry_res = target_svc.get("registryResource") or ""

  if not registry_res:
    servers, servers_note = disc.list_mcp_servers(ctx)
    if servers_note:
      return None, servers_note
    for srv in servers:
      if srv.display_name == display:
        registry_res = srv.resource
        break
    if not registry_res:
      return (
          None,
          f"Could not resolve mcpServers resource for MCP server '{display}'.",
      )

  target_mcp_id = gcp.basename(registry_res)
  policies, policies_note = disc.list_sgp_policies(ctx)
  if policies is None:
    return None, policies_note or "Could not list SGP policies."

  referencing_policies: list[str] = []
  for pol in policies:
    for mcp_entry in pol.get("mcpTools") or []:
      ref = gcp.basename(mcp_entry.get("mcpServer"))
      if ref and ref == target_mcp_id:
        pol_name = pol.get("displayName") or gcp.basename(pol.get("name"))
        if pol_name and pol_name not in referencing_policies:
          referencing_policies.append(pol_name)
  return referencing_policies, ""


def _refuse_unchecked_action(
    ctx: ctx_mod.Context, action: str, display: str, cause: str
) -> int:
  """Reports that policy references could not be checked, and returns 1."""
  return ctx_mod.print_error(
      ctx.as_json,
      f"Cannot {action} MCP server '{display}': could not check whether any"
      f" SGP policy references it. {cause}",
  )


def _match_registration_services(
    services: list[dict[str, Any]],
    svc_id: str,
    name: str,
    url: str,
) -> tuple[dict[str, Any] | None, str | None]:
  """Matches services against svc_id, display name, and URL.

  Returns:
    (the matching service or None, None), or (None, why the name or URL
    cannot be registered).
  """
  matching_svcs: list[dict[str, Any]] = []
  for svc in services:
    cur_id = gcp.basename(svc.get("name"))
    cur_display = svc.get("displayName") or cur_id
    cur_interfaces = svc.get("interfaces") or [{}]
    cur_url = cur_interfaces[0].get("url")
    if cur_id == svc_id or cur_display == name:
      if not svc.get("mcpServerSpec"):
        return None, (
            f"Agent Registry service '{cur_display}' ({cur_id}) is not an MCP"
            " server (no mcpServerSpec). Choose a different name."
        )
      matching_svcs.append(svc)
    elif cur_url == url and svc.get("mcpServerSpec"):
      return None, (
          f"URL '{url}' is already registered under MCP server"
          f" '{cur_display}' (service '{cur_id}'). Use that name or unregister"
          " it first."
      )

  if len(matching_svcs) > 1:
    descriptors = [
        f"'{s.get('displayName') or gcp.basename(s.get('name'))}'"
        f" (service '{gcp.basename(s.get('name'))}')"
        for s in matching_svcs
    ]
    return None, (
        f"Ambiguous MCP server name '{name}': matches multiple services:"
        f" {', '.join(descriptors)}. Use a unique name."
    )

  return (matching_svcs[0] if matching_svcs else None), None


def _is_registration_unchanged(
    existing_svc: dict[str, Any],
    url: str,
    tools: list[dict[str, Any]],
    description: str,
) -> bool:
  """Returns True if URL, spec type, tools, and description all match."""
  existing = _read_existing_registration(existing_svc)
  return (
      existing.url == url
      and existing.spec_type == "TOOL_SPEC"
      and existing.description == description
      and _canonical_tools_json(existing.tools) == _canonical_tools_json(tools)
  )


def _report_registration_result(
    ctx: ctx_mod.Context,
    status: str,
    name: str,
    svc_id: str,
    url: str,
    tool_names: list[str],
) -> None:
  """Prints formatted or JSON output for a register / update operation."""
  if ctx.as_json:
    ctx_mod.print_status(
        status,
        project=ctx.project,
        region=ctx.region,
        displayName=name,
        serviceId=svc_id,
        url=url,
        tools=tool_names,
    )
    return
  print(f"Project: {ctx.project}    Region: {ctx.region}\n")
  if status == "UNCHANGED":
    print(
        f"MCP server '{name}' is already registered and up to date"
        f" ({len(tool_names)} tool(s): {', '.join(tool_names)})."
    )
  else:
    verb = "Updated" if status == "UPDATED" else "Registered"
    print(
        f"{verb} MCP server '{name}' (service '{svc_id}') with"
        f" {len(tool_names)} tool(s): {', '.join(tool_names)}."
    )


def _replace_mcp_service(
    ctx: ctx_mod.Context,
    name: str,
    svc_id: str,
    existing_svc: dict[str, Any],
    body: dict[str, Any],
) -> int:
  """Replaces a NO_SPEC service by deleting and recreating it."""
  referencing, check_err = _find_referencing_policies(ctx, existing_svc)
  if referencing is None:
    return _refuse_unchecked_action(ctx, "replace", name, check_err)
  if referencing:
    return ctx_mod.print_error(
        ctx.as_json,
        f"Cannot replace MCP server '{name}': still referenced by SGP"
        f" policy/policies: {', '.join(referencing)}. Delete those"
        " policies first.",
    )

  svc_resource_url = f"{_services_url(ctx)}/{svc_id}"
  del_resp = ctx.client.delete(svc_resource_url, user_project=True)
  if not _wait_registry_write(ctx, del_resp, f"replace MCP server '{name}'"):
    return 1
  post_resp = ctx.client.post(
      f"{_services_url(ctx)}?serviceId={svc_id}", body, user_project=True
  )
  if not _wait_registry_write(
      ctx, post_resp, f"register replacement MCP server '{name}'"
  ):
    url = body["interfaces"][0]["url"]
    retry = (
        f"agents-cli sgp mcp register {shlex.quote(name)}"
        f" --url={shlex.quote(url)} --project={ctx.project}"
        f" --region={ctx.region}"
    )
    return ctx_mod.print_error(
        ctx.as_json,
        f"The previous registration of '{name}' was deleted during"
        " replacement, but creating the new registration failed. Run the"
        " register command again; with no entry left, it creates a new one."
        f" Add --toolspec and --description if you used them: {retry}",
    )
  return 0


def _apply_service_registration(
    ctx: ctx_mod.Context,
    name: str,
    svc_id: str,
    url: str,
    tools: list[dict[str, Any]],
    existing_svc: dict[str, Any] | None,
    body: dict[str, Any],
    yes: bool,
) -> int:
  """Applies create, replace, or update to Agent Registry."""
  if existing_svc is None:
    post_resp = ctx.client.post(
        f"{_services_url(ctx)}?serviceId={svc_id}", body, user_project=True
    )
    if not _wait_registry_write(
        ctx, post_resp, f"register MCP server '{name}'"
    ):
      return 1
    action_taken = "CREATED"
  else:
    existing_id = gcp.basename(existing_svc.get("name")) or svc_id
    existing = _read_existing_registration(existing_svc)
    diff_summary = _describe_registration_diff(
        existing, url, tools, body.get("description") or ""
    )
    if not ctx_mod.confirm_significant(
        f"update MCP server '{name}' in {ctx.project}/{ctx.region}"
        f" ({diff_summary})",
        "agents-cli sgp mcp register",
        yes=yes,
        as_json=ctx.as_json,
    ):
      return 1

    svc_id = existing_id
    action_taken = "UPDATED"
    if existing.spec_type != "TOOL_SPEC":
      rc = _replace_mcp_service(ctx, name, svc_id, existing_svc, body)
      if rc != 0:
        return rc
    else:
      patch_url = (
          f"{_services_url(ctx)}/{svc_id}?updateMask=displayName,"
          "description,interfaces,mcpServerSpec"
      )
      patch_resp = ctx.client.patch(patch_url, body, user_project=True)
      if not _wait_registry_write(
          ctx, patch_resp, f"update MCP server '{name}'"
      ):
        return 1

  tool_names = [t["name"] for t in tools]
  _report_registration_result(ctx, action_taken, name, svc_id, url, tool_names)
  return 0


def run_register(args: argparse.Namespace) -> int:
  """Registers or updates an MCP server and its toolspec in Agent Registry."""
  ctx = ctx_mod.context_from_args(args)
  name = args.name.strip()
  svc_id = _slugify_service_id(name)
  url = args.url.strip()
  toolspec_path = getattr(args, "toolspec", None)
  yes = bool(getattr(args, "yes", False))

  try:
    if toolspec_path:
      tools = _load_tools_from_file(toolspec_path)
    else:
      tools = fetch_tools_from_mcp_url(url)
  except RuntimeError as e:
    return ctx_mod.print_error(ctx.as_json, str(e))

  spec_content = {"tools": tools}
  encoded_spec = json.dumps(spec_content).encode("utf-8")
  if len(encoded_spec) > _MAX_TOOLSPEC_BYTES:
    return ctx_mod.print_error(
        ctx.as_json,
        f"Toolspec size ({len(encoded_spec)} bytes) exceeds the Agent Registry"
        f" 10 KB ({_MAX_TOOLSPEC_BYTES} bytes) limit.",
    )

  services = _registry_services_or_report(ctx)
  if services is None:
    return 1

  existing_svc, err = _match_registration_services(services, svc_id, name, url)
  if err:
    return ctx_mod.print_error(ctx.as_json, err)

  # Without --description, the existing description is kept.
  desc = (
      getattr(args, "description", "")
      or (existing_svc or {}).get("description")
      or ""
  )
  tool_names = [t["name"] for t in tools]
  if existing_svc is not None and _is_registration_unchanged(
      existing_svc, url, tools, desc
  ):
    existing_id = gcp.basename(existing_svc.get("name")) or svc_id
    _report_registration_result(
        ctx, "UNCHANGED", name, existing_id, url, tool_names
    )
    return 0

  body: dict[str, Any] = {
      "displayName": name,
      "interfaces": [{"url": url, "protocolBinding": "JSONRPC"}],
      "mcpServerSpec": {
          "type": "TOOL_SPEC",
          "content": spec_content,
      },
  }
  if desc:
    body["description"] = desc

  return _apply_service_registration(
      ctx, name, svc_id, url, tools, existing_svc, body, yes
  )


def _services_url(ctx: ctx_mod.Context) -> str:
  return disc.registry_url(ctx, "services")


def _registry_services_or_report(
    ctx: ctx_mod.Context,
) -> list[dict[str, Any]] | None:
  """Lists every Agent Registry service, or writes why not and returns None."""
  services, note = disc.list_registry_services(ctx)
  if services is None:
    ctx_mod.print_error(ctx.as_json, note or "Could not list the services.")
  return services


def run_unregister(args: argparse.Namespace) -> int:
  """Removes an MCP server's entry from Agent Registry."""
  ctx = ctx_mod.context_from_args(args)
  name = args.name.strip()
  yes = bool(getattr(args, "yes", False))

  services = _registry_services_or_report(ctx)
  if services is None:
    return 1

  target_svc, rc = _match_one_mcp_service(services, name, ctx)
  if rc != 0 or target_svc is None:
    return rc

  svc_id = gcp.basename(target_svc.get("name"))
  display = target_svc.get("displayName") or svc_id or name

  referencing_policies, check_err = _find_referencing_policies(ctx, target_svc)
  if referencing_policies is None:
    return _refuse_unchecked_action(ctx, "unregister", display, check_err)
  if referencing_policies:
    return ctx_mod.print_error(
        ctx.as_json,
        f"Cannot unregister MCP server '{display}': still referenced by SGP"
        f" policy/policies: {', '.join(referencing_policies)}. Delete those"
        " policies first.",
    )

  if not ctx_mod.confirm_significant(
      f"unregister MCP server '{display}' (service '{svc_id}') in"
      f" {ctx.project}/{ctx.region}",
      "agents-cli sgp mcp unregister",
      yes=yes,
      as_json=ctx.as_json,
  ):
    return 1

  del_resp = ctx.client.delete(
      f"{_services_url(ctx)}/{svc_id}", user_project=True
  )
  if not _wait_registry_write(
      ctx, del_resp, f"unregister MCP server '{display}'"
  ):
    return 1

  if ctx.as_json:
    ctx_mod.print_status(
        "UNREGISTERED",
        project=ctx.project,
        region=ctx.region,
        displayName=display,
        serviceId=svc_id,
    )
  else:
    print(f"Project: {ctx.project}    Region: {ctx.region}\n")
    print(f"Unregistered MCP server '{display}' (service '{svc_id}').")
  return 0
