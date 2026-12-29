# `agents-cli sgp` Extension

This package provides the **`sgp`** extension for
[`agents-cli`](https://github.com/google/agents-cli) (`agents-cli sgp`), giving
operators and AI coding agents a unified command-line tool for [Semantic
Governance](https://docs.cloud.google.com/gemini-enterprise-agent-platform/govern/policies/semantic-governance-overview)
on Google Cloud Agent Gateway.

## Why this exists

### First, some background

**agents-cli** is a command-line tool intended to help developers manage the
Development Lifecycle for agents, from scaffolding to production. Built by
Google, it's richer than the
[`adk`](https://docs.cloud.google.com/gemini-enterprise-agent-platform/build/adk)
command line tool, and more general purpose. It's more opinionated than the
[`gcloud`](https://cloud.google.com/cli) tool, providing a higher level of
abstraction. Some novel capabilities:

-   `agents-cli playground` supports hot reload (like "adk web++")
-   `agents-cli eval run` to run an evaluation suite through an agent
-   `agents-cli infra cicd` sets up a build pipeline for agent code

### This repo adds to agents-cli

This repo provides an _extension to agents-cli_, specifically for Semantic
Governance. This provides a better experience for developers, giving them a
higher-level tool to help with these tasks:

-   Provision or deprovision the Semantic Governance engine, or diagnose
    provisioning issues
-   Perform Create, Read, Update, and Delete operations on policies in the
    Semantic Governance engine
-   Easily perform administrative actions like toggle "dry run" enforcement,
    summarize metrics, or analyze log entries for Semantic Governance
-   Quickly set up a metrics dashboard
-   Analyze consistency or appropriateness of policy configuration
-   Assemble a timeline of policy changes interleaved with verdicts

You can do all of these things by combining invocations of the existing REST
APIs and gcloud tool, but sometimes those combinations are not obvious, and
often those things require multiple steps. This extension makes it simpler.

## Terminology

`sgp` stands for Semantic Governance Policy, one of the natural language rules
that you write to govern agents' tool calls. These are also described as
"constraints". You configure these policies to govern an agent or a tool called
by an agent.

You may also see the use of SGP as an acronym in the rest of this README.

The Semantic Governance engine mentioned previously (shown as SGP Engine in
command output) is the underlying, managed infrastructure that you provision for
a region and reach from your VPC network through a Private Service Connect
endpoint. The engine hosts the runtime environment that assesses proposed tool
calls and enforces your Semantic Governance policies.

## Prerequisites

-   `agents-cli` 1.6.1 or newer. An older version prints a warning and runs the
    extension anyway. This is untested.

    To install, use `uvx google-agents-cli setup` if you have `uvx`, or follow
    the instructions on the [`agents-cli`](https://github.com/google/agents-cli) repo.
    To upgrade an older version installed that way, run
    `uv tool upgrade google-agents-cli`.

-   Python 3.11 or newer, available as `python3` on your `PATH`. `agents-cli`
    runs the extension with that interpreter; with an older one, every command
    exits with code `2` and explains that the Python version is the reason.

-   The Google Cloud CLI (`gcloud`), authenticated with `gcloud auth login
    --update-adc`. The extension is tested with gcloud 581.0.0 or newer, the
    release that includes the `gcloud ai semantic-governance` commands.
    `setup` runs `gcloud`; the other commands use it only to get credentials
    when the `google.auth` library is not installed.

## Installation

Install the extension globally into `agents-cli`:

```bash
agents-cli extension add \
  google/agent-workforce-toolkit#agents-cli-extensions/semantic-governance \
  --global
```

`agents-cli` prompts you to confirm that you trust the extension before
installing it. Add `--yes` to skip this prompt in non-interactive scripts. To
install a tagged release instead of the latest commit, add `--ref` followed by
the release tag.

Or install from a local checkout:

```bash
agents-cli extension add \
  "local@/path/to/agent-workforce-toolkit/agents-cli-extensions/semantic-governance" \
  --global
```

## Quick start

These commands only read; none of them changes anything in your project.

```bash
# set the project and region
PROJECT_ID=my-gcp-project
REGION=us-central1  # or one of the supported regions

# Check the whole SGP setup; exits non-zero if anything is broken.
agents-cli sgp assess --project=$PROJECT_ID --region=$REGION

# Which agents exist, and which are governed by an SGP policy?
agents-cli sgp agents list --project=$PROJECT_ID --region=$REGION

# The SGP policies, and whether enforcement is in dry-run mode.
agents-cli sgp policy list --project=$PROJECT_ID --region=$REGION
agents-cli sgp dryrun status --project=$PROJECT_ID --region=$REGION

# Recent policy decisions, and a summary of activity over the last day.
agents-cli sgp verdicts list --verdict=DENY --since=24h \
  --project=$PROJECT_ID --region=$REGION
agents-cli sgp metrics get-summary --since=24h \
  --project=$PROJECT_ID --region=$REGION

# Why was a request allowed or denied? Verdict counts between policy changes,
# then the verdicts of one period with the policy changes around them.
agents-cli sgp verdicts timeline --since=2d \
  --project=$PROJECT_ID --region=$REGION
agents-cli sgp verdicts list --with-policy-changes \
  --since=2026-10-09T03:00:00Z --project=$PROJECT_ID --region=$REGION

# Who created, updated, or deleted policies, and when.
agents-cli sgp policy history --since=30d \
  --project=$PROJECT_ID --region=$REGION
```

Add `--json` to any of these for machine-readable output, and run any
command with `-h` for its options.

## Namespaces & Commands

```text
agents-cli sgp setup     (no subcommands; provisions SGP infrastructure)
agents-cli sgp teardown  (no subcommands; removes it)
agents-cli sgp agents    list, describe
agents-cli sgp assess    (no subcommands; supports --support-bundle [PATH|-])
agents-cli sgp mcp       list, get-toolspec, register, unregister
agents-cli sgp policy    create, list, describe, review, update, delete, history
agents-cli sgp dryrun    status, enable, disable
agents-cli sgp verdicts  list (supports --with-policy-changes), timeline
agents-cli sgp metrics   get-summary, get-dashboard, create-dashboard,
                         delete-dashboard
```

Every command requires `--project=PROJECT_ID` and `--region=REGION`, except
`mcp get-toolspec --url=URL`, which reads a live MCP server and always prints
JSON. Pass `-v` / `--verbose` (or set `SGP_VERBOSE=1`) to trace outbound
`gcloud` and HTTP REST calls to `stderr` (`▸` lines) while keeping `stdout`
pure JSON/text.

`policy history`, `verdicts timeline`, and `verdicts list
--with-policy-changes` read policy changes from the project's Admin Activity
audit log. Reading it, like reading the verdict log, needs the Logs Viewer role
(`roles/logging.viewer`).

`setup`, `teardown`, `policy create`, `policy update`, `policy delete`, `mcp
register` (when it updates or replaces a server), `mcp unregister`, `dryrun
enable`/`disable`, and `metrics delete-dashboard` need confirmation. Pass `-y` /
`--yes` (or `--auto-approve`) to give it. Without it, they ask in a terminal and
refuse when stdin is not a terminal. With `--json` they never ask: they print
`"status": "CONFIRMATION_REQUIRED"` and exit `1`, so pass `--yes` once the
change is approved. `policy create` and `policy update` first show the exact
request they would send, which the JSON document carries as `request`.

With `--json`, a command writes one JSON document to `stdout`, whatever the
outcome. When it fails, the document is `{"status": "ERROR", "error": "..."}`
and the exit code is `1`; without `--json`, the error goes to `stderr`. Status
values are upper case, such as `DELETED`, `PLAN`, and `ERROR`.
`mcp get-toolspec` always prints JSON, so its errors follow the same rule.

## Setting up and tearing down SGP

`agents-cli sgp setup` provisions everything Semantic Governance needs in one
region. It enables the required APIs, grants the service agents the IAM roles
they need, creates or adopts the region's egress Agent Gateway, provisions the
SGP Engine, creates the networking that connects them (a VPC network, two
subnets, firewall rules, a network attachment, a reserved IP address, a Private
Service Connect endpoint, and a private DNS zone), and creates the AuthZ
extension and policy that send the gateway's tool calls to the engine. It ends
by running `assess`. It does not deploy agents or create policies.

-   Run `setup --plan` first. It reads the project and prints what `setup`
    would create, adopt, or leave alone, and changes nothing.
-   `setup` adopts resources that already exist instead of creating
    duplicates, so you can run it again on the same project and region.
-   Provisioning the SGP Engine takes from a few minutes to 15 minutes or
    more; `setup` waits up to 45 minutes for it.
-   The resources it creates can incur charges.
-   `setup` uses self-managed binding (it creates the PSC endpoint and private
    DNS zone directly with your credentials), so it grants the AI Platform
    Service Agent `roles/aiplatform.serviceAgent` (required) and
    `roles/cloudtrace.agent` (recommended for traces), the Agent Gateway
    Service Agent `roles/compute.networkViewer` and `roles/dns.reader`
    (required for DNS peering validation), and recommended agent-deployment
    roles on the default Compute Engine service account. It does not grant
    `roles/compute.networkAdmin` or `roles/dns.admin` to the AI Platform
    Service Agent, because those roles are required only for Google-managed
    binding; `assess` checks them only when the SGP Engine is configured with
    Google-managed binding (`gatewayConfigs`).
-   Flags such as `--network`, `--subnet-cidr`, and `--dns-zone` override
    the default names and ranges; see `agents-cli sgp setup -h`.

`agents-cli sgp teardown` removes what `setup` created, in the reverse order.
It reads every resource it will act on before deleting anything, and stops if
a read fails; `teardown --plan` prints the plan and changes nothing.

-   It keeps the Agent Gateway, its allow policy, and its networking while
    reasoning engines still send traffic through the gateway, and names
    those agents. Pass `--preserve-gateway` to keep the gateway on purpose
    and remove only the SGP parts.
-   It keeps, with a warning, any resource that does not look like one
    `setup` created, such as an AuthZ policy on another gateway or a DNS zone
    outside the SGP domain.
-   It leaves project IAM bindings in place.
-   If the region has more than one egress gateway, pass `--gateway-name`.

## `assess` results and exit codes

`agents-cli sgp assess` runs every check and prints one report:

-   Exit code `0` and `SETUP OK` when no check fails.
-   Exit code `1` and `PROBLEMS FOUND` when any check fails, followed by a tip
    with the command that generates a support bundle.

Each check prints one line, grouped by section, with the fix for a failure.
For example, in a region where SGP has not been set up:

```text
== SGP Engine ==
  [INFO] Engine endpoint: https://us-east4-aiplatform.googleapis.com
  [FAIL] Engine state is INACTIVE (expected ACTIVE)
         SGP cannot govern traffic until the engine is ACTIVE.
         -> fix: agents-cli sgp setup --project=my-project --region=us-east4

== Agent Gateways ==
  [FAIL] No Agent Gateways found in this project/region
         -> fix: agents-cli sgp setup --project=my-project --region=us-east4

PROBLEMS FOUND   (24 pass, 2 fail, 2 warn, 7 info, 0 skip)
```

## Support bundles

`agents-cli sgp assess --support-bundle` writes
`sgp-support-bundle-<project>-<region>-<timestamp>-contains-pii.zip` to the
current directory and prints its path to `stderr`. Pass a path
(`--support-bundle=PATH`) to choose the file name, or `--support-bundle=-` to
print the bundle as JSON to `stdout` instead, without writing a file.

Besides the `assess` report and the discovered resources, the bundle records
the versions of the extension, `agents-cli`, `gcloud`, and Python, and the
account that ran it. It lists the Agent Registry's MCP servers, endpoints, and
bindings, and summarizes the last 7 days: the policy changes made in the
region, from the audit log; the policy changes rolled out to the engine; up to
10 recent verdicts for each agent; and the `metrics get-summary` totals.

The bundle contains personal information and sensitive data: your account
email, the text of your policies, the URLs of your MCP servers and other
registered endpoints, and verdict rationales that can quote what your users
asked. Treat it appropriately, and review it before you share it.

## Metrics dashboard

`agents-cli sgp metrics create-dashboard` creates a Cloud Monitoring dashboard
of the SGP metrics for one region, named `sgp-quickstart-<region>`, and prints
its console link. If that dashboard already exists, it changes nothing.
`metrics get-dashboard` reports whether the dashboard exists, whether this
extension created it, and its version; it exits `0` when there is none.
`metrics delete-dashboard` and `teardown` delete it only if it carries the label
`managed-by: agents-cli-sgp`, which `create-dashboard` sets; pass
`--preserve-dashboard` to `teardown` to keep it.

## Authentication

The extension uses your Google Cloud credentials; it has no login of its own.
It gets an access token in this order:

1.  Application Default Credentials, through the `google.auth` library, when
    that library is importable by the `python3` that runs the extension.
2.  `gcloud auth application-default print-access-token`.
3.  The active `gcloud` account (`gcloud auth print-access-token`).

It never prompts: unless you have set `CLOUDSDK_CORE_DISABLE_PROMPTS`
yourself, it sets it to `1` for its `gcloud` calls, so it also works without a
terminal, for example when an AI agent runs it.

## Permissions

The extension acts with your credentials, so you need the permissions for
what each command reads or changes. A command that is refused prints the
HTTP 403 and, where the extension knows it, the role to ask for.

| Commands                                               | Needs                                                                                                                                                                                                                                                                            |
|:-------------------------------------------------------|:---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `agents`                                               | `roles/aiplatform.viewer` and `roles/agentregistry.viewer`                                                                                                                                                                                                                       |
| `policy list`, `policy describe`, `policy review`      | `roles/aiplatform.viewer` and `roles/agentregistry.viewer`                                                                                                                                                                                                                       |
| `policy create`, `policy update`, `policy delete`      | `roles/aiplatform.user` and `roles/agentregistry.viewer`                                                                                                                                                                                                                         |
| `dryrun status`                                        | `roles/networkservices.serviceExtensionsViewer`                                                                                                                                                                                                                                  |
| `dryrun enable`, `dryrun disable`                      | `roles/networkservices.serviceExtensionsAdmin`                                                                                                                                                                                                                                   |
| `mcp list`                                             | `roles/agentregistry.viewer` (`mcp get-toolspec` needs no Google Cloud permissions)                                                                                                                                                                                              |
| `mcp register`, `mcp unregister`                       | `roles/agentregistry.editor` (`mcp unregister` also uses `roles/aiplatform.viewer` to check policies)                                                                                                                                                                            |
| `verdicts`, `policy history`                           | `roles/logging.viewer`                                                                                                                                                                                                                                                           |
| `metrics get-summary`                                  | `roles/monitoring.viewer`                                                                                                                                                                                                                                                        |
| `metrics get-dashboard`                                | `roles/monitoring.dashboardViewer`                                                                                                                                                                                                                                               |
| `metrics create-dashboard`, `metrics delete-dashboard` | `roles/monitoring.dashboardEditor`                                                                                                                                                                                                                                               |
| `assess` (its IAM check)                               | permission to read the project IAM policy, for example `roles/iam.securityReviewer`                                                                                                                                                                                              |
| `setup`, `teardown`                                    | permission to enable services and to create or delete the resources described in [Setting up and tearing down SGP](#setting-up-and-tearing-down-sgp); for `setup`, when a binding is missing, permission to set the project IAM policy (`roles/resourcemanager.projectIamAdmin`) |

## Updating and removing

`agents-cli extension update sgp` moves the install to the latest commit.

To remove the extension:

```bash
agents-cli extension remove sgp --global
```

## Development

To contribute, follow the repository's
[CONTRIBUTING.md](../../CONTRIBUTING.md). Before sending a change, run these
from this directory (Python 3.11 or newer):

```bash
(cd scripts && python3 -B -m unittest discover -s tests -p '*_test.py')
pyink scripts/                        # settings in pyproject.toml
pylint --rcfile=.pylintrc scripts/
(cd scripts && pyright)               # settings in scripts/pyrightconfig.json
```

To try your changes, install from your clone with
`agents-cli extension add "local@$PWD" --global --yes`, and after each edit
refresh the installed copy with `agents-cli extension update sgp`.

## Vulnerability Rewards Program

Eligibility for the [Google Open Source Software Vulnerability Rewards
Program](https://bughunters.google.com/open-source-security) is determined by
the [Google Open Source Software Vulnerability Reward Program
Rules](https://bughunters.google.com/about/rules/open-source/google-open-source-software-vulnerability-reward-program-rules).

## Disclaimer

This extension is not an official Google product, nor is it part of an
official Google product.

## License

This material is Copyright 2026, Google LLC. The code is open source, and
licensed under the Apache 2.0 license. See the [LICENSE](../../LICENSE) file.

## Google Cloud terms

Use of Google Cloud services accessed through this toolkit — including Agent
Anomaly Detection, Semantic Governance Policy, Cloud Logging, Cloud Trace,
BigQuery, and Cloud Sensitive Data Protection — is governed by their applicable
Google Cloud terms. Standard Google Cloud usage charges apply in your configured
GCP project.

## Support

This extension is open-source software, and is not a supported part of Google
Cloud. For bugs or questions about the extension, open an issue in this
repository. You can also inquire on [the Google Cloud Community forum dedicated
to AI-powered
agents](https://discuss.google.dev/c/google-cloud/cloud-build-ai/cloud-agents/200).
There is no service-level guarantee for responses; we do the best we can!
