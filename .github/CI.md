# Continuous integration

This repository uses GitHub Actions. This document explains how CI is set up:
when it runs, what it does, why it is set up this way, what was left out on
purpose, and how to add checks for a new part of the repository.

The repository holds several parts, such as agents-cli extensions in
`agents-cli-extensions/` and the coding agent capture in `coding-agents/`. In
this document, a *part* is any piece of the repository that can have its own
checks. A part may span several directories. Two parts have checks today: the
Semantic Governance extension, in `agents-cli-extensions/semantic-governance/`,
and the coding agent capture, in `coding-agents/`.

## Files

| File | Purpose |
|---|---|
| `.github/workflows/ci.yml` | The workflow. It decides which parts a change affects and runs their checks. |
| `.github/scripts/classify-changes.sh` | The script that decides which parts a change affects. |
| `.github/dependabot.yml` | Keeps the versions of the GitHub Actions used by the workflow current. |
| `.github/CI.md` | This document. |

GitHub reads workflows only from `.github/workflows/` at the root of the
repository. A workflow file in a subdirectory never runs.

## When the workflow runs

The workflow runs on every change to the repository, whichever part the
change touches. It has three triggers:

- `pull_request`: when a pull request is opened or reopened, and each time new
  commits are pushed to it. The run tests the pull request merged into its
  target branch, which is how the code will look after the merge.
- `push`: when commits are pushed to any branch of this repository, including
  `main` after a pull request is merged. A maintainer who pushes a branch here
  gets checks even before opening a pull request. When that branch also has a
  pull request, both triggers fire and the checks run twice. This is accepted.
- `workflow_dispatch`: anyone with write access can start the workflow by hand
  from the Actions tab, for example to re-run the checks.

Pull requests from forks: GitHub turns Actions off in new forks, so a
contributor's pushes to their fork normally run nothing there. The
`pull_request` run for their pull request happens in this repository, and its
result appears on the pull request. For a contributor's first pull request, a
maintainer must approve the run before it starts.

## What the workflow does

The workflow has three kinds of jobs, which run in this order:

1. `classify-changes` decides which parts the change affects.
2. One test job per part runs that part's checks, but only if
   `classify-changes` said the change affects it. Otherwise it is skipped.
   Today there are two: `test-semantic-governance` and
   `test-coding-agents`.
3. `report-result` runs last, always, and reports one pass or fail for the
   whole workflow.

So a change that affects no part with checks runs `classify-changes`,
skips every test job, and passes `report-result` within seconds.

### `classify-changes`

Runs `.github/scripts/classify-changes.sh`, which compares the new commits with their base and lists the files that changed:

- For a pull request, the base is the target branch, so only the pull
  request's own changes count.
- For a push, the base is the commit the branch pointed to before the push.
- When there is no usable base (a manual run, the first push of a new branch,
  or a force push), it treats every part as affected.

For each part it then sets one output, a value of `true` or `false` that
later jobs can read. The parts are listed in the workflow, as arguments to the
script, one argument per part in the form `<output>=<path>[,<path>...]`, where
each path is a directory or a file:

```yaml
run: |
  .github/scripts/classify-changes.sh \
    semantic_governance=agents-cli-extensions/semantic-governance \
    coding_agents=coding-agents
```

An output is `true` when any listed file, or any file under a listed
directory, changed, or when the workflow file or the script changed. A change
to either of those tests every part, because it can affect any of them. A part
whose primary path does not exist yet in the checkout is classified as `false`.

How the value gets to the next job: each job runs on its own machine, so
environment variables and files do not carry over. A step writes
`semantic_governance=true` to the file named by the `$GITHUB_OUTPUT`
variable, the job publishes that value under `outputs:`, and a later job that
lists `classify-changes` under `needs:` reads it as
`needs.classify-changes.outputs.semantic_governance`.

### `test-semantic-governance`

Runs only when `semantic_governance` is `true`. It runs once per Python
version, in parallel, on Python 3.11 and Python 3.14. These appear on a pull
request as `test-semantic-governance (3.11)` and
`test-semantic-governance (3.14)`. All steps run inside
`agents-cli-extensions/semantic-governance/`.

| Step | Python 3.11 | Python 3.14 |
|---|---|---|
| Unit tests (`python -B -m unittest discover -s tests -p '*_test.py'`, from `scripts/`) | yes | yes |
| Format check (`pyink --check scripts/`, settings in `pyproject.toml`) | yes | no |
| Lint (`pylint --rcfile=.pylintrc scripts/`) | yes | no |
| Type check (`pyright`, from `scripts/`, settings in `scripts/pyrightconfig.json`) | yes | no |

Python 3.11 is the oldest version the extension supports, and 3.14 is the
newest Python release. Testing both catches code that needs a newer Python and
code that a newer Python breaks. The format, lint, and type checks give the
same answer on any version, so they run once. When a newer Python is released,
update `"3.14"` in the workflow by hand.

The tools are installed with `pip` at fixed versions (`pyink==26.5.1`,
`pylint==4.1.1`, `pyright==1.1.414`), so results do not change when a tool
releases a new version. Use the same versions locally.

### `test-coding-agents`

Runs only when `coding_agents` is `true`, which is when anything under
`coding-agents/` changed. The part is a Go module, plus the Claude Code mod and
its Node tests in `coding-agents/claude-code/`. It runs twice, in parallel:
once on the Go version in `coding-agents/go.mod` (the oldest supported) with
Node 22, and once on Go 1.27.x with Node 24. These appear on a pull request as
`test-coding-agents (go.mod, 22)` and `test-coding-agents (1.27.x, 24)`. All
steps run inside `coding-agents/`.

| Step | What it runs |
|---|---|
| Format check | `gofmt -l .`, which must print nothing; on failure it prints the files and `gofmt -d .` |
| Vet | `go vet ./...` |
| Go tests | `scripts/check-coverage.sh`: every package's tests with `-race`, each at 100% statement coverage (the conformance checker, `cmd/awm-verify` and `internal/verify`, is exempt) |
| Mod tests | `npm test` in `claude-code/`: Node's built-in test runner, at 100% line, branch and function coverage |

The Go tests run with `GOFLAGS=-count=1`, so Go never reuses a cached test
result. `setup-go` restores Go's build cache, and a cached result would hide
changes Go doesn't track, such as a stray file that the release test, which
runs `scripts/release.sh`, would find in the marketplace.

Node 22 and 24 are both LTS lines. No step installs a tool: the checks
use only the Go toolchain and Node's built-in test runner. When a newer Go or
Node is released, update `1.27.x` or `24` in the workflow by hand.

### `report-result`

Runs after every other job, always, and reads their results. It passes when
each of them passed or was skipped, and fails when any of them failed or was
cancelled.

### Permissions

The workflow requests only `contents: read`, and the checkout steps do not
keep the access token (`persist-credentials: false`). The workflow uses no
secrets.

## The required check

`report-result` is the one check required for merging to `main`. This is a
repository setting (Settings, then Branches or Rules), not part of the
workflow file. GitHub offers a check name in that setting only after the check
has run at least once.

A required check must report a result on every pull request, or the pull
request cannot be merged. Test jobs are skipped on changes that do not affect
their part, so they cannot be the required checks. `report-result` runs
on every change and reports under one fixed name. This follows GitHub's
documented advice for required checks that depend on other jobs: use `needs:`
together with `if: always()`.

Because `report-result` already fails when any other job fails, no other check
needs to be required, and the setting does not change when parts are
added.

## Pinned actions and Dependabot

The workflow refers to each action by a full commit SHA, with the version as a
comment:

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
```

A version tag such as `v7` can be moved to different code by the action's
owner, or by anyone who takes over the owner's account, and the workflow would
run that code without any change in this repository. A commit SHA cannot be
moved. This has happened in practice: in March 2025 the tags of the action
`tj-actions/changed-files` were moved to code that printed secrets into public
CI logs.

A pinned SHA does not pick up new versions by itself. `.github/dependabot.yml`
has Dependabot check weekly for new versions of the actions that the workflow
uses and open a pull request that updates the SHA and the version comment.
Such a pull request changes the workflow file, so every part's checks run
on it.

The workflow uses only actions maintained by GitHub (`actions/checkout`,
`actions/setup-python`, `actions/setup-go` and `actions/setup-node`).
`classify-changes` compares commits with `git diff` in a shell script instead
of using a third-party action.

## What was deliberately not used

- **A nightly scheduled run.** A schedule re-runs the checks with no new
  commits, which mainly catches breakage from outside, such as a new tool
  version. The tools here are pinned, so there is little to catch.
- **`paths:` filters on the triggers.** A workflow skipped by a path filter
  reports nothing, so its required check would stay pending and block every
  pull request that the filter excludes. `classify-changes` decides instead,
  and the workflow always reports.
- **A `branches:` filter on `push`.** Limiting `push` to `main` would avoid the
  duplicate run on branches that have a pull request, but a maintainer's branch
  pushed without a pull request would get no checks.
- **One workflow file per part.** Separate files would keep each
  part's CI independent, but would repeat the classifying job in every
  file and add one required check per part, each of which must be added
  to the repository settings. One file with one required check is simpler to
  maintain.
- **Third-party actions.** See the previous section.
- **Hash checking for the `pip` tools.** The tools are pinned by version only.
  Hash checking would also need hashes for every package the tools depend on,
  and the workflow has read-only access and no secrets.

## Adding checks for a new part

Edit `.github/workflows/ci.yml` in four places. The script does not change. The repository settings do not
change, because the required check stays `report-result`.

1. **Name the part's output.** In `classify-changes`, under `outputs:`,
   add a line for it. Use lowercase letters and underscores, for example
   `my_part: ${{ steps.classify.outputs.my_part }}`.
2. **Say which files belong to it.** In the `classify` step, add one
   argument to the script, `my_part=<path>[,<path>...]`, listing every
   directory and file that belongs to the part, separated by commas. The
   output is `true` if any of them changed. When a part's files move,
   update its argument, or its checks stop running for changes in the new
   location.
3. **Add its test job.** Add a job named `test-<part>`, with
   `needs: classify-changes` and
   `if: needs.classify-changes.outputs.my_part == 'true'`. Put the
   part's checks in its steps. Pin any tool it installs to a fixed
   version, and pin any new action to a commit SHA (see above).
4. **Include it in the result.** Add the job's name to the `needs:` list of
   `report-result`.

### Example: another agents-cli extension

For an extension in `agents-cli-extensions/anomaly-detection/`:

```yaml
# 1. under classify-changes: outputs:
anomaly_detection: ${{ steps.classify.outputs.anomaly_detection }}
```

```yaml
# 2. in the classify step
run: |
  .github/scripts/classify-changes.sh \
    semantic_governance=agents-cli-extensions/semantic-governance \
    coding_agents=coding-agents \
    anomaly_detection=agents-cli-extensions/anomaly-detection
```

3. Copy `test-semantic-governance` to a new job `test-anomaly-detection`,
   change its `if:` to read `outputs.anomaly_detection`, and change the
   directories in its `working-directory` settings.
4. Change `report-result` to
   `needs: [classify-changes, test-semantic-governance, test-coding-agents, test-anomaly-detection]`.

Keep the existing parts' arguments and jobs. A part left out of the script's
arguments gets no output, so its test job is skipped on every change, and
`report-result` counts a skipped job as passing.

### Other changes

- **Another check for an existing part:** add a step to its test job. If
  the step's result does not depend on a matrix value such as the Python
  version, limit it with an `if:` so it runs once.
- **Another Python version** for the Semantic Governance extension: add it to
  `matrix.python-version` in `test-semantic-governance`.
