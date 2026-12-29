#!/usr/bin/env bash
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

# Decides which parts of the repository a push or pull request changed.
# Used by the classify-changes job in .github/workflows/ci.yml; see
# .github/CI.md.
#
# Usage: classify-changes.sh <output>=<path>[,<path>...] ...
#
# Each argument is one part: an output name and the files and directories
# that belong to the part. For each part, appends <output>=true to
# $GITHUB_OUTPUT when any of its paths changed, and <output>=false
# otherwise. A change to the CI workflow or to this script counts as a
# change to every part.
#
# Reads EVENT (the GitHub event name) and BEFORE (for a push, the commit the
# branch pointed to before the push) from the environment.

set -euo pipefail

ci_files='\.github/workflows/ci\.yml|\.github/scripts/classify-changes\.sh'

# A pull request is checked out as a merge commit, so its first parent is
# the target branch and the diff is the pull request's own change.
case "${EVENT:-}" in
pull_request) base="HEAD^1" ;;
push) base="${BEFORE:-}" ;;
*) base="" ;;
esac

# No usable base (manual run, new branch, force push): every part changed.
if [ -z "$base" ] || ! git cat-file -e "$base^{commit}" 2>/dev/null; then
  changed="*"
else
  changed="$(git diff --name-only "$base" HEAD)"
fi

# classify <output> <paths>: <paths> is a comma-separated list of files and
# directories. Writes <output>=true when any of them, or a CI file, changed
# and the part's primary path exists in the checkout.
classify() {
  local output="$1" pattern="$ci_files" path
  local -a paths
  IFS=',' read -ra paths <<<"$2"

  if [ ! -e "${paths[0]}" ]; then
    echo "$output=false" >>"$GITHUB_OUTPUT"
    return
  fi

  for path in "${paths[@]}"; do
    pattern="$pattern|${path//./\\.}(/.*)?"
  done

  if [ "$changed" = "*" ] || grep -qxE "($pattern)" <<<"$changed"; then
    echo "$output=true" >>"$GITHUB_OUTPUT"
  else
    echo "$output=false" >>"$GITHUB_OUTPUT"
  fi
}

for part in "$@"; do
  if [[ "$part" != ?*=?* ]]; then
    echo "classify-changes.sh: expected <output>=<path>[,<path>...], got '$part'" >&2
    exit 2
  fi
  classify "${part%%=*}" "${part#*=}"
done
