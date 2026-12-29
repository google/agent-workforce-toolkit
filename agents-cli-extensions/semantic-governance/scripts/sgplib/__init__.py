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

"""Shared library for the SGP setup assessor and CLI extension.

Modules:
  gcp                    -- authenticated REST + gcloud helpers.
  report                 -- a small PASS/FAIL/WARN reporting framework.
  context                -- CLI argument parsing and the shared run Context.
  discovery              -- discovers live SGP/Agent Gateway topology.
  assessment_remediation -- remediation hints for failed assessment checks.
  runner                 -- runs checks and emits the report.
  timespec               -- relative and RFC3339 time-window parser.

The checks intentionally verify *internal consistency* of a live setup (does
the DNS name the extension calls resolve to the PSC endpoint IP, etc.) rather
than matching the specific resource names produced by any one setup script.
"""
