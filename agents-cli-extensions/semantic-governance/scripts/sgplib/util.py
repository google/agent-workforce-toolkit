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

"""Generic helpers shared across the SGP CLI scripts."""

from __future__ import annotations

import re
from typing import Any


def dig(obj: Any, *keys: str) -> Any:
  """Walks nested dicts tolerantly, trying camelCase and snake_case keys.

  Each positional key may be given in either case; both the given key and its
  camel/snake counterpart are attempted at each level. Only dict mappings are
  traversed; list indexing is not supported, and encountering a list or
  non-dict intermediate value returns None.

  Args:
    obj: The starting object (usually a dict).
    *keys: The path of keys to follow.

  Returns:
    The nested value, or None if any key along the path is missing or non-dict.
  """
  cur = obj
  for key in keys:
    if not isinstance(cur, dict):
      return None
    # Ordered, so the key exactly as given wins when both spellings exist.
    variants = dict.fromkeys((key, _to_camel(key), _to_snake(key)))
    found = None
    for variant in variants:
      if variant in cur:
        found = cur[variant]
        break
    cur = found
  return cur


def _to_camel(name: str) -> str:
  head, *rest = name.split("_")
  return head + "".join(word.capitalize() for word in rest)


def _to_snake(name: str) -> str:
  out = []
  for ch in name:
    if ch.isupper():
      out.append("_")
      out.append(ch.lower())
    else:
      out.append(ch)
  return "".join(out)


_ID_REGEX = re.compile(r"^[a-z][a-z0-9-]{0,62}$")


def validate_resource_id(resource_id: str) -> bool:
  """Validates a GCP resource ID segment according to standard API rules.

  Must be 1-63 characters, lowercase letters, digits, and hyphens, and start
  with a letter.

  Args:
    resource_id: The candidate resource ID string.

  Returns:
    True if valid, False otherwise.
  """
  return bool(_ID_REGEX.match(resource_id)) and not resource_id.endswith("-")


def slugify(name: str, prefix: str = "item") -> str:
  """Derives a valid resource ID from a display name.

  Ensures lowercase, letters/digits/hyphens only, starting with a letter,
  at most 63 characters, and not ending with a hyphen.

  Args:
    name: The display name to derive from.
    prefix: Prefix to use if the derived slug starts with a digit or hyphen.

  Returns:
    A valid resource ID string.
  """
  slug = re.sub(r"[^a-z0-9-]+", "-", name.strip().lower()).strip("-")
  if not slug or not slug[0].isalpha():
    slug = f"{prefix}-{slug}" if slug else prefix
  slug = slug[:63].rstrip("-")
  return slug or prefix
