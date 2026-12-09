#!/usr/bin/env bash

set -euo pipefail

tag="$1"
release_commit="$2"

if ! git show "${release_commit}:CHANGELOG.md" | awk -v tag="$tag" '
  !found && $0 == "## " tag { found=1; next }
  found && /^## / { done=1 }
  found && !done {
    if (/[^[:space:]]/) nonempty=1
    print
  }
  END { if (!nonempty) exit 1 }
'; then
  echo "::error::CHANGELOG.md at $release_commit is missing release notes for $tag." >&2
  exit 1
fi
