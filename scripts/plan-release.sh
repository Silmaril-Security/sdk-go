#!/usr/bin/env bash

set -euo pipefail

version="$(tr -d '[:space:]' < VERSION)"
tag="v${version}"
release_commit="$GITHUB_SHA"

if [[ ! "$version" =~ ^(0|[1-9][0-9]*)\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$ ]]; then
  echo "::error::Invalid VERSION: $version"
  exit 1
fi

prerelease=false
if [[ "$version" == *-* ]]; then
  prerelease=true
fi

set +e
git ls-remote --exit-code --tags origin "refs/tags/${tag}" >/dev/null
lookup_status=$?
set -e

case "$lookup_status" in
  0)
    git fetch --no-tags origin "+refs/heads/main:refs/remotes/origin/main" \
      "refs/tags/${tag}:refs/tags/${tag}"
    release_commit="$(git rev-parse --verify "refs/tags/${tag}^{commit}")"
    if ! git merge-base --is-ancestor "$release_commit" refs/remotes/origin/main; then
      echo "::error::Tag $tag does not point to a commit on origin/main."
      exit 1
    fi
    tagged_version="$(git show "${release_commit}:VERSION" | tr -d '[:space:]')"
    if [[ "$tagged_version" != "$version" ]]; then
      echo "::error::Tag $tag does not match the VERSION at $release_commit."
      exit 1
    fi

    create_tag=false
    # This workflow creates the release only after the module proxy check.
    # Only an explicit HTTP 404 means it should attempt finalization again.
    if release_response="$(gh api --include "repos/${GITHUB_REPOSITORY}/releases/tags/${tag}")"; then
      should_release=false
      echo "Release $tag already exists; skipping."
    elif [[ "$release_response" =~ ^HTTP/[^[:space:]]+[[:space:]]404([[:space:]]|$) ]]; then
      should_release=true
      echo "Tag $tag points to verified main commit $release_commit; reconciling release."
    else
      echo "::error::Unable to determine whether GitHub release $tag exists."
      exit 1
    fi
    ;;
  2)
    should_release=true
    create_tag=true
    echo "Tag $tag does not exist; releasing."
    ;;
  *)
    echo "::error::Unable to inspect remote tag $tag (git ls-remote exited $lookup_status)."
    exit "$lookup_status"
    ;;
esac

major="${version%%.*}"
module_snapshot="$(mktemp -d)"
trap 'rm -f "$module_snapshot/go.mod"; rmdir "$module_snapshot"' EXIT
git show "${release_commit}:go.mod" > "$module_snapshot/go.mod"
module_path="$(cd "$module_snapshot" && GOWORK=off go list -m -f '{{.Path}}')"
module_tail="${module_path##*/}"
if [[ "$major" == 0 || "$major" == 1 ]]; then
  if [[ "$module_tail" =~ ^v[0-9]+$ ]]; then
    echo "::error::VERSION $version requires a module path without a major suffix: $module_path"
    exit 1
  fi
elif [[ "$module_tail" != "v$major" ]]; then
  echo "::error::VERSION $version requires the /v$major module path suffix: $module_path"
  exit 1
fi

{
  echo "should_release=${should_release}"
  echo "create_tag=${create_tag}"
  echo "version=${version}"
  echo "tag=${tag}"
  echo "prerelease=${prerelease}"
  echo "module_path=${module_path}"
  echo "release_commit=${release_commit}"
} >> "$GITHUB_OUTPUT"
