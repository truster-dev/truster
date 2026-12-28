#!/usr/bin/env bash
# Truster <https://truster.dev>
# Copyright The Truster Authors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

root="$RUNNER_TEMP/tf-sync"
headline="Sync truster-dev/truster $RELEASE_TAG (${GITHUB_SHA:0:8})"
mkdir -p "$root"
publish=()

# Check both repositories for conflicts before writing to either one.
for provider in aws google; do
  repo="truster-dev/terraform-$provider-truster"
  gh repo clone "$repo" "$root/$provider" -- --branch main --single-branch
  cd "$root/$provider"
  rsync -a --delete --exclude .git/ "$RUNNER_TEMP/generated/$provider/" ./
  git add --all
  tag_ref=$(git ls-remote --tags origin "refs/tags/$RELEASE_TAG")
  parent=$(git rev-parse HEAD)
  previous=$(git log -1 --fixed-strings --grep="$headline" --format=%H)
  if [[ -z $tag_ref && -n $previous && $previous != "$parent" ]]; then
    echo "::error::$repo advanced past untagged release commit $previous; inspect before retrying"
    exit 1
  fi
  if git diff --cached --quiet HEAD; then
    # Only finish a missing tag for this release, never tag an unchanged
    # module just because another Truster version was released.
    if [[ -n $tag_ref || -z $previous ]]; then
      echo "No module changes to publish for $repo"
      continue
    fi
  elif [[ -n $tag_ref || -n $previous ]]; then
    echo "::error::$repo already has a tag or commit for $RELEASE_TAG with a different module"
    exit 1
  else
    # GraphQL represents renames as a deletion and an addition. Read the
    # staged blobs, including dotfiles, without putting their contents in argv.
    git diff --cached --no-renames --name-status -z HEAD |
      while IFS= read -r -d '' status && IFS= read -r -d '' path; do
        if [[ $status == D ]]; then
          jq -n --arg path "$path" '{path: $path}'
        else
          git show ":$path" | base64 -w0 | jq -Rs --arg path "$path" '{path: $path, contents: .}'
        fi
      done | jq -s --arg repo "$repo" --arg parent "$parent" --arg headline "$headline" '{
        query: "mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { commit { oid } } }",
        variables: {input: {
          branch: {repositoryNameWithOwner: $repo, branchName: "main"}, expectedHeadOid: $parent,
          message: {headline: $headline},
          fileChanges: {additions: map(select(has("contents"))), deletions: map(select(has("contents") | not))}
        }}
      }' > "$root/$provider.json"
  fi
  publish+=("$provider")
done

for provider in "${publish[@]}"; do
  repo="truster-dev/terraform-$provider-truster"
  cd "$root/$provider"
  tree=$(git write-tree)
  if [[ -f $root/$provider.json ]]; then
    commit=$(gh api graphql --input "$root/$provider.json" | jq -er '.data.createCommitOnBranch.commit.oid')
  else
    commit=$(git rev-parse HEAD)
  fi
  gh api "repos/$repo/commits/$commit" | jq -e --arg tree "$tree" --arg headline "$headline" '
    .author.login == "truster-tf-module-sync[bot]" and .commit.verification.verified == true and
    .commit.tree.sha == $tree and (.commit.message | split("\n")[0]) == $headline
  ' >/dev/null || { echo "::error::Expected a verified sync App commit in $repo"; exit 1; }

  tag=$(gh api "repos/$repo/git/tags" -f tag="$RELEASE_TAG" -f message="$headline" \
    -f object="$commit" -f type=commit | jq -er .sha)
  gh api --silent -X POST "repos/$repo/git/refs" -f ref="refs/tags/$RELEASE_TAG" -f sha="$tag"
  echo "Published $repo $RELEASE_TAG"
done
