#!/usr/bin/env bash
# Copyright The glsec Authors
# SPDX-License-Identifier: Apache-2.0
#
# Compare or refresh glsec's embedded copies of GitLab CI/CD templates
# (internal/parser/templates, #1580) against gitlab-org/gitlab master.
#
#   embedded-gitlab-templates.sh check    # list the copies that differ; exit 1 if any
#   embedded-gitlab-templates.sh update   # copy master's versions, update TemplateSource
#
# Needs curl and jq. Template content is only written to files, never run.
set -euo pipefail
export LC_ALL=C

dir=internal/parser/templates
src=internal/parser/templates.go
api="https://gitlab.com/api/v4/projects/gitlab-org%2Fgitlab"
mode=${1:-check}

sha=$(curl -fsSL --retry 3 "$api/repository/commits?ref_name=master&per_page=1" | jq -r '.[0].id')
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "no commit id from GitLab" >&2; exit 2; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
changed=0
while IFS= read -r -d '' f; do
  name=${f#"$dir"/}
  url="https://gitlab.com/gitlab-org/gitlab/-/raw/$sha/lib/gitlab/ci/templates/$name"
  if ! curl -fsSL --retry 3 "$url" -o "$tmp/new"; then
    echo "$name: no longer in GitLab"
    changed=1
    continue
  fi
  if ! cmp -s "$f" "$tmp/new"; then
    echo "$name: changed"
    changed=1
    [ "$mode" = update ] && cp "$tmp/new" "$f"
  fi
done < <(find "$dir" -type f -name '*.gitlab-ci.yml' -print0 | sort -z)

if [ "$mode" = update ] && [ "$changed" = 1 ]; then
  sed -i -E "s/^(const TemplateSource = \")[0-9a-f]{40}(\")$/\1$sha\2/" "$src"
fi
[ "$mode" = check ] && [ "$changed" = 1 ] && exit 1
exit 0
