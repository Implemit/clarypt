#!/usr/bin/env bash
# Fails if any tracked file or commit message in the range carries AI attribution.
# All work in this repository is authored by Implemit Pty Ltd.
set -euo pipefail

pattern='(co-authored-by:.*(claude|anthropic|openai|copilot|chatgpt|gpt-)|generated (with|by) (claude|chatgpt|copilot|an? ai)|noreply@anthropic\.com|🤖 generated)'

status=0
if git grep -n -I -i -E "$pattern" -- . ':!scripts/check-attribution.sh'; then
  echo "AI attribution found in tracked files." >&2
  status=1
fi

range="${1:-}"
if [ -n "$range" ]; then
  if git log --format='%H%n%B' "$range" | grep -i -E "$pattern"; then
    echo "AI attribution found in commit messages ($range)." >&2
    status=1
  fi
fi
exit $status
