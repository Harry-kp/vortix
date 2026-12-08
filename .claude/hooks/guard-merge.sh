#!/usr/bin/env bash
# PreToolUse guard for Bash: Claude never merges a release or proposal PR, never merges
# with --auto or --admin (those merges are the maintainer's), and merges a fork PR only
# pinned to the reviewed commit. Exit 2 blocks the call.
cmd=$(jq -r '.tool_input.command // empty')
[[ $cmd == *"gh pr merge"* ]] || exit 0
if [[ $cmd == *--auto* || $cmd == *--admin* ]]; then
    echo "Blocked: no --auto or --admin merges; merge only after every check passes." >&2
    exit 2
fi
ref=$(sed -E 's/.*gh pr merge//' <<<"$cmd" | tr ' ' '\n' | grep -v '^-' | grep -m1 -E '^[0-9]+$|^https://')
if ! pr=$(gh pr view $ref --json labels,isCrossRepository \
    -q '.labels[].name, (select(.isCrossRepository) | ":fork")' 2>/dev/null); then
    echo "Blocked: could not read the PR's labels, so the merge is not allowed." >&2
    exit 2
fi
if grep -qxE 'release|proposal' <<<"$pr"; then
    echo "Blocked: PRs labelled release or proposal are merged by the maintainer only." >&2
    exit 2
fi
if grep -qx ':fork' <<<"$pr" && [[ $cmd != *--match-head-commit* ]]; then
    echo "Blocked: merge a fork PR with --match-head-commit <the SHA you reviewed>." >&2
    exit 2
fi
exit 0
