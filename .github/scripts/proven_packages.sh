#!/usr/bin/env bash
# Downloads what dev/packages_alone.py has proven: the newest list of main, and that of the last push of a pull request.
#
#     proven_packages.sh <folder> [<branch> <repository of the branch>]
#
# Only a push to main writes the first list, so a pull request can't pass anything off as proven for main or a release.
# The second one has to come from the same repository: a fork can have a branch with the same name.
set -euo pipefail

newest() { # <folder> <event> <branch> <repository>
  gh api --method GET "repos/$GITHUB_REPOSITORY/actions/workflows/guards.yml/runs" \
      -f event="$2" -f branch="$3" -f status=completed -f per_page=50 \
      --jq '.workflow_runs[] | "\(.id) \(.head_repository.full_name)"' |
    while read -r run repository; do
      # A run that ended early can be without a list.
      if [ "$repository" = "$4" ] && gh run download "$run" --repo "$GITHUB_REPOSITORY" --name proven-packages --dir "$1"; then
        echo "Going on from $2 run $run"
        break
      fi
    done
}

mkdir -p "$1"
newest "$1/main" push main "$GITHUB_REPOSITORY"
if [ -n "${2:-}" ]; then
  newest "$1/branch" pull_request "$2" "$3"
fi
