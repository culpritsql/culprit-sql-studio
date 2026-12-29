#!/usr/bin/env bash
# Runs a command beside the next steps of a job, for what mostly waits or uses a single thread.
#
#     beside.sh start <name> <command> [<argument>...]
#     beside.sh wait <name>                               # prints what it said, and ends as it ended
set -euo pipefail
log="$RUNNER_TEMP/beside-$2"
case "$1" in
  start)
    : > "$log"
    (status=0; "${@:3}" || status=$?; echo "$status" > "$log.status") >> "$log" 2>&1 < /dev/null &
    ;;
  wait)
    test -f "$log" || { echo "$2 was never started" >&2; exit 1; }
    until [ -s "$log.status" ]; do sleep 0.2; done
    cat "$log"
    exit "$(cat "$log.status")"
    ;;
esac
