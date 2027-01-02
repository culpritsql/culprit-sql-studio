#!/bin/bash
# named.sh <test's path after bindings::mssql::> [<fixture>...]: see named_job.py.
python3 -B trial/.github/trial/named_job.py "$@"; ended=$?; mkdir -p "$RUNNER_TEMP/proofs"; cp out/live.txt "$RUNNER_TEMP/proofs/"; exit $ended
