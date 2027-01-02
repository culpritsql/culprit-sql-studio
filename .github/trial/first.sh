#!/bin/bash
# first.sh: the branch of the shared first question: its unit tests, the new fingerprints and the live comparison on four releases.
set -u; out=$RUNNER_TEMP/proofs; mkdir -p "$out"; python3 -B trial/.github/trial/first_job.py "$out"
