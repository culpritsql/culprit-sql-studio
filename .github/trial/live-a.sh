#!/bin/bash
# live-a.sh: the live tests that part a) adds or changes, by name, on four releases.
set -u; out=$RUNNER_TEMP/proofs; mkdir -p "$out"; python3 -B trial/.github/trial/live_a_job.py "$out"
