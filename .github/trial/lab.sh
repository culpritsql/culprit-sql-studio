#!/bin/bash
# lab.sh <year> <round> [sizes]: what today's statements and other ways to ask for the same cost SQL Server of this year. Without Culprit's own programs,
# only the load program is built, for the overloaded server.
set -u; year=$1; round=$2; sizes=${3:-medium}
out=$RUNNER_TEMP/proofs; mkdir -p "$out"; image=mcr.microsoft.com/mssql/server:$year-latest
nproc; free -g | head -2; grep -m1 "model name" /proc/cpuinfo
(for try in 1 2 3; do docker pull -q "$image" && break; sleep 10; done) > "$out/pull.log" 2>&1 & pulling=$!
(python3 -B - > "$RUNNER_TEMP/build.log" 2>&1 <<'P'
import os, shutil, sys
sys.path.insert(0, "dev")
from read_cost import built
shutil.copy(built(["build", "--locked", "-p", "culprit-mssql-provider", "--example", "mssql_workload"]), os.environ["RUNNER_TEMP"] + "/sessions")
P
) & building=$!
wait $pulling
python3 -B trial/.github/trial/lab.py "$year" "trial/.github/trial/$round.py" "$sizes" "$out" "$RUNNER_TEMP/sessions" $building 2>&1 | tee "$out/lab.log" | cut -c1-400
ended=${PIPESTATUS[0]}; tail -5 "$RUNNER_TEMP/build.log"; exit $ended
