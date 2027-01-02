#!/bin/bash
# measure-part.sh <year> <part>: what these reads cost SQL Server of this year as the code sends them, on servers of their
# own. Each size is a step, and the script writes its file after every stage: proofs/<step>.json, .log and measured_cost.json after it.
# No step starts after three hours, and none runs past three hours and twenty minutes, so that the job can still hand over what it found.
set -u; year=$1; part=$2; failed=0
# <part>-small, -medium or -large: only this size, so that a job is short and reports by itself.
case $part in *-small|*-medium|*-large) SIZES=${part##*-}; part=${part%-*} ;; esac
out=$RUNNER_TEMP/proofs; mkdir -p "$out"; bin=$RUNNER_TEMP/bin; mkdir -p "$bin"
recorded=crates/engines/mssql/knowledge/src/capture_recipes/measured_cost.json
image=mcr.microsoft.com/mssql/server:$year-latest
nproc; free -g | head -2; grep -m1 "model name" /proc/cpuinfo; df -h . | tail -1
(for try in 1 2 3; do docker pull -q "$image" && break; sleep 10; done) > "$out/pull.log" 2>&1 & pulling=$!
python3 -B - "$bin" > "$RUNNER_TEMP/build.log" 2>&1 <<'P' || { tail -60 "$RUNNER_TEMP/build.log"; exit 1; }
import shutil, sys
sys.path.insert(0, "dev")
from read_cost import built
shutil.copy(built(["test", "--locked", "-p", "culprit-provider-roster", "--lib", "--no-run"]), sys.argv[1] + "/harness")
shutil.copy(built(["build", "--locked", "-p", "culprit-mssql-provider", "--example", "mssql_workload"]), sys.argv[1] + "/sessions")
P
rm -rf target; wait $pulling; cat "$out/pull.log"; echo "$(date +%H:%M) built, $(df -h . | tail -1 | awk '{print $4}') free"
script=dev/measure_investigations.py; began=$SECONDS
step() { local name=$1; shift; echo "## $(date +%H:%M) $name: $*"
  [ $((SECONDS - began)) -lt 10800 ] || { echo "no time left"; failed=1; return 1; }
  timeout $((12000 - SECONDS + began)) python3 -B $script "$out/$name.json" --image "$image" --harness "$bin/harness" --sessions "$bin/sessions" "$@" > "$out/$name.log" 2>&1; local ended=$?
  grep -vE "^\s*$" "$out/$name.log" | cut -c1-600 | tail -70; cp "$recorded" "$out/$name-measured_cost.json"; echo "exit $ended"
  # That a read waited for query memory and reserved none is a hint for whoever enters its numbers. It's no fault of the run.
  if [ $ended = 1 ] && grep -q "measured after" "$out/$name.log" && [ -z "$(sed '1,/measured after/d' "$out/$name.log" | grep -v "waited behind others for query memory and never reserved any" | grep -v '^\s*$')" ]; then
    echo "only the hint about query memory"; ended=0; fi
  [ $ended = 0 ] || failed=1; return $ended; }
# A script that broke breaks in every other step too.
of_sizes() { step $2-rehearsal --sizes small --rounds 1 --reads $1; grep -q "^Traceback" "$out/$2-rehearsal.log" && { failed=1; return 1; }
  for size in ${SIZES:-medium small large}; do step $2-$size --sizes $size --record --reads $1; done; }
case $part in
lists) of_sizes mssql.tables,mssql.indexes,mssql.statistics,mssql.columns lists ;;
tables) of_sizes mssql.tables,mssql.indexes tables ;;
columns) of_sizes mssql.statistics,mssql.columns columns ;;
# Without mssql.index-operations and mssql.missing-indexes: their statements are those of run 53137807553, and they aren't read in parts.
keys) of_sizes mssql.foreign-keys,mssql.check-constraints,mssql.triggers,mssql.partitions keys ;;
# Its text changed after run 53137807553.
partitions) of_sizes mssql.partitions partitions ;;
pages) of_sizes mssql.focused-page-wait,mssql.focused-shared-tempdb-page-wait,mssql.focused-page-task-holders,mssql.focused-page-wait-writers,mssql.page-wait-targets,mssql.page-wait-tasks,mssql.shared-tempdb-page-wait-targets,mssql.task-space pages ;;
compiler) of_sizes mssql.focused-compiler-admission,mssql.focused-shared-compiler-admission compiler ;;
# Their text changed after run 53137807553 too.
changed) of_sizes mssql.tables,mssql.indexes changed ;;
more-lists) of_sizes mssql.foreign-keys,mssql.check-constraints,mssql.triggers,mssql.partitions,mssql.index-operations,mssql.missing-indexes more-lists ;;
# Each of the two gives the server its group itself, so none of them finds the server of the other.
# The counters of the indexes, in parts.
operations) of_sizes mssql.index-operations operations ;;
# The two that went back in hand-in 1, in parts of 200 and only where they failed (lead, 2027-01-01): start-measure.sh ... foreign-keys <commit> 2017, and
# check-constraints <commit> 2025.
foreign-keys) SIZES=${SIZES:-"medium large"} of_sizes mssql.foreign-keys foreign-keys ;;
check-constraints) SIZES=${SIZES:-"medium large"} of_sizes mssql.check-constraints check-constraints ;;
# One read of each group with the shared first question in two small steps (lead, 2 January), and blocking, which has limits of its own: 1,000 data reads
# and 2,778 bytes of log.
aside) SIZES=${SIZES:-medium} of_sizes mssql.tables,mssql.foreign-keys,mssql.missing-indexes,mssql.query-compilation,mssql.blocking,mssql.activity,mssql.current-request-work,mssql.focused-page-wait aside ;;
# The reads that part a) changed and that have numbers, and the two about a page that still need some.
a-reads) SIZES=${SIZES:-"small medium"} of_sizes mssql.page-wait-tasks,mssql.focused-page-task-holders,mssql.focused-page-wait-writers,mssql.current-request-work,mssql.focused-page-wait,mssql.focused-shared-tempdb-page-wait a-reads ;;
copies) of_sizes mssql.replication replication; of_sizes mssql.readable-secondary-recovery copy ;;
*) echo "no part $part"; exit 1 ;;
esac
exit $failed
