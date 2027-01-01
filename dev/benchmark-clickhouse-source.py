#!/usr/bin/env python3
"""Compare two baseline SQL catalogs under the provider's limits on the same disposable ClickHouse node."""
import argparse
import json
from pathlib import Path
import re
import runpy
import subprocess

smoke = runpy.run_path(str(Path(__file__).with_name("smoke-clickhouse-source.py")))
SQL = smoke["SQL"]
# What a capture of a database always asks for. The reads that explain what the others have found come last, if at all.
LIST = re.compile(r'include_str!\("sql/(\w+)\.sql"\)[^;]*?\basked_for: &\[RecipeKind::Operational\b[^;]*?\bturn: Turn::(?!Last\b)')
PRESSURE_MINIMA = {
    "ExternalSortCompressedBytes": 64 << 20,
    "ExternalAggregationCompressedBytes": 64 << 20,
    "ExternalJoinCompressedBytes": 64 << 20,
    "ExternalDistinctCompressedBytes": 64 << 20,
    "ExternalSetCompressedBytes": 64 << 20,
    "ExternalPackedPartWriterCompressedBytes": 64 << 20,
    "MemoryOvercommitWaitTimeMicroseconds": 1_000_000,
    "GlobalThreadPoolJobWaitTimeMicroseconds": 1_000_000,
    "ConcurrencyControlWaitMicroseconds": 1_000_000,
    "GlobalThreadPoolLockWaitMicroseconds": 1_000_000,
    "RWLockReadersWaitMilliseconds": 1000,
    "RWLockWritersWaitMilliseconds": 1000,
}
EVENTS = "UserTimeMicroseconds,SystemTimeMicroseconds,OSCPUWaitMicroseconds,OSIOWaitMicroseconds,SelectedParts,SelectedMarks,ExternalAggregationWritePart,ExternalSortWritePart,DiskReadElapsedMicroseconds,NetworkReceiveElapsedMicroseconds"


def populate(db, count, families):
    db.run("CREATE DATABASE orders")
    db.run("CREATE TABLE orders.events(n UInt64) ENGINE=MergeTree ORDER BY n")
    db.run("INSERT INTO orders.events VALUES (1)")
    db.run("SYSTEM FLUSH LOGS")
    db.run("CREATE DATABASE bench")
    db.run("CREATE TABLE bench.query_log AS system.query_log ENGINE=MergeTree ORDER BY (event_date, event_time)")
    db.run(f"""INSERT INTO bench.query_log (event_date,event_time,event_time_microseconds,query_start_time_microseconds,
        type,query,normalized_query_hash,databases,is_initial_query,query_id,query_duration_ms,read_rows,read_bytes,
        result_rows,memory_usage,tables,ProfileEvents)
        SELECT today(), now()-10, now64(6)-10, now64(6)-11, 'QueryFinish', concat('SELECT count() FROM events WHERE n=',toString(number)),
        number%{families}, ['orders'], 1, toString(number), if(number%100=0,2000,number%250), number%4000, number%40000,
        1, (number%512)*1024, ['orders.events'], map('UserTimeMicroseconds',number%80000,'SystemTimeMicroseconds',number%4000,
        'SelectedMarks',number%32,'ExternalSortCompressedBytes',if(number%100=0,70000000,0))
        FROM numbers({count})""")


def catalog(ref):
    directory = SQL.relative_to(Path(__file__).resolve().parents[1]).as_posix()
    if ref:
        paths = subprocess.check_output(
            ["git", "ls-tree", "--name-only", "-r", ref, "--", directory], text=True,
        ).splitlines()
        if not paths:
            raise ValueError(f"No ClickHouse SQL catalog at {ref}")
        names = [Path(path).name for path in paths]
    else:
        names = [path.name for path in SQL.glob("*.sql")]

    def read(name):
        path = SQL / f"{name}.sql"
        if not ref:
            return path.read_text()
        return subprocess.check_output(["git", "show", f"{ref}:{directory}/{name}.sql"], text=True)
    lists = [name for path in sorted(SQL.parent.glob("*.rs")) for name in LIST.findall(path.read_text())]
    readers = [name for name in lists if f"{name}.sql" in names]
    return [(name, read(name).replace("system.query_log", "bench.query_log")) for name in readers]


def verify_rankings(db, sql, params):
    # Each winner is outside the other four metrics' top five. Aggregate elapsed is dominated by many short runs.
    db.run("CREATE TABLE bench.ranking AS bench.query_log ENGINE=MergeTree ORDER BY (event_date,event_time)")
    db.run("""INSERT INTO bench.ranking (event_date,event_time,event_time_microseconds,query_start_time_microseconds,
      type,query,normalized_query_hash,databases,is_initial_query,query_id,query_duration_ms,read_bytes,memory_usage,ProfileEvents)
      SELECT today(),now()-10,now64(6)-10,now64(6)-11,'QueryFinish','SELECT 1',family,['orders'],1,toString(number),
        multiIf(family=10,200,family=11,1000,5), if(family=12,1000000,1), if(family=13,1000000,1),
        map('UserTimeMicroseconds',if(family=14,1000000,1))
      FROM (SELECT number, if(number<20,10,number-9) AS family FROM numbers(34))""")
    query = sql.replace("bench.query_log", "bench.ranking")
    settings = [p for p in params if not p.startswith("--param_row_limit=")]
    rows = db.run(query+" FORMAT JSONEachRow", *settings, "--param_row_limit=5").stdout.splitlines()
    winners = {int(json.loads(row)["family"]) for row in rows}
    if winners != {10,11,12,13,14}:
        raise AssertionError(f"Independent family rankings returned {winners}")


def verify_pressure(db, sql, params, count):
    rows = [json.loads(line) for line in db.run(sql + " FORMAT JSONEachRow", *params).stdout.splitlines()]
    assert len(rows) == min(129, (count + 99) // 100)
    assert all(row["event"] == "ExternalSortCompressedBytes" and int(row["value"]) == 70_000_000
               and int(row["request"]["query_id"]) % 100 == 0 for row in rows)


def reader_settings(db, catalogs):
    bounds = db.run("SELECT toString(now64(6)-INTERVAL 15 MINUTE), toString(now64(6)), toString(now64(6)-INTERVAL 30 MINUTE), intDiv(toUnixTimestamp(now()), 300) - 1").stdout.strip().split("\t")
    params = ["--database=orders","--readonly=1","--max_threads=1","--max_memory_usage=134217728",
              "--max_bytes_to_read=805306368","--max_rows_to_read=30000000","--max_execution_time=8",
              "--param_endpoint_labels=", "--param_row_limit=129","--param_text_bytes=4096", "--param_cut_text=" + smoke["CUT_TEXT"],
              "--param_culprit_id_pattern=^culprit-[0-9a-f]{32}$", "--param_window_minutes=15",
              "--param_slow_ms=1000", "--param_min_runs=5", "--param_factor=2", "--param_delta_ms=1000",
              "--param_least_failures=5", "--param_per_thousand=10", f"--param_first_part={bounds[3]}",
              "--param_min_duration_ms=1000", "--param_pressure_events=" + ",".join(PRESSURE_MINIMA),
              "--param_pressure_minima=" + ",".join(map(str, PRESSURE_MINIMA.values())),
              f"--param_since={bounds[0]}", f"--param_until={bounds[1]}", f"--param_compared_since={bounds[2]}"]
    return {
        label: params + ["--param_profile_events=" + (EVENTS + "," + ",".join(PRESSURE_MINIMA)
                          if "execution_pressure" in dict(readers) else EVENTS)]
        for label, readers in catalogs.items()
    }


def benchmark(args):
    catalogs = {"before": catalog(args.baseline), "after": catalog(None)}
    with smoke["server"](args.image, False) as db:
        populate(db, args.rows, args.families)
        settings = reader_settings(db, catalogs)
        verify_rankings(db,dict(catalogs["after"])["workload"],settings["after"])
        verify_pressure(db, dict(catalogs["after"])["execution_pressure"], settings["after"], args.rows)
        for iteration in range(args.rounds + 1):
            for label in (["before","after"] if iteration % 2 else ["after","before"]):
                for name, sql in catalogs[label]:
                    identity = f"chbench/{label}/{iteration}/{name}"
                    result=db.run(sql+" FORMAT JSON", *settings[label], "--query_id="+identity, check=False)
                    if result.returncode:
                        raise RuntimeError(identity + ": " + result.stderr)
        db.run("SYSTEM FLUSH LOGS")
        # Aggregate each whole pass first. Peak is the maximum of its serial statements.
        query = """SELECT variant, count() AS passes, quantileExact(0.95)(elapsed) AS p95_elapsed_ms,
          round(avg(cpu)/1000,2) AS mean_cpu_ms, round(avg(bytes)) AS mean_bytes_read, max(peak) AS max_memory_bytes
          FROM (SELECT splitByChar('/',query_id)[2] AS variant, splitByChar('/',query_id)[3] AS pass,
            sum(query_duration_ms) AS elapsed, sum(ProfileEvents['UserTimeMicroseconds']+ProfileEvents['SystemTimeMicroseconds']) AS cpu,
            sum(read_bytes) AS bytes, max(memory_usage) AS peak FROM system.query_log
            WHERE type='QueryFinish' AND startsWith(query_id,'chbench/') AND pass!='0' GROUP BY variant,pass)
          GROUP BY variant ORDER BY variant FORMAT JSONEachRow"""
        for row in db.run(query).stdout.splitlines():
            print(json.dumps(json.loads(row)), flush=True)
        pressure = """SELECT count() AS passes, quantileExact(0.95)(query_duration_ms) AS pressure_p95_ms,
          round(avg(ProfileEvents['UserTimeMicroseconds'] + ProfileEvents['SystemTimeMicroseconds'])/1000,2) AS mean_cpu_ms,
          round(avg(read_bytes)) AS mean_bytes_read, max(memory_usage) AS max_memory_bytes
          FROM system.query_log WHERE type='QueryFinish' AND startsWith(query_id,'chbench/after/')
          AND splitByChar('/',query_id)[3]!='0' AND splitByChar('/',query_id)[4]='execution_pressure' FORMAT JSONEachRow"""
        print(db.run(pressure).stdout.strip(), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, help="Git revision of the original baseline")
    parser.add_argument("--rows", type=int, default=50000)
    parser.add_argument("--families", type=int, default=1000)
    parser.add_argument("--rounds", type=int, default=8)
    parser.add_argument("--image", default="clickhouse/clickhouse-server:26.8")
    benchmark(parser.parse_args())
