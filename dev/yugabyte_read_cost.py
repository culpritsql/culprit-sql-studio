#!/usr/bin/env python3
"""Measure what each scheduled read of YugabyteDB costs a node, at several sizes, on a disposable server of its own.

usage: python3 -B dev/yugabyte_read_cost.py OUTPUT.json [--sizes small,medium,large,crowd,cluster] [--rounds 5] [--reads ID,...] [--record]
       python3 -B dev/yugabyte_read_cost.py OUTPUT.json --record-only

A session is a process of PostgreSQL here too, so most of this comes from `postgres_read_cost.py`. But such a process only asks: the tables
and the catalog are in other processes, on every node. What those did is in no number of the session. So while nobody else works, the script
also takes what the whole node used beyond its usual rate, as `node_cpu_ms`, and the server's own count of the calls to its storage.
"""

import argparse
import json
from pathlib import Path
import re
import sys
import time

import postgres_read_cost as postgres
import read_cost
from postgres_read_cost import BUSY, READER, Sessions, workload
from read_cost import Planted, names, rows_with

PACKAGE = "culprit-yugabyte-knowledge"
RECORDS = read_cost.ROOT / "crates/engines/yugabyte/knowledge/src/reads/recipes/measured_cost"
HOME = "/home/yugabyte"
READS = ("yugabyte.activity", "yugabyte.statement-counters", "yugabyte.settings", "yugabyte.tables", "yugabyte.indexes", "yugabyte.operational")
# A table takes about a second here, so there are fewer than on PostgreSQL. An idle session needs about 10 MB. `crowd` has more sessions than
# an answer has places, and `cluster` more nodes than Culprit asks one by one, which is 16.
SIZES = {
    "small": dict(tables=100, shapes=3, sessions=20, waiting=4, ended=2, nodes=1, memory_gb=4),
    "medium": dict(tables=500, shapes=3, sessions=200, waiting=40, ended=20, nodes=1, memory_gb=8),
    "large": dict(tables=2000, shapes=2, sessions=400, waiting=100, ended=100, nodes=1, memory_gb=11),
    "crowd": dict(tables=100, shapes=3, sessions=1100, waiting=200, ended=2, nodes=1, memory_gb=14),
    "cluster": dict(tables=100, shapes=3, sessions=20, waiting=4, ended=2, nodes=18, memory_gb=11),
}
STATEMENTS_KEPT = 20000
# In this stage the storage is slow and nobody holds a row. So many sessions change one row each, and as many change several at once.
SLOW, WRITERS = "slow_storage", 2


def image():
    """The image that the tests of the providers use too. They name it."""
    return re.search(r'"(yugabytedb/yugabyte@sha256:[0-9a-f]{64})"', (read_cost.ROOT / "dev/smoke-providers.py").read_text())[1]


def planted(size, stage, node="node"):
    """What each read has to show in a stage, because this script put it there."""
    # After a restart the node knows no statement and no ended query, and nobody else is connected.
    cold, busy, tables = stage == "cold", stage in BUSY, size["tables"]
    slow_changes = lambda event: rows_with(None, rf'"storage-event": "{event}"')
    here = f"ysql-activity-{node}"
    who = lambda records, does: len({record["data"]["key"]["session"]["id"] for record in records if does(record["data"])})
    waits = lambda row: row.get("waiting_on_lock")
    names_somebody = lambda row: waits(row) and (row.get("wait") or {}).get("owners")
    return {
        "yugabyte.activity": [Planted(here, 0 if cold else size["sessions"] + busy * (size["waiting"] + 1), "sessions",
                                      lambda records: who(records, bool)),
                              # An incident opens from these, and it names the one who holds the row.
                              Planted(here, busy * size["waiting"], "sessions that wait", lambda records: who(records, waits), even_if_cut=True),
                              Planted(here, busy * size["waiting"], "sessions that name who holds the row", lambda records: who(records, names_somebody),
                                      even_if_cut=True)],
        "yugabyte.statement-counters": postgres.statements("ysql-node-pg-stat-statements", 0 if cold else tables * size["shapes"],
                                                            None if cold else size.get("costliest")),
        "yugabyte.settings": [Planted("pg_settings", 3, "settings", names(r'"(?:max_connections|work_mem|plan_cache_mode)"'))],
        "yugabyte.tables": [Planted("pg_class", tables, "tables", names(r'"t_\d+"'))],
        "yugabyte.indexes": [Planted("pg_index", 2 * tables, "indexes", names(r'"t_\d+_(?:pkey|customer_state_idx)"'))],
        "yugabyte.operational": [
            Planted("pg_stat_database", 1), Planted("yb_servers_metrics", size["nodes"], "nodes"), Planted("yb_active_session_history", 1),
            # Each of the waiting sessions waits for its row all the time, and the newest samples alone don't show for how long.
            Planted("yb_active_session_history", busy * size["waiting"], "long waits for storage", rows_with(None, "sampled-storage-request"),
                    even_if_cut=True),
            Planted("yb_active_session_history", (stage == SLOW) * WRITERS, "slow changes of one row", slow_changes("TableWrite"), even_if_cut=True),
            Planted("yb_active_session_history", (stage == SLOW) * WRITERS, "slow changes of many rows", slow_changes("StorageFlush"), even_if_cut=True),
            Planted("yb_terminated_queries", 0 if cold else size["ended"], "ended queries", rows_with(None, '"temp-file-limit"'))],
    }


class Server(postgres.Server):
    # Without `--ulimit`, the server says itself that it can't open enough files.
    OPTIONS = ("--stop-timeout", "120", *postgres.OPEN_FILES)
    OWNER, RUNS_AS, GUIDE = "yugabyte", (), "yugabyte"

    def __init__(self, image, size):
        super().__init__(image, size)
        # Processor seconds of the node in each second in which no read is sent, and its count when the last run began.
        self.usual_rate, self.began = None, None

    def client(self):
        return [f"{HOME}/bin/ysqlsh", "-h", self.name]

    def bench(self):
        # The other container has the network and the names of this one.
        return [f"{HOME}/postgres/bin/ysql_bench", "-h", self.name]

    def start(self):
        settings = {
            "shared_preload_libraries": "auto_explain", "pg_stat_statements.max": STATEMENTS_KEPT, "log_destination": "csvlog", "log_rotation_age": 0,
            "log_rotation_size": 0, "log_connections": "on", "log_disconnections": "on", "auto_explain.log_min_duration": -1,
            "auto_explain.log_analyze": "on", "auto_explain.log_format": "json"}
        flags = {
            "memory_limit_hard_bytes": 1 << 30, "ysql_max_connections": self.size["sessions"] + self.size["waiting"] + 60,
            # A session that waits for a row may do that for as long as a stage takes, and not fail.
            "client_read_write_timeout_ms": 86400000, "yb_enable_read_committed_isolation": "true",
            "ysql_pg_conf_csv": "{" + ",".join(f"{name}={value}" for name, value in settings.items()) + "}"}
        self.run(self.image, "bin/yugabyted", "start", "--background=false", "--callhome=false", "--ui=false", f"--advertise_address={self.name}",
                 "--tserver_flags=" + ",".join(f"{name}={value}" for name, value in flags.items()),
                 # The tables stay on this node, whoever joins it.
                 "--master_flags=memory_limit_hard_bytes=268435456,enable_load_balancing=false",
                 port=5433, environment={}, options=(*self.OPTIONS, "--hostname", self.name))

    def wait_until_ready(self):
        def ready():
            try:
                return self.sql("SELECT 1", database="yugabyte") == "1"
            except RuntimeError:
                return False
        try:
            self.wait_for(ready, "YugabyteDB")
        except TimeoutError:
            print(self.redacted(self.inside("sh", "-c", f"tail -n 30 {HOME}/var/logs/*.log {HOME}/var/logs/tserver/*.WARNING").stdout), flush=True)
            raise
        self.port = self.published(5433)
        # Each start of the server begins another file.
        self.log, self.from_byte = self.sql("SELECT pg_current_logfile('csvlog')", database="yugabyte"), 0
        self.join_others()

    def cluster(self):
        """The name that the first node gave to its cluster. The master takes a node that doesn't know it for a read replica."""
        groups = f"import json, urllib.request as web; print(*json.load(web.urlopen('http://{self.name}:7000/api/v1/tablet-servers')))"
        return self.inside("python3", "-c", groups, check=True).stdout.strip()

    def join_others(self):
        """Other nodes in the same container. They only store, because a node asks the others for their processor and memory without SQL.
        Each has a rack of its own, so new tables stay on the first one."""
        if self.size["nodes"] == 1:
            return
        cluster = self.cluster()
        for i in range(2, self.size["nodes"] + 1):
            address, folder = f"127.0.0.{i}", f"/tmp/node{i}"
            self.inside("sh", "-ec", f"mkdir -p {folder}; {HOME}/bin/yb-tserver --tserver_master_addrs={self.name}:7100 --fs_data_dirs={folder} "
                        f"--log_dir={folder} --rpc_bind_addresses={address}:9100 --server_broadcast_addresses={address}:9100 --webserver_interface={address} "
                        f"--webserver_port=9000 --placement_uuid={cluster} --placement_zone=rack{i} --enable_ysql=false --start_cql_proxy=false "
                        "--start_redis_proxy=false --memory_limit_hard_bytes=134217728 "
                        f"> {folder}/said 2>&1 &", check=True)
        self.wait_for_all_nodes()

    def wait_for_all_nodes(self):
        """A read replica never leads a tablet, so with one among them this isn't the cluster that the numbers are about."""
        kinds = lambda: self.sql("SELECT node_type || ' ' || count(*) FROM yb_servers() GROUP BY node_type ORDER BY 1", database="yugabyte")
        try:
            self.wait_for(lambda: kinds() == f"primary {self.size['nodes']}", "all nodes")
        except TimeoutError as error:
            raise TimeoutError(f"{error}: the cluster has {kinds()}") from None

    def grow(self):
        """Bring the server to its size. One storage unit has all tables, or each of them would need two of its own."""
        size = self.size
        self.sql(f"CREATE DATABASE {postgres.DATABASE} WITH COLOCATION = true;", database="yugabyte")
        self.sql("""CREATE EXTENSION IF NOT EXISTS pg_stat_statements; CREATE SCHEMA app;
CREATE TABLE app.hot(id int PRIMARY KEY, changes int NOT NULL); INSERT INTO app.hot SELECT i, 0 FROM generate_series(1, 64) i;""")
        self.sql(f"""DO $$ BEGIN FOR i IN 1..{size['tables']} LOOP
 EXECUTE format('CREATE TABLE app.t_%s (id int PRIMARY KEY, customer int NOT NULL, state smallint, note text DEFAULT ''none'', CHECK (customer > 0))', i);
 EXECUTE format('CREATE INDEX NONCONCURRENTLY ON app.t_%s (customer, state)', i);
 EXECUTE format('INSERT INTO app.t_%s (id, customer, state) SELECT n, n, n %% 4 FROM generate_series(1, 20) n', i);
 COMMIT; END LOOP; END $$;""")
        self.let_the_reader_in()

    def end_queries(self):
        """Queries that the server ended because of their temporary files. A read asks for the last five minutes."""
        self.sql(f"""SET work_mem = '64kB'; SET temp_file_limit = 0; DO $$ BEGIN FOR i IN 1..{self.size['ended']} LOOP
 BEGIN PERFORM count(*) FROM (SELECT n FROM generate_series(1, 100000) n ORDER BY random()) s; RAISE 'the server did not end it';
 EXCEPTION WHEN configuration_limit_exceeded THEN NULL; END; END LOOP; END $$;""")

    def waits(self):
        """What the node itself says about its waits. Without it, nobody can tell a wrong plant from a read that misses something."""
        return self.sql("""SELECT 'now: ' || concat_ws(' ', state, wait_event_type, wait_event) || ': ' || count(*) || ' sessions' FROM pg_stat_activity
 WHERE backend_type = 'client backend' GROUP BY state, wait_event_type, wait_event UNION ALL
(SELECT 'in the last minute: ' || concat_ws(' ', wait_event_component, wait_event_type, wait_event) || ': ' || count(*) || ' requests, the longest for ' || max(lasted)
 FROM (SELECT wait_event_component, wait_event_type, wait_event, root_request_id, max(sample_time) - min(sample_time) AS lasted
  FROM yb_active_session_history WHERE sample_time > now() - interval '1 minute' GROUP BY 1, 2, 3, 4) requests
 GROUP BY wait_event_component, wait_event_type, wait_event ORDER BY max(lasted) DESC LIMIT 12);""")

    def node(self):
        return self.sql("SELECT replace(yb_get_local_tserver_uuid()::text, '-', '')")

    def memory_used_mb(self):
        return int(self.inside("cat", "/sys/fs/cgroup/memory.current", check=True).stdout) >> 20

    def learn_the_usual_rate(self, seconds=20):
        used, began = self.processor_seconds(), time.monotonic()
        time.sleep(seconds)
        self.usual_rate = (self.processor_seconds() - used) / (time.monotonic() - began)

    def start_counting(self):
        super().start_counting()
        self.began = self.processor_seconds(), time.monotonic()

    def counted(self):
        used, took = self.processor_seconds() - self.began[0], time.monotonic() - self.began[1]
        node = {} if self.usual_rate is None else {"node_cpu_ms": max(0, round(1000 * (used - self.usual_rate * took)))}
        return super().counted() | node

    def from_statements(self, rows):
        total = lambda *fields: round(sum(row.get(field) or 0 for row in rows for field in fields))
        return super().from_statements(rows) | {
            "storage_calls": total("docdb_read_rpcs"), "storage_rows": total("docdb_rows_scanned"),
            "storage_wait_ms": total("docdb_wait_time", "catalog_wait_time"), "writes_to_storage": total("docdb_write_rpcs")}


class SlowStorage:
    """The storage sleeps before it applies a change. Each session has rows of its own, so none of them waits for another one's transaction."""

    # https://github.com/yugabyte/yugabyte-db/blob/2026.1/src/yb/tablet/tablet.cc (Tablet::ApplyRowOperations)
    FLAG = "TEST_inject_sleep_before_applying_write_batch_ms"

    def __init__(self, server):
        change = "UPDATE app.hot SET changes = changes + 1 WHERE id"
        self.server = server
        self.sessions = (Sessions(server, f"\\set id 10 + :client_id\n{change} = :id;", WRITERS),
                         Sessions(server, f"\\set id 20 + 10 * :client_id\n{change} BETWEEN :id AND :id + 9;", WRITERS))

    def sleep(self, milliseconds):
        self.server.inside(f"{HOME}/bin/yb-ts-cli", f"--server_address={self.server.name}:9100", "--force", "set_flag", self.FLAG, str(milliseconds), check=True)

    def __enter__(self):
        self.sleep(8000)
        for some in self.sessions:
            some.__enter__()
        waited = """SELECT count(*) FROM (SELECT FROM yb_active_session_history WHERE wait_event_component = 'YSQL' AND wait_event_type = 'RPCWait'
 AND sample_time > now() - interval '4 minutes' GROUP BY root_request_id HAVING max(sample_time) - min(sample_time) >= interval '6 seconds') requests"""
        self.server.wait_for(lambda: int(self.server.sql(waited)) >= 2 * WRITERS, "changes that wait for the storage")
        return self

    def __exit__(self, *_):
        self.sleep(0)
        for some in self.sessions:
            some.__exit__()


def change_of_a_table():
    """A migration that has changed a table and doesn't commit."""
    return "BEGIN; ALTER TABLE app.t_1 ADD COLUMN later int; SELECT pg_sleep(86400);\n"


def measure(server, harness, reads, rounds, keep):
    """All stages of one size."""
    found, node = {}, server.node()
    now = time.time()
    window = [time.strftime("%Y-%m-%dT%H:%M:00Z", time.gmtime(at)) for at in (now - 3600, now)]

    def stage(name, some, times):
        if name != "cold":
            server.end_queries()
        connection = {"engine": "yugabyte", "port": server.port, "database": postgres.DATABASE, "user": READER, "options": {"sslmode": "disable"}}
        sent = read_cost.send(server, harness, connection, some, times, window, planted(server.size | {"costliest": server.costliest}, name, node))
        for read, runs in sent.items():
            found.setdefault(read, {})[name] = runs
            print(f"{read_cost.told(name, read, runs)}, {max(run['used'].get('node_cpu_ms') or 0 for run in runs)} ms on the node", flush=True)
        if any(map(read_cost.why_not, sum(sent.values(), []))):
            print(server.waits(), flush=True)
        keep(found)

    for read in reads:
        # After a restart no process has the catalog in its memory, and the storage has none of its files.
        server.restart()
        server.wait_until_ready()
        time.sleep(20)
        server.learn_the_usual_rate(10)
        stage("cold", [read], 1)
    # The restarts have thrown the statements away.
    server.ask_each_table()
    with Sessions(server, "SELECT 1;\n\\sleep 86400 s", server.size["sessions"]):
        print(f"  {server.size['sessions']} sessions: the container has {server.memory_used_mb()} MB", flush=True)
        server.learn_the_usual_rate()
        usual = server.usual_rate
        stage("quiet", reads, rounds)
        # Nobody can tell the work for a read from that for others.
        server.usual_rate = None
        holder, waiting, steady = workload(server)
        with holder, waiting, steady:
            before, used, started = server.work(), server.processor_seconds(), time.monotonic()
            time.sleep(20)
            busy = 100 * (server.processor_seconds() - used) / (time.monotonic() - started) / read_cost.PROCESSORS
            between = server.work()
            stage("beside", reads, rounds)
            workload_took = {"alone": postgres.per_call(before, between), "beside_the_reads": postgres.per_call(between, server.work())}
            server.details(True)
            try:
                stage("detail", reads, 2)
            finally:
                server.details(False)
        with postgres.Statement(server, change_of_a_table(), holds=postgres.ASLEEP):
            stage("waits_for_a_change", reads, 1)
        with SlowStorage(server):
            stage(SLOW, reads, 1)
            print(server.waits(), flush=True)
    return {"cpu_percent_without_reads": round(100 * usual / read_cost.PROCESSORS), "cpu_percent_beside": round(busy),
            "steady_statement_ms": workload_took, "reads": found}


def rehearse(image, size, reads):
    """All stages without a read. Every read has the same ones, so one of them is enough."""
    with Server(image, SIZES[size]) as server:
        server.grow()
        server.nobody_costs_nothing()
        measure(server, None, reads[:1], 1, lambda *_: None)
        print(server.waits(), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("output", type=Path)
    parser.add_argument("--image", default=image())
    parser.add_argument("--sizes", type=lambda text: text.split(","), default=list(SIZES))
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--reads", type=lambda text: text.split(","), default=list(READS), help="only these. Without it, all that a schedule could send")
    parser.add_argument("--record", action="store_true", help="write the worst numbers to the file of this release")
    parser.add_argument("--record-only", action="store_true", help="do that with an OUTPUT.json that is there already")
    parser.add_argument("--harness", help="the built test program of culprit-workspace")
    chosen = parser.parse_args()
    if unknown := set(chosen.sizes) - set(SIZES):
        parser.error(f"no such size: {', '.join(sorted(unknown))}")
    if chosen.record_only:
        result = json.loads(chosen.output.read_text())
    else:
        read_cost.expect_something(chosen.reads, planted(SIZES["small"], "quiet"))
        # Only one size has other nodes.
        size = "cluster" if chosen.sizes == ["cluster"] else "small"
        harness = read_cost.rehearsed(chosen.harness, lambda: rehearse(chosen.image, size, chosen.reads))
        result = {"image": chosen.image, "measured_on": time.strftime("%Y-%m-%d"), "emulated_cpu": False, "asked": sorted(chosen.reads),
                  "budget": read_cost.BUDGET, "sizes": {}}
        for name in chosen.sizes:
            size, started = SIZES[name], time.monotonic()
            with Server(chosen.image, size) as server:
                version = server.sql("SHOW server_version", database="yugabyte")
                result |= {"server": version, "release": re.search(r"-YB-(\d+\.\d+)", version)[1]}
                result.setdefault("statements", read_cost.fingerprints(PACKAGE, result["release"], chosen.reads))
                server.grow()
                print(f"{name}: grown in {time.monotonic() - started:.0f} s", flush=True)
                server.nobody_costs_nothing()

                def keep(found, more=None):
                    result["sizes"][name] = {"size": size, "reads": found, **(more or {})}
                    chosen.output.write_text(json.dumps(result, indent=1) + "\n")

                measured = measure(server, harness, chosen.reads, chosen.rounds, keep)
                keep(measured.pop("reads"), measured)
            print(f"{name}: measured after {time.monotonic() - started:.0f} s", flush=True)
    if chosen.record or chosen.record_only:
        read_cost.record(result, RECORDS / f"{result['release']}.json")
    # Every read has had its turn by now, and the numbers of the others are written.
    if lost := read_cost.without_answer(result["asked"], result):
        sys.exit("no numbers for:\n" + "\n".join(lost))


if __name__ == "__main__":
    sys.exit(main())
