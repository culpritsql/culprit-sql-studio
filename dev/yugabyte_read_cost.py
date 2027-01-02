#!/usr/bin/env python3
"""Measure what each scheduled read of YugabyteDB costs a node, at several sizes, on a disposable server of its own.

usage: python3 -B dev/yugabyte_read_cost.py OUTPUT.json [--sizes small,medium,large,crowd,cluster] [--rounds 5] [--reads ID,...] [--record]
       python3 -B dev/yugabyte_read_cost.py OUTPUT.json --record-only

A session is a process of PostgreSQL here too, so most of this comes from `postgres_read_cost.py`. But such a process only asks: the tables
and the catalog are in other processes, on every node. What those did is in no number of the session. So while nobody else works, the script
also takes what the whole node used beyond its usual rate, as `node_cpu_ms`, and the server's own count of the calls to its storage.
"""

import argparse
from contextlib import ExitStack
import copy
import json
import os
from pathlib import Path
import re
import signal
import sys
import time

import postgres_read_cost as postgres
import read_cost
from postgres_read_cost import BUSY, READER, Sessions, workload
from read_cost import Planted, names, rows_with

PACKAGE = "culprit-yugabyte-knowledge"
RECORDS = read_cost.ROOT / "crates/engines/yugabyte/knowledge/src/reads/measured_cost"
HOME = "/home/yugabyte"
# An incident asks this about a node: who kept its storage busy, or who had its memory when the system killed a process.
NODE_WORK = "yugabyte.node-work"
QUESTIONS = (NODE_WORK,)
READS = ("yugabyte.activity", "yugabyte.statement-counters", "yugabyte.settings", "yugabyte.tables", "yugabyte.indexes", "yugabyte.operational")
# A table takes about a second here, so there are fewer than on PostgreSQL. An idle session needs about 10 MB. `crowd` has more sessions than
# an answer has places, and `cluster` more nodes than Culprit asks one by one, which is 16. They are all in one container, so the network
# between them is missing in the numbers. And they share its processors, which no real cluster does. With `five_nodes` they share them with few.
SIZES = {
    "small": dict(tables=100, shapes=3, sessions=20, waiting=4, ended=2, nodes=1, memory_gb=4),
    "medium": dict(tables=500, shapes=3, sessions=200, waiting=40, ended=20, nodes=1, memory_gb=8),
    "large": dict(tables=2000, shapes=2, sessions=400, waiting=100, ended=100, nodes=1, memory_gb=11),
    "crowd": dict(tables=100, shapes=3, sessions=1100, waiting=200, ended=2, nodes=1, memory_gb=14),
    "five_nodes": dict(tables=100, shapes=3, sessions=20, waiting=4, ended=2, nodes=5, memory_gb=14),
    "cluster": dict(tables=100, shapes=3, sessions=20, waiting=4, ended=2, nodes=18, memory_gb=14),
}
STATEMENTS_KEPT = 20000
# In this stage the storage is slow and nobody holds a row. So many sessions change one row each, and as many change several at once.
SLOW, WRITERS = "slow_storage", 2
# Only a cluster has these. In the first one so many sessions wait for a row that another node stores, and only that node knows it. Then a
# node hangs while they still wait, and in the last one a node uses more memory than it may.
ELSEWHERE, FAR = "waits_elsewhere", 3
HANGING, FULL = "a_hanging_node", "a_full_node"
# In these an incident asks who worked on the node. Each time one client works more than all others.
SLOW_CASE, KILLED_CASE = "slow_storage_case", "killed_process_case"
# Here the slow node isn't the one that gets the reads, so this one has to ask it.
FAR_CASE = "slow_storage_elsewhere_case"
# Both incidents ask the same, and the first one is still open when the second one starts.
INCIDENTS = {SLOW_CASE: "YsqlStorageWait", KILLED_CASE: "YsqlTermination", FAR_CASE: "YsqlStorageWait"}
# A read that gets no answer from a busy node in time opens nothing. The collector looks again five minutes later.
LOOKS = 2
# An answer goes back so far, and then a case is no longer about what was slow before.
ANSWERS_GO_BACK_SECONDS = 300
LONG_WAITS = "long-request-waits"
SLOW_CALLS, LONGEST_MS = "requests that wait for slow storage", "ms of slow storage"
# So long the storage of a node has to be slow before an incident opens. The product says it.
OPENS_AFTER_MS = int(re.search(r"BLOCKED_AFTER_MS: u32 = ([0-9_]+);", (read_cost.ROOT / "crates/culprit-protocol/src/collector_fleet.rs").read_text())[1])
# Here healthy statements change one row after the other for minutes, each of them at once, and nothing else waits.
QUICK, MANY = "quick_changes", 1000
SLEEPS_MS = 8000
# Not every sample of a slow call says that it waits for the storage, so this takes longer than the limit.
SLOW_FOR_SECONDS = 2 * OPENS_AFTER_MS // 1000


# The node with the table of `waits_elsewhere`, and the one that hangs.
FAR_NODE, HANGS = 2, 3
# Only the statement that looks for long waits has this.
THE_LONG_WAITS = "GROUP BY node,request,query,session_on,shown,call"
took = lambda row: row["total_exec_time"] + row["total_plan_time"]
address_of = lambda i: f"127.0.0.{i}"


def image():
    """The image that the tests of the providers use too. They name it."""
    return re.search(r'"(yugabytedb/yugabyte@sha256:[0-9a-f]{64})"', (read_cost.ROOT / "dev/smoke-providers.py").read_text())[1]


def counters(records):
    return read_cost.bodies(records, "counter-set")


def is_full(node):
    """How many rows say that this node uses all the memory that it may. The names are those of the server."""
    def full(row):
        if row["identity"]["id"] != node:
            return False
        values = {counter["native_name"]: int(counter["value"]["value"]) for counter in row["counters"]}
        return values.get("tracked", 0) >= values.get("hard_limit", sys.maxsize)
    return lambda records: sum(map(full, counters(records)))


def busiest(statement):
    """Whether the one who did the most ran this statement, and how many others the answer names."""
    def counted(records):
        lists = [work["workers"] for record in records for work in read_cost.with_key(record, "workers")]
        others = [[one for one in workers if not one["ended"]] for workers in lists]
        if fits := [len(workers) for workers, left in zip(lists, others) if left and left[0]["query"]["query_id"] == statement]:
            return sum(fits)
        # Nobody can tell a wrong plant from a wrong answer without this.
        told = lambda one: f"{one['amount']} of query {one['query']['query_id']} by {one['client']} in {one['sessions']} sessions"
        when = {f"{request['from']} to {request['until']}" for record in records for work in read_cost.with_key(record, "workers") for request in [work["request"]]}
        print(f"    query {statement} should be the first from {' and '.join(sorted(when))}, and the answer has: "
              f"{'; '.join(told(one) for left in others for one in left) or 'nobody'}", flush=True)
        return 0
    return counted


def slow_storage(row, node=None, statement=None):
    """Whether a row says that a request waited for the slow storage of a node. Its session can show a read, if the change reads its row first."""
    said, about = row.get("properties", {}), row["identity"].get("qualifiers", {})
    return (said.get("waited-for") == "slow-disk" and node in (None, said.get("slow-node"))
            and (statement is None or about.get("query-id") == statement and "storage-event" in said))


def opens_an_incident(row):
    return slow_storage(row) and int(row["properties"]["slow-ms"]) >= OPENS_AFTER_MS


def planted(size, stage, node="node"):
    """What each read has to show in a stage, because this script put it there."""
    # After a restart the node knows no statement and no ended query, and nobody else is connected.
    cold, busy, tables = stage == "cold", stage in BUSY, size["tables"]
    one_row, many_rows = size.get("slow_statements", ("", ""))
    slow_changes = lambda statement: lambda records: sum(slow_storage(row, node, statement) for row in counters(records))
    waiting = busy * size["waiting"] + (stage == ELSEWHERE) * FAR
    far = (stage in (ELSEWHERE, HANGING)) * (FAR + 1)
    here = f"ysql-activity-{node}"
    who = lambda records, does: len({record["data"]["key"]["session"]["id"] for record in records if does(record["data"])})
    waits = lambda row: row.get("waiting_on_lock")
    names_somebody = lambda row: waits(row) and (row.get("wait") or {}).get("owners")
    return {
        "yugabyte.activity": [Planted(here, 0 if cold else size["sessions"] + busy * (size["waiting"] + 1) + far, "sessions",
                                      lambda records: who(records, bool)),
                              # An incident opens from these, and it names the one who holds the row.
                              Planted(here, waiting, "sessions that wait", lambda records: who(records, waits), even_if_cut=True, blockers=True),
                              Planted(here, waiting, "sessions that name who holds the row", lambda records: who(records, names_somebody),
                                      even_if_cut=True, blockers=True)],
        "yugabyte.statement-counters": postgres.statements("ysql-node-pg-stat-statements", 0 if cold else tables * size["shapes"],
                                                            None if cold else size.get("costliest")),
        "yugabyte.settings": [Planted("pg_settings", 3, "settings", names(r'"(?:max_connections|work_mem|plan_cache_mode)"'))],
        "yugabyte.tables": [Planted("pg_class", tables, "tables", names(r'"t_\d+"'))],
        "yugabyte.indexes": [Planted("pg_index", 2 * tables, "indexes", names(r'"t_\d+_(?:pkey|customer_state_idx)"'))],
        "yugabyte.operational": [
            Planted("pg_stat_database", 1), Planted("yb_servers_metrics", size["nodes"] - (stage == HANGING), "nodes"), Planted("yb_active_session_history", 1),
            Planted("yb_servers_metrics", stage == FULL, "full nodes", is_full(size.get("full")), even_if_cut=True),
            # Each of the waiting sessions waits for its row all the time, and the newest samples alone don't show for how long.
            Planted(LONG_WAITS, waiting, "requests that wait for a row", rows_with(None, '"waited-for": "held-row"'), even_if_cut=True,
                    most=0 if stage == QUICK else None),
            # The node with the row still answers. In a large cluster it can share its question with the one that hangs, and then nobody knows the reason.
            Planted(LONG_WAITS, (stage == HANGING) * FAR, "requests that wait beside a hanging node",
                    rows_with(None, '"waited-for": "held-row"' if size["nodes"] <= 6 else '"(?:waited-for|not-known-because)": "'), even_if_cut=True),
            Planted(LONG_WAITS, (stage == SLOW) * WRITERS, "slow changes of one row", slow_changes(one_row), even_if_cut=True),
            Planted(LONG_WAITS, (stage == SLOW) * WRITERS, "slow changes of many rows", slow_changes(many_rows), even_if_cut=True),
            # Nothing has to be there. The log says how many there were, so somebody sees if it grows.
            Planted(LONG_WAITS, 0, SLOW_CALLS, lambda records: sum(map(slow_storage, counters(records)))),
            Planted(LONG_WAITS, 0, LONGEST_MS, lambda records: max((int(row["properties"]["slow-ms"]) for row in counters(records) if slow_storage(row)), default=0)),
            # An incident opens from these, and until then the disk is fine. Many of the healthy statements wait for the storage all the time.
            # Beside more work than processors a single call can take five seconds. The answer may say that, but it's no incident.
            Planted(LONG_WAITS, int(stage == SLOW), "requests that open an incident about slow storage",
                    lambda records: sum(map(opens_an_incident, counters(records))), even_if_cut=True, most=None if stage in (SLOW, FULL) else 0),
            Planted("yb_terminated_queries", 0 if cold else size["ended"], "ended queries", rows_with(None, '"temp-file-limit"'))],
        NODE_WORK: [Planted("ysql-node-work", (stage in INCIDENTS) + (stage == FAR_CASE) * len(size.get("others", ())), "clients, and the busiest one first",
                            busiest(size.get("busiest")))],
    }


class Server(postgres.Server):
    # Without `--ulimit`, the server says itself that it can't open enough files.
    OPTIONS = ("--stop-timeout", "120", *postgres.OPEN_FILES)
    OWNER, RUNS_AS, GUIDE = "yugabyte", (), "yugabyte"
    END_WITHIN_SECONDS = 60

    def __init__(self, image, size):
        super().__init__(image, size)
        self.host = self.name
        # Processor seconds of the node in each second in which no read is sent, and its count when the last run began.
        self.usual_rate, self.began = None, None

    def client(self):
        return [f"{HOME}/bin/ysqlsh", "-h", self.host]

    def has_global_views(self):
        """Releases before 2026.1 have no views of the whole cluster, and refuse the right to switch them on."""
        return self.sql("SELECT count(*) FROM pg_settings WHERE name = 'yb_enable_global_views'") == "1"

    def for_this_release(self, text):
        if self.has_global_views():
            return text
        return re.sub(r"(?m)^GRANT SET ON PARAMETER yb_enable_global_views .*\n?", "", text)

    def bench(self):
        # The other container has the network and the names of this one.
        return [f"{HOME}/postgres/bin/ysql_bench", "-h", self.host]

    def through(self, i):
        """The same cluster for somebody who is connected to another node."""
        other = copy.copy(self)
        other.host = address_of(i)
        return other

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
                 "--master_flags=memory_limit_hard_bytes=268435456,enable_load_balancing=false,auto_create_local_transaction_tables=false",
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
        """Other nodes in the same container. Each has a rack of its own, so a table can say where its only copy is, and the others stay on
        the first one. They answer SQL too, or a question to the samples of all nodes would wait for them."""
        if self.size["nodes"] == 1:
            return
        cluster, others = self.cluster(), range(2, self.size["nodes"] + 1)
        self.inside(f"{HOME}/bin/yb-admin", f"--master_addresses={self.name}:7100", "modify_placement_info", "cloud1.datacenter1.rack1", "1", cluster,
                    check=True)
        for i in others:
            self.start_node(i, cluster)
        self.wait_for_all_nodes()
        for i in others:
            self.wait_for_sql_on(i)

    def wait_for_sql_on(self, i):
        asks = (f"{HOME}/bin/ysqlsh", "-h", address_of(i), "-U", self.OWNER, "-c", "SELECT 1")
        self.wait_for(lambda: self.inside(*asks).returncode == 0, f"SQL on node {i}")

    def start_node(self, i, cluster, memory_mb=128, has_sql=True):
        address, folder = address_of(i), f"/tmp/node{i}"
        sql = f"--enable_ysql=true --pgsql_proxy_bind_address={address}:5433 --pgsql_proxy_webserver_port={13000 + i} --ysql_max_connections=30"
        self.inside("sh", "-ec", f"mkdir -p {folder}; {HOME}/bin/yb-tserver --tserver_master_addrs={self.name}:7100 --fs_data_dirs={folder} "
                    f"--log_dir={folder} --rpc_bind_addresses={address}:9100 --server_broadcast_addresses={address}:9100 --webserver_interface={address} "
                    f"--webserver_port=9000 --placement_uuid={cluster} --placement_cloud=cloud1 --placement_region=datacenter1 --placement_zone=rack{i} "
                    f"--start_cql_proxy=false --start_redis_proxy=false --memory_limit_hard_bytes={memory_mb << 20} {sql if has_sql else '--enable_ysql=false'} "
                    f"> {folder}/said 2>&1 &", check=True)

    def signal_node(self, i, kind):
        """Every process of that node, its sessions too."""
        self.inside("python3", "-c", f"""import os
parents, chosen = {{}}, set()
for pid in map(int, filter(str.isdigit, os.listdir('/proc'))):
    try:
        parents[pid] = int(open(f'/proc/{{pid}}/stat').read().rpartition(')')[2].split()[1])
        words = open(f'/proc/{{pid}}/cmdline').read().split(chr(0))
    except OSError:
        continue
    if '--rpc_bind_addresses={address_of(i)}:9100' in words:
        chosen.add(pid)
while more := {{pid for pid, parent in parents.items() if parent in chosen}} - chosen:
    chosen |= more
if not chosen:
    raise SystemExit('nobody runs node {i}')
for pid in chosen:
    os.kill(pid, {int(kind)})
""", check=True)

    def table_on(self, i):
        """A table whose only copy is on this node. The server learns of a new place after a while."""
        place = json.dumps({"num_replicas": 1, "placement_blocks": [{"cloud": "cloud1", "region": "datacenter1", "zone": f"rack{i}", "min_num_replicas": 1}]})
        self.sql(f"CREATE TABLESPACE rack{i} WITH (replica_placement = '{place}');")

        def is_there():
            self.sql(f"DROP TABLE IF EXISTS app.far_{i}; CREATE TABLE app.far_{i} (id bigint PRIMARY KEY, changes int NOT NULL DEFAULT 0, note text) "
                     f"WITH (COLOCATION = false) TABLESPACE rack{i} SPLIT INTO 1 TABLETS; INSERT INTO app.far_{i} (id) SELECT generate_series(1, 9);")
            return self.sql(f"SELECT leader FROM yb_tablet_metadata WHERE relname = 'far_{i}'").startswith(address_of(i) + ":")
        self.wait_for(is_there, f"a table on node {i}")
        return f"app.far_{i}"

    def slow_tables_on(self, i):
        """One to change and one to scan. Their only copies are on this node, whose place the server knows from the table before."""
        made = [f"CREATE TABLE app.{name}_{i} (id int PRIMARY KEY, changes int NOT NULL) WITH (COLOCATION = false) TABLESPACE rack{i} SPLIT INTO 1 TABLETS; "
                f"INSERT INTO app.{name}_{i} SELECT n, 0 FROM generate_series(1, {rows}) n;" for name, rows in (("slow", 100), ("scanned", 200000))]
        self.sql(" ".join(made))
        return f"app.slow_{i}", f"app.scanned_{i}"

    def end_sessions(self, name):
        """A session ends only between two calls to the storage. On 2025.2 a call of a long scan went on for five minutes after that, and one that
        waited for a row never ended, although nobody had the row any more. The system ends such a process, so it doesn't cost the whole run."""
        try:
            super().end_sessions(name, self.END_WITHIN_SECONDS)
        except TimeoutError as error:
            print(f"{error}\nso the system ends the processes", flush=True)
            for pid in self.sql(f"SELECT pid FROM pg_stat_activity WHERE application_name = '{name}'").split():
                self.inside("kill", "-9", pid)
            # The server ends all others too then, and starts again.
            time.sleep(1)
            self.wait_until_ready()
            super().end_sessions(name)

    def statement_of(self, sessions):
        """It can have parallel processes, and each of them has the name of the client."""
        return self.sql(f"SELECT max(query_id) FROM pg_stat_activity WHERE application_name = '{sessions.name}'")

    def node_with_the_last_name(self):
        """A list of nodes in the order of their names ends with it, so a read that asks only the first ones misses it."""
        uuid, host = self.sql("SELECT replace(uuid::text, '-', '') || ' ' || host FROM yb_servers() WHERE host LIKE '127.0.0.%' "
                              f"AND host NOT IN ('{address_of(FAR_NODE)}', '{address_of(HANGS)}') ORDER BY uuid DESC LIMIT 1").split()
        return uuid, int(host.rpartition(".")[2])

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
        self.sql("CREATE TABLE app.loaded(n int); CREATE TABLE app.healthy(id int PRIMARY KEY, changes int NOT NULL); "
                 "INSERT INTO app.healthy SELECT i, i FROM generate_series(1, 400000) i;")
        # It has a storage unit of its own, as most tables of a cluster do.
        self.sql("CREATE TABLE app.quick(id int PRIMARY KEY, changes int NOT NULL) WITH (COLOCATION = false) SPLIT INTO 1 TABLETS; "
                 f"INSERT INTO app.quick SELECT i, 0 FROM generate_series(1, {5 * MANY}) i; "
                 "CREATE FUNCTION app.change_one(which int) RETURNS int LANGUAGE sql VOLATILE AS 'UPDATE app.quick SET changes = 5 WHERE id = which RETURNING 1'; "
                 "CREATE TABLE app.kept(n int); CREATE TABLE app.told(id int PRIMARY KEY, changes int NOT NULL); "
                 "INSERT INTO app.told SELECT i, 0 FROM generate_series(1, 200000) i; "
                 "CREATE FUNCTION app.tell() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM app.change_one(TG_ARGV[0]::int + NEW.id % 1000); RETURN NEW; END $$; "
                 f"CREATE TRIGGER tells_changes BEFORE UPDATE ON app.told FOR EACH ROW EXECUTE FUNCTION app.tell({3 * MANY + 1}); "
                 f"CREATE TRIGGER tells_rows BEFORE INSERT ON app.told FOR EACH ROW EXECUTE FUNCTION app.tell({4 * MANY + 1});")
        self.let_the_reader_in()

    def end_queries(self):
        """Queries that the server ended because of their temporary files. A read asks for the last five minutes."""
        self.sql(f"""SET work_mem = '64kB'; SET temp_file_limit = 0; DO $$ BEGIN FOR i IN 1..{self.size['ended']} LOOP
 BEGIN PERFORM count(*) FROM (SELECT n FROM generate_series(1, 100000) n ORDER BY random()) s; RAISE 'the server did not end it';
 EXCEPTION WHEN configuration_limit_exceeded THEN NULL; END; END LOOP; END $$;""")

    def waits(self):
        """What the node itself says about its waits. Without it, nobody can tell a wrong plant from a read that misses something, or a slow
        storage from a machine with more work than processors."""
        load = "machine: " + self.inside("cat", "/proc/loadavg", check=True).stdout.strip() + f" load, {os.cpu_count()} processors\n"
        return load + super().waits() + "\n" + self.sql("""SELECT 'in the last minute: ' || concat_ws(' ', wait_event_component, wait_event_type, wait_event) || ': ' || count(*) || ' requests, the longest for ' || max(lasted)
 FROM (SELECT wait_event_component, wait_event_type, wait_event, root_request_id, max(sample_time) - min(sample_time) AS lasted
  FROM yb_active_session_history WHERE sample_time > now() - interval '1 minute' GROUP BY 1, 2, 3, 4) requests
 GROUP BY wait_event_component, wait_event_type, wait_event ORDER BY max(lasted) DESC LIMIT 12;""") + "\n" + self.long_calls()

    def long_calls(self):
        """The calls of this node one by one, because a request can wait for many short ones. Of each kind of wait the longest few, or many
        waits for one row would hide the others."""
        try:
            return self.sql("""SELECT 'one call in the last five minutes: ' || wait_event || ' for ' || lasted || ' until ' || until || ' in ' || coalesce(query, 'an unknown statement')
 FROM (SELECT wait_event, query_id, max(sample_time) - min(sample_time) AS lasted, max(sample_time)::time(0) AS until,
   row_number() OVER (PARTITION BY wait_event ORDER BY max(sample_time) - min(sample_time) DESC) AS place FROM yb_active_session_history
  WHERE sample_time > now() - interval '5 minutes' AND wait_event_component = 'TServer' AND rpc_request_id <> 0 GROUP BY rpc_request_id, wait_event, query_id) calls
 LEFT JOIN LATERAL (SELECT left(regexp_replace(min(query), '\\s+', ' ', 'g'), 80) AS query FROM pg_stat_statements s WHERE s.queryid = calls.query_id) named ON true
 WHERE lasted > interval '2 seconds' AND place <= 3 ORDER BY lasted DESC;""")
        except RuntimeError as error:
            # These lines only explain a number, so the measurement goes on without them.
            return f"nobody knows the calls: {self.redacted(str(error))[-300:]}"

    def node(self):
        """The one that gets every read, and whose storage is slow for a while. Those that join it have an address of their own."""
        found = self.sql("SELECT replace(uuid, '-', '') FROM yb_servers() WHERE host NOT LIKE '127.0.0.%'").split()
        if len(found) != 1:
            raise RuntimeError(f"{len(found)} nodes could be the first one")
        return found[0]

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
            "storage_wait_ms": total("docdb_wait_time", "catalog_wait_time"), "writes_to_storage": total("docdb_write_rpcs"),
            # The two questions for the requests that waited long, by themselves.
            "long_waits_ms": round(sum(took(row) for row in rows if THE_LONG_WAITS in row["query"] and "gv$" not in row["query"])),
            "long_waits_of_all_nodes_ms": round(sum(took(row) for row in rows if THE_LONG_WAITS in row["query"] and "gv$" in row["query"]))}


class KilledProcess:
    """Two sessions sort many rows in memory and keep them there. The system kills one of them, and the other one had more."""

    def __init__(self, server):
        # The server gives both one ID if only a value or a name differs.
        sort = lambda order, width: (f"SET work_mem = '600MB';\nSELECT count(CASE WHEN n = 1 THEN pg_sleep(86400) END) FROM (SELECT n, md5(n::text) || "
                                     f"repeat('y', {width}) AS note FROM generate_series(1, 1000000) n ORDER BY note {order} OFFSET 0) sorted;")
        self.server = server
        self.killed, self.large = Sessions(server, sort("ASC", 40), 1), Sessions(server, sort("DESC", 160), 1)

    def __enter__(self):
        self.large.__enter__()
        self.killed.__enter__()
        # The node looks at the memory of each process once a second, while it works. The answer goes back half a minute, and nobody
        # else may have worked then.
        time.sleep(35)
        (_, self.busiest), (pid, killed) = (self.server.sql(f"SELECT pid, query_id FROM pg_stat_activity WHERE application_name = '{some.name}'").split("|")
                                            for some in (self.large, self.killed))
        if self.busiest == killed:
            raise RuntimeError(f"The server doesn't tell the two sorts apart: {killed}")
        # A scan that didn't end can be in the list already.
        listed = "SELECT count(*) FROM yb_terminated_queries WHERE termination_reason LIKE '%SIGKILL%'"
        before = self.server.sql(listed)
        self.server.inside("kill", "-9", pid, check=True)
        self.server.wait_for(lambda: self.server.sql(listed) != before, "the killed process in the list of the node")
        return self

    def __exit__(self, *_):
        self.killed.__exit__()
        self.large.__exit__()


class SlowStorage:
    """The storage of a node sleeps before it applies a change. Each session has rows of its own, so none of them waits for another one's
    transaction."""

    # https://github.com/yugabyte/yugabyte-db/blob/2026.1/src/yb/tablet/tablet.cc (Tablet::ApplyRowOperations)
    FLAG = "TEST_inject_sleep_before_applying_write_batch_ms"

    def __init__(self, server, address=None, table="app.quick"):
        # No other stage has these statements, and an answer goes back five minutes.
        change = f"UPDATE {table} SET changes = changes + 1 WHERE id"
        self.server, self.address = server, address or server.name
        self.sessions = (Sessions(server, f"\\set id 10 + :client_id\n{change} = :id;", WRITERS),
                         Sessions(server, f"\\set id 20 + 10 * :client_id\n{change} BETWEEN :id AND :id + 9;", WRITERS))

    def sleep(self, milliseconds):
        self.server.inside(f"{HOME}/bin/yb-ts-cli", f"--server_address={self.address}:9100", "--force", "set_flag", self.FLAG, str(milliseconds), check=True)

    def __enter__(self):
        self.since, began = self.server.sql("SELECT clock_timestamp()::time(0)"), time.monotonic()
        self.sleep(SLEEPS_MS)
        for some in self.sessions:
            some.__enter__()
        # Other sessions have waited before.
        since = self.server.sql("SELECT clock_timestamp()")
        waited = f"""SELECT count(*) FROM (SELECT FROM yb_active_session_history WHERE wait_event_component = 'YSQL' AND wait_event_type = 'RPCWait'
 AND sample_time > '{since}' GROUP BY root_request_id HAVING max(sample_time) - min(sample_time) >= interval '6 seconds') requests"""
        self.server.wait_for(lambda: int(self.server.sql(waited)) >= 2 * WRITERS, "changes that wait for the storage")
        self.statements = tuple(self.server.sql(f"SELECT max(query_id) FROM pg_stat_activity WHERE application_name = '{some.name}'") for some in self.sessions)
        if not all(self.statements) or len(set(self.statements)) < len(self.sessions):
            raise RuntimeError(f"The server doesn't tell the slow changes apart: {self.statements}")
        time.sleep(max(0, began + SLOW_FOR_SECONDS - time.monotonic()))
        return self

    def __exit__(self, *_):
        self.sleep(0)
        for some in self.sessions:
            some.__exit__()


def long_scan(server, table="app.healthy"):
    return Sessions(server, f"SELECT sum(id) FROM ({' UNION ALL '.join([f'SELECT id FROM {table}'] * 50)}) rows;", 1)


def healthy_work(server):
    """Statements that take long because they have a lot to do. The disk is fine, so no incident may say that it's slow."""
    return Sessions(server, "INSERT INTO app.loaded SELECT generate_series(1, 300000);", 1), long_scan(server)


def quick_changes(server):
    """Statements that change one row after the other, each of them at once. A rule that only looks at the first and the last wait of such a statement
    takes it for one long wait, and some of them show the same wait in every sample. Without samples they prove nothing, so this ends the run if there
    are none. Each has rows of its own, because one transaction keeps all that it has changed."""
    numbers = "(SELECT generate_series(1, 2000000000) AS i) numbers"
    one_of = lambda which: f"app.change_one({which * MANY + 1} + i % {MANY})"
    each_committed = Sessions(server, f"DO $$ BEGIN FOR i IN 1..2000000000 LOOP UPDATE app.quick SET changes = 5 WHERE id = 1 + i % {MANY}; COMMIT; END LOOP; END $$;", 1)
    in_one_statement = [Sessions(server, text, 1) for text in (
        f"SELECT count({one_of(1)}) FROM {numbers};", f"INSERT INTO app.kept SELECT {one_of(2)} FROM {numbers};",
        "UPDATE app.told SET changes = changes + 1;", f"INSERT INTO app.told SELECT 1000000 + i, 0 FROM {numbers};")]

    def lasted(some, event="%"):
        """For how many seconds one statement of this session has shown that, from its first sample to its last one. Others can run long too."""
        return float(server.sql(f"""SELECT coalesce(max(lasted), 0) FROM (SELECT extract(epoch FROM max(sample_time) - min(sample_time)) AS lasted
 FROM yb_active_session_history WHERE wait_event_component = 'YSQL' AND wait_event LIKE '{event}'
  AND pid IN (SELECT pid FROM pg_stat_activity WHERE application_name = '{some.name}') GROUP BY root_request_id) statements"""))

    with each_committed, in_one_statement[0], in_one_statement[1], in_one_statement[2], in_one_statement[3]:
        server.wait_for(lambda: lasted(each_committed, "TableWrite") >= 20 and all(lasted(some) >= 35 for some in in_one_statement),
                        "samples of five statements that change row after row, and of one that waits for each of them")


class WaitsElsewhere:
    """Sessions of the first node that wait for a row of another one. Only the other one sees that it's a row for which they wait."""

    def __init__(self, server):
        change = f"UPDATE {server.table_on(FAR_NODE)} SET changes = changes + 1 WHERE id = 1;"
        self.holder = postgres.Statement(server, f"BEGIN; {change} SELECT pg_sleep(86400);\n", holds=postgres.ASLEEP)
        self.waiting = Sessions(server, f"BEGIN;\n{change}\nCOMMIT;", FAR)

    def __enter__(self):
        self.holder.__enter__()
        self.waiting.__enter__()
        # A request counts once it has waited for five seconds.
        time.sleep(15)

    def __exit__(self, *_):
        # 2025.2 ends a session only once it has what it waits for.
        self.holder.__exit__()
        self.waiting.__exit__()


class HangingNode:
    """A node that neither answers nor closes its connections, as if its machine were frozen."""

    def __init__(self, server):
        self.server = server

    def __enter__(self):
        self.server.signal_node(HANGS, signal.SIGSTOP)

    def __exit__(self, *_):
        self.server.signal_node(HANGS, signal.SIGCONT)
        self.server.wait_for_all_nodes()
        self.server.wait_for_sql_on(HANGS)


class FullNode:
    """A node that uses more memory than it may, because somebody writes long rows to it. It has little of it, or this would take hours."""

    MEMORY_MB, WRITERS = 64, 4

    def __init__(self, server):
        self.server, (self.uuid, self.i) = server, server.node_with_the_last_name()

    def used_and_limit(self):
        return [int(number) for number in self.server.sql(f"""SELECT coalesce(max((metrics->>'tserver_root_memory_consumption')::bigint), 0) || ' '
 || coalesce(max((metrics->>'tserver_root_memory_limit')::bigint), 0) FROM yb_servers_metrics() WHERE replace(uuid::text, '-', '') = '{self.uuid}'""").split()]

    def __enter__(self):
        self.server.signal_node(self.i, signal.SIGKILL)
        self.server.start_node(self.i, self.server.cluster(), self.MEMORY_MB, has_sql=False)
        self.server.wait_for(lambda: self.used_and_limit()[1] == self.MEMORY_MB << 20, f"node {self.i} with little memory")
        self.writing = Sessions(self.server, "\\set at random(1, 9000000000000)\n"
                                f"INSERT INTO {self.server.table_on(self.i)} (id, note) SELECT :at + n, string_agg(md5(random()::text), '') "
                                "FROM generate_series(1, 200) n, generate_series(1, 30) GROUP BY n ON CONFLICT DO NOTHING;", self.WRITERS)
        self.writing.__enter__()

        def is_full():
            used, limit = self.used_and_limit()
            return used >= limit > 0
        self.server.wait_for(is_full, f"node {self.i} to use all its memory")
        return self

    def __exit__(self, *_):
        self.writing.__exit__()


def change_of_a_table():
    """A migration that has changed a table and doesn't commit."""
    return "BEGIN; ALTER TABLE app.t_1 ADD COLUMN later int; SELECT pg_sleep(86400);\n"


def measure(server, harness, reads, rounds, keep):
    """All stages of one size."""
    found, limited, node = {}, {}, server.node()
    now = time.time()
    window = [time.strftime("%Y-%m-%dT%H:%M:00Z", time.gmtime(at)) for at in (now - 3600, now)]

    def stage(name, some, times, case=None, **more):
        # Two cases can have details, and both count.
        about = case or name
        if not some:
            return
        if name != "cold":
            server.end_queries()
        connection = {"engine": "yugabyte", "port": server.port, "database": postgres.DATABASE, "user": READER, "options": {"sslmode": "disable"},
                      "case_polls": LOOKS * (about in INCIDENTS), "incident": INCIDENTS.get(about)}
        size = server.size | {"costliest": server.costliest} | more
        parts = planted(size, about, node)
        sent = read_cost.send(server, harness, connection, some, times, window, parts)
        for read, runs in sent.items():
            found.setdefault(read, {}).setdefault(name, []).extend(runs)
            print(f"{read_cost.told(name, read, runs)}, {max(run['used'].get('node_cpu_ms') or 0 for run in runs)} ms on the node", flush=True)
            said = [tuple(run.get("seen", {}).get(read_cost.named(Planted(LONG_WAITS, 0, what)), 0) for what in (SLOW_CALLS, LONGEST_MS)) for run in runs]
            if any(count for count, _ in said):
                print("    slow storage: " + ", ".join(f"{count} requests, {ms} ms" for count, ms in said) + f". An incident opens at {OPENS_AFTER_MS} ms", flush=True)
            limited.setdefault(read, set()).update(read_cost.named(one) for one in parts[read] if one.most == 0)
        if any(map(read_cost.why_not, sum(sent.values(), []))):
            print(server.waits(), flush=True)
        keep(found)

    def ask(case, **more):
        """The question about a case, and once more for what only the server's own record of the plans knows."""
        stage(case, questions, rounds, **more)
        server.details(True)
        try:
            stage("detail", questions, 1, case=case, **more)
        finally:
            server.details(False)

    questions, reads = [read for read in reads if read in QUESTIONS], [read for read in reads if read not in QUESTIONS]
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
        # The samples of the last five minutes have it too, and a new index waits for every open transaction.
        server.sql("CREATE INDEX ON app.healthy (changes, id);")
        # A read asks for the last five minutes, so the next stage sees them too.
        quick_changes(server)
        stage(QUICK, reads, 1)
        holder, waiting, steady = workload(server)
        loading, scanning = healthy_work(server)
        with holder, waiting, steady, loading, scanning:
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
            # 2025.2 ends a session only once it has what it waits for.
            holder.__exit__()
        with postgres.Statement(server, change_of_a_table(), holds=postgres.ASLEEP):
            stage("waits_for_a_change", reads, 1)
        is_cluster = server.size["nodes"] > 1
        if is_cluster:
            with WaitsElsewhere(server):
                stage(ELSEWHERE, reads, rounds)
                with HangingNode(server):
                    stage(HANGING, reads, 1)
        print(f"all healthy work is done, and no change was slow:\n{server.waits()}", flush=True)
        if questions:
            with KilledProcess(server) as killed:
                ask(KILLED_CASE, busiest=killed.busiest)
        if is_cluster and questions:
            # The case is about the longest wait of the last minutes, and another node was slow until now.
            time.sleep(ANSWERS_GO_BACK_SECONDS)
        with ExitStack() as beside:
            # It has nothing to do with the changes that wait, and most of the calls are its own. The case is about the longest wait, whenever
            # that was, so the scan has to be there from the first one.
            scanning = beside.enter_context(long_scan(server)) if questions else None
            slow = beside.enter_context(SlowStorage(server))
            stage(SLOW, reads, 1, slow_statements=slow.statements)
            if questions:
                ask(SLOW_CASE, busiest=server.statement_of(scanning))
            print(f"the storage has slept {SLEEPS_MS / 1000:.0f} s before each change since {slow.since}, so these calls are slow:\n{server.waits()}", flush=True)
        if is_cluster:
            with FullNode(server) as full:
                stage(FULL, reads, 1, full=full.uuid)
                print("the full node uses {} of {} bytes".format(*full.used_and_limit()), flush=True)
            if questions and server.has_global_views():
                time.sleep(ANSWERS_GO_BACK_SECONDS)
                changed, scanned = server.slow_tables_on(FAR_NODE)
                # Others work there too, each through a node of its own, so the answer needs as many nodes as it may ask.
                others = [i for i in range(2, server.size["nodes"] + 1) if i not in (FAR_NODE, full.i)][:2]
                reading = [Sessions(server.through(i), f"SELECT sum(id) FROM {scanned};\n\\sleep 1 s", 1) for i in others]
                with long_scan(server, scanned) as scanning, SlowStorage(server, address_of(FAR_NODE), changed), reading[0], reading[1]:
                    time.sleep(20)
                    ask(FAR_CASE, busiest=server.statement_of(scanning), others=others)
    for read, names in limited.items():
        if names:
            found[read][SLOW][-1]["faults"] += read_cost.blind(names, sum(found[read].values(), []))
    keep(found)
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
        # The stages of a cluster are only there if each of the sizes is one.
        size = "small" if any(SIZES[name]["nodes"] == 1 for name in chosen.sizes) else chosen.sizes[0]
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
