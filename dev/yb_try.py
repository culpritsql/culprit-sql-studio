"""Throwaway. Asks real YugabyteDB nodes three things: who shows its own name on a quiet node, what of the server's log a connection can read,
and where the time goes when all nodes are asked for their samples."""
import importlib.util, json, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, "dev")
spec = importlib.util.spec_from_file_location("smoke", "dev/smoke-providers.py")
smoke = importlib.util.module_from_spec(spec); spec.loader.exec_module(smoke)

def say(title, text):
    print(f"## {title}\n{text.strip()[:6000]}", flush=True)

def sh(*words, **more):
    done = subprocess.run(words, capture_output=True, text=True, **more)
    return (done.stdout + done.stderr).strip()

NONE = "0" * 32
def sampled(period):
    return (f"(SELECT CASE WHEN min(h.node)=max(h.node) THEN min(h.node) END FROM (SELECT replace(s.top_level_node_id::text,'-','') AS node "
            f"FROM yb_active_session_history(clock_timestamp()-interval '{period}',NULL) s WHERE s.wait_event_component='YSQL') h WHERE h.node<>'{NONE}')")

class Node:
    def __init__(self, name): self.name = name
    def sql(self, sql, port=5433, user="yugabyte", database="yugabyte", host=None, flags="-At"):
        began = time.monotonic()
        said = sh("docker", "exec", "-i", self.name, "bin/ysqlsh", "-h", host or self.name, "-p", str(port), "-X", flags, "-F", " | ", "-U", user, "-d", database, input=sql)
        self.took = time.monotonic() - began
        return said
    def sh(self, command): return sh("docker", "exec", self.name, "bash", "-c", command)

def quiet(release):
    with smoke.YugabyteCluster(release) as cluster:
        for index, port in ((3, 5434), (3, 5433), (2, 5433)):
            node = Node(sh(*cluster.compose("ps", "-q", f"yb{index}")).split()[0]); host = f"culprit-yb-cluster-{index}"
            ask = lambda sql: node.sql(sql, port=port, user="culprit_cluster_monitor", database="culprit_cluster", host=host)
            where = f"{release} yb{index} port {port}"
            say(where, ask("SELECT version(); SELECT name,setting FROM pg_settings WHERE name LIKE 'yb%ash%' ORDER BY 1; SELECT backend_type FROM pg_stat_activity WHERE pid=pg_backend_pid();"))
            say(f"{where}: samples now", ask(f"SELECT {sampled('10 seconds')}, {sampled('1 hour')};"))
            say(f"{where}: what the samples of the last hour are", ask("SELECT query_id,wait_event,top_level_node_id,count(*) FROM yb_active_session_history(now()-interval '1 hour',NULL) WHERE wait_event_component='YSQL' GROUP BY 1,2,3 ORDER BY 4 DESC LIMIT 12;"))
            # How long one's own session has to work until a sample of it names the node. Each try looks only at the time since it began.
            for wait in (1.05, 1.2, 1.5, 2.2):
                named = []
                for _ in range(12):
                    said = ask(f"SELECT clock_timestamp() AS t \\gset\nSELECT pg_sleep({wait}) \\g /dev/null\nSELECT coalesce((SELECT CASE WHEN min(h.node)=max(h.node) THEN min(h.node) END FROM (SELECT replace(s.top_level_node_id::text,'-','') AS node FROM yb_active_session_history(:'t'::timestamptz,NULL) s WHERE s.wait_event_component='YSQL' AND s.wait_event='PgSleep') h WHERE h.node<>'{NONE}'),'nobody');")
                    named.append(said.splitlines()[-1] if said else "no answer"); time.sleep(0.13)
                say(f"{where}: after a sleep of {wait} s", " ".join(f"{name}:{named.count(name)}" for name in dict.fromkeys(named)))
            say(f"{where}: in one statement", "\n".join(ask(f"WITH slept AS MATERIALIZED (SELECT pg_sleep(1.2)) SELECT (SELECT 1 FROM slept WHERE slept IS NOT NULL) IS NOT NULL, {sampled('10 seconds')};") + f" {node.took:.2f} s" for _ in range(3)))

def log(release):
    image = smoke.fixture_named(release).image
    for named, destination in (("csv", "csvlog"), ("json", "jsonlog"), ("plain", "stderr")):
        name = f"yb-log-{named}"
        say("start", sh("docker", "run", "-d", "--name", name, "--hostname", name, image, "bin/yugabyted", "start", "--background=false", "--callhome=false", "--ui=false", f"--advertise_address={name}",
            f"--tserver_flags=ysql_pg_conf_csv={{log_destination={destination},log_timezone=UTC}},enable_ysql_conn_mgr=true,ysql_conn_mgr_port=5434"))
        node = Node(name); end = time.monotonic() + 180
        while node.sql("SELECT 1") != "1" and time.monotonic() < end: time.sleep(2)
        say(f"{release} {destination}: setup", node.sql("""SELECT version();
CREATE ROLE reader LOGIN; GRANT pg_monitor TO reader; CREATE ROLE other LOGIN;
CREATE SCHEMA culprit; GRANT USAGE ON SCHEMA culprit TO reader, other;
CREATE FUNCTION culprit.read_log(file text, at bigint, length bigint) RETURNS bytea LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
 IF file !~ '^[^/]+[.](csv|json)$' OR at < 0 OR length NOT BETWEEN 1 AND 1048576 OR NOT EXISTS (SELECT FROM pg_catalog.pg_ls_logdir() f WHERE f.name = file)
 THEN RAISE insufficient_privilege USING MESSAGE = 'not a log'; END IF;
 RETURN pg_catalog.pg_read_binary_file(pg_catalog.current_setting('log_directory') || '/' || file, at, length, true);
END $$; REVOKE ALL ON FUNCTION culprit.read_log(text, bigint, bigint) FROM PUBLIC; GRANT EXECUTE ON FUNCTION culprit.read_log(text, bigint, bigint) TO reader;"""))
        node.sh("d=$(find / -type d -path '*tserver/logs' 2>/dev/null | head -1); printf 'secret of a file outside' > /tmp/outside; ln -s /tmp/outside $d/postgresql-link.csv; ln -s /tmp/outside $d/postgresql-link.json")
        for port in (5433, 5434):
            for user in ("reader", "other", "yugabyte"):
                where = f"{release} {destination} port {port} as {user}"; ask = lambda sql: node.sql(sql, port=port, user=user)
                say(where, ask("SHOW log_destination; SHOW logging_collector; SHOW log_directory; SHOW log_filename; SHOW log_rotation_size; SHOW log_rotation_age; SHOW data_directory; SELECT pg_current_logfile(); SELECT 'csv ' || coalesce(pg_current_logfile('csvlog'),'NULL'); SELECT 'json ' || coalesce(pg_current_logfile('jsonlog'),'NULL'); SELECT yb_get_local_tserver_uuid();"))
                say(f"{where}: list", ask("SELECT * FROM pg_ls_logdir() ORDER BY 3 DESC LIMIT 12;"))
                for file in ("(SELECT name FROM pg_ls_logdir() WHERE name ~ '(csv|json)$' AND name !~ 'link' ORDER BY modification DESC LIMIT 1)", "'postgresql-link.csv'", "'postgresql-link.json'", "'../../master/logs/x.csv'"):
                    say(f"{where}: {file[:60]}", ask(f"SELECT left(convert_from(culprit.read_log({file}, 0, 300), 'UTF8'), 300);"))
                say(f"{where}: itself", ask("SELECT length(pg_read_binary_file(pg_current_logfile(), 0, 100, true));") + "\n" + ask("SELECT has_function_privilege('pg_read_binary_file(text,bigint,bigint,boolean)','EXECUTE');"))
        # Who may ask for the name of the file, and whether the function still works for a login that got nothing else.
        say(f"{release} {destination}: rights", node.sql("SELECT p.oid::regprocedure,p.proacl FROM pg_proc p WHERE proname IN ('pg_current_logfile','pg_ls_logdir','pg_read_binary_file') ORDER BY 1; GRANT EXECUTE ON FUNCTION culprit.read_log(text,bigint,bigint) TO other;"))
        say(f"{release} {destination}: a login without pg_monitor", node.sql("SELECT length(culprit.read_log('postgresql-link.csv', 0, 300));", port=5434, user="other"))
        say(f"{release} {destination}: the limits", "\n".join(node.sql(f"SELECT length(culprit.read_log('postgresql-link.csv', {at}, {length}));", port=5434, user="reader") for at, length in ((-1, 10), (0, 1048577), (0, 0), (20, 10), (5000, 10))))
        say("names", node.sh("d=$(find / -type d -path '*tserver/logs' 2>/dev/null | head -1); ls -la $d | head -30"))
        sh("docker", "rm", "-f", name)

SLOW = "'Raft_WaitingForReplication','Raft_WaitingForPipelinedReplication','Raft_ApplyingEdits','MVCC_WaitForSafeTime','ConflictResolution_WaitOnConflictingTxns'"
def question(requests, relation='pg_catalog."gv$yb_active_session_history"', node="server_uuid::text", dbid=16384, picked="AND root_request_id=ANY(pg_catalog.string_to_array((($1::text[])[3])::text,',')::uuid[])",
             since="sample_time>=to_timestamp((($1::text[])[1])::float8) AND sample_time<to_timestamp((($1::text[])[2])::float8)", role="pg_has_role(current_user,'pg_read_all_stats','USAGE')"):
    return f"""SELECT node,request,query,session_on,shown,process,first::text,last::text FROM (SELECT node,request,query,session_on,shown,NULL::text AS process,min(sample_time) AS first,max(sample_time) AS last
 FROM (SELECT *,CASE event WHEN 'ConflictResolution_WaitOnConflictingTxns' THEN 'row' ELSE 'storage' END AS shown FROM (SELECT sample_time,{node} AS node,root_request_id::text AS request,query_id::text AS query,
 top_level_node_id::text AS session_on,NULL::text AS process,wait_event_component AS component,wait_event AS event,rpc_request_id AS call
 FROM {relation} WHERE ysql_dbid={dbid} AND {since} AND {role} AND query_id NOT BETWEEN 0 AND 12 AND wait_event_component='TServer' AND wait_event IN ({SLOW}) {picked}) AS samples
 WHERE component='TServer') AS of_calls GROUP BY node,request,query,session_on,shown,call HAVING max(sample_time)-min(sample_time)>=interval '1 seconds') AS waits ORDER BY last-first DESC,request,shown,first LIMIT 101"""

def nodes():
    import yugabyte_read_cost as cost
    size = dict(cost.SIZES["cluster"]); size["nodes"] = int(sys.argv[2])
    with cost.Server(cost.image(), size) as server:
        def told(title, *statements):
            began = time.monotonic(); done = server.inside(*[f"{cost.HOME}/bin/ysqlsh", "-h", server.name, "-X", "-At", "-U", "yugabyte", "-d", "yugabyte"], *[word for sql in statements for word in ("-c", sql)])
            say(f"{title} ({time.monotonic() - began:.2f} s with the login)", done.stdout + done.stderr)
        told("version", "SELECT version()", "SELECT name,setting FROM pg_settings WHERE name ~ 'yb.*(ash|global)'")
        told("setup", "CREATE TABLE t(id int PRIMARY KEY, n int)", "INSERT INTO t SELECT i, 0 FROM generate_series(1, 20000) i")
        # Ten minutes of work on every node would fill the samples. So much fits into a job.
        for i in range(1, size["nodes"] + 1):
            address = server.name if i == 1 else cost.address_of(i)
            server.inside("sh", "-c", f"for n in 1 2; do (end=$(($(date +%s)+150)); while [ $(date +%s) -lt $end ]; do {cost.HOME}/bin/ysqlsh -h {address} -X -U yugabyte -d yugabyte -c 'UPDATE t SET n=n+1 WHERE id%7='$n >/dev/null 2>&1; done) & done")
        time.sleep(160)
        on = "SET yb_enable_global_views=on"; explain = "EXPLAIN (ANALYZE, VERBOSE, TIMING, SUMMARY) "
        told("the dbid", "SELECT oid FROM pg_database WHERE datname='yugabyte'")
        dbid = server.inside(f"{cost.HOME}/bin/ysqlsh", "-h", server.name, "-X", "-At", "-U", "yugabyte", "-d", "yugabyte", "-c", "SELECT oid FROM pg_database WHERE datname='yugabyte'").stdout.strip()
        told("how the view is made", on, "SELECT pg_get_viewdef('pg_catalog.\"gv$yb_active_session_history\"'::regclass)", "SELECT relname,relkind,ftoptions FROM pg_class LEFT JOIN pg_foreign_table ON ftrelid=oid WHERE relname LIKE 'gv$%' OR relkind='f'", "SELECT srvname,srvtype,srvoptions FROM pg_foreign_server")
        told("samples", on, "SELECT server_uuid,count(*),count(*) FILTER (WHERE sample_time>now()-interval '5 minutes'),min(sample_time),max(sample_time) FROM \"gv$yb_active_session_history\" GROUP BY 1")
        request = server.inside(f"{cost.HOME}/bin/ysqlsh", "-h", server.name, "-X", "-At", "-U", "yugabyte", "-d", "yugabyte", "-c", f"SELECT root_request_id FROM yb_active_session_history WHERE wait_event_component='TServer' AND ysql_dbid={dbid} GROUP BY 1 ORDER BY count(*) DESC LIMIT 3").stdout.split()
        say("requests", " ".join(request))
        until = time.time(); values = f"ARRAY['{until - 300}','{until}','{','.join(request)}']"
        prepared = lambda sql: [on, f"PREPARE q(text[]) AS {sql}", f"{explain} EXECUTE q({values})", f"{explain} EXECUTE q({values})"]
        listed = ",".join(f"'{one}'::uuid" for one in request)
        literal = f"sample_time>=to_timestamp({until - 300}) AND sample_time<to_timestamp({until})"
        texts = {
            "today": question(request, dbid=dbid),
            "the requests as a list": question(request, dbid=dbid, picked=f"AND root_request_id IN ({listed})"),
            "the requests and the time as constants": question(request, dbid=dbid, picked=f"AND root_request_id IN ({listed})", since=literal),
            "constants, and the right asked once": question(request, dbid=dbid, picked=f"AND root_request_id IN ({listed})", since=literal, role="(SELECT pg_has_role(current_user,'pg_read_all_stats','USAGE'))"),
            "only this node": question(request, dbid=dbid, relation="yb_active_session_history(to_timestamp((($1::text[])[1])::float8),to_timestamp((($1::text[])[2])::float8))", node="'me'"),
        }
        # Which conditions ask only the nodes that they name? The plan has one foreign scan for each node that is asked.
        ids = server.inside(f"{cost.HOME}/bin/ysqlsh", "-h", server.name, "-X", "-At", "-U", "yugabyte", "-d", "yugabyte", "-c", "SELECT uuid FROM yb_servers() ORDER BY uuid").stdout.split()
        few = ids[:6]; words = ",".join(f"'{one}'::uuid" for one in few)
        with_ids = f"ARRAY['{until - 300}','{until}','{','.join(request)}','{','.join(few)}','{few[1]}']"
        names = {
            "six as IN": f"server_uuid IN ({words})", "six as ANY of constants": f"server_uuid=ANY(ARRAY[{words}])", "six with OR": "(" + " OR ".join(f"server_uuid='{one}'::uuid" for one in few) + ")",
            "six as a parameter": "server_uuid=ANY(pg_catalog.string_to_array((($1::text[])[4])::text,',')::uuid[])", "one as a parameter": "server_uuid=((($1::text[])[5])::text)::uuid",
        }
        for round in (1, 2, 3):
            for title, condition in names.items():
                sql = question(request, dbid=dbid, picked=f"AND root_request_id=ANY(pg_catalog.string_to_array((($1::text[])[3])::text,',')::uuid[]) AND {condition}")
                done = server.inside(f"{cost.HOME}/bin/ysqlsh", "-h", server.name, "-X", "-At", "-U", "yugabyte", "-d", "yugabyte", "-c", on, "-c", f"PREPARE q(text[]) AS {sql}", "-c", f"EXPLAIN (ANALYZE, VERBOSE) EXECUTE q({with_ids})")
                text = done.stdout + done.stderr
                say(f"asks: {title}, round {round}", f"foreign scans {text.count('Foreign Scan on')}, {[line.strip() for line in text.splitlines() if 'Time:' in line or 'ERROR' in line]}")
            # The sessions of the nodes that an earlier answer named.
            told(f"asks: sessions of six, round {round}", on, f"EXPLAIN (ANALYZE) SELECT server_uuid,pid,usesysid,application_name FROM \"gv$pg_stat_activity\" WHERE server_uuid IN ({words})")
            # Together, without a plan. That is what a read would send.
            told(f"asks: all in groups of six, round {round}", on, "\\timing on", *[question(request, dbid=dbid, picked=f"AND root_request_id IN ({listed}) AND server_uuid IN ({','.join(repr(one) + '::uuid' for one in ids[at:at + 6])})", since=literal) for at in range(0, len(ids), 6)])
            told(f"asks: all at once, round {round}", on, "\\timing on", question(request, dbid=dbid, picked=f"AND root_request_id IN ({listed})", since=literal))
        return
        for round in (1, 2):
            for title, sql in texts.items():
                told(f"{title}, round {round}", *prepared(sql))
            other = server.inside(f"{cost.HOME}/bin/ysqlsh", "-h", server.name, "-X", "-At", "-U", "yugabyte", "-d", "yugabyte", "-c", f"SELECT uuid FROM yb_servers() WHERE host<>'{server.name}' ORDER BY uuid LIMIT 1").stdout.strip()
            for title, condition in (("as a uuid", f"server_uuid='{other}'::uuid"), ("as a text", f"server_uuid::text='{other}'")):
                told(f"only one other node, {title}, round {round}", *prepared(question(request, dbid=dbid, picked=f"AND root_request_id IN ({listed}) AND {condition}", since=literal)))
                told(f"one row of one other node, {title}, round {round}", on, explain + f"SELECT server_uuid,datid FROM \"gv$pg_stat_database\" WHERE datid=1 AND {condition}")
            told(f"a view with one row for each node, round {round}", on, explain + "SELECT server_uuid,datid FROM \"gv$pg_stat_database\" WHERE datid=1", explain + "SELECT server_uuid,datid FROM \"gv$pg_stat_database\" WHERE datid=1")
        say("machine", sh("sh", "-c", "uptime; nproc; free -m"))

what = sys.argv[1]
{"quiet": lambda: quiet(sys.argv[2]), "log": lambda: log(sys.argv[2]), "nodes": nodes}[what]()
