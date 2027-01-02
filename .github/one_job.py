"""What PostgreSQL and YugabyteDB show a login without pg_read_all_stats while one session of another login waits for another.
No Culprit in it: only the servers' own images and their own client."""
import pathlib, re, subprocess, sys, time
OUT = pathlib.Path("/tmp/out"); OUT.mkdir(exist_ok=True)
fixtures = pathlib.Path("dev/smoke-providers.py").read_text()
YB = re.search(r'"(yugabytedb/yugabyte@sha256:\w+)"', fixtures)[1]
def sh(*words, **more): return subprocess.run(words, capture_output=True, text=True, **more)
def server(name, image, start, client, user, database, arguments):
    out = open(OUT / f"{name}.txt", "w")
    def say(*text): print(*text, flush=True); print(*text, file=out, flush=True)
    say("==========", name, image)
    say(sh("docker", "run", "-d", "--name", name, *arguments, image, *start).stderr[-500:])
    host = ["-h", "127.0.0.1"] if name.startswith("pg") else ["-h", sh("docker", "exec", name, "hostname").stdout.strip()]
    def sql(text, login=user, wait=30):
        done = sh("docker", "exec", name, *client, *host, "-U", login, "-d", database, "-X", "-v", "ON_ERROR_STOP=0", "-P", "pager=off", "-c", text, timeout=wait)
        return (done.stdout + done.stderr).strip()
    for _ in range(90):
        if "1 row" in sql("SELECT 1"): break
        time.sleep(2)
    say(sql("SELECT version()"))
    for text in ("CREATE TABLE t(id int PRIMARY KEY,n int)", "INSERT INTO t VALUES (1,0),(2,0)", "CREATE ROLE payroll LOGIN", "CREATE ROLE billing LOGIN",
                 "GRANT ALL ON t TO payroll,billing", "CREATE ROLE looks LOGIN", "CREATE ROLE stats LOGIN", "GRANT pg_read_all_stats TO stats"): say(text, "->", sql(text))
    def session(login, application, text):
        return subprocess.Popen(["docker", "exec", "-e", f"PGAPPNAME={application}", name, *client, *host, "-U", login, "-d", database, "-X", "-c", text], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    sessions = [session("payroll", "orders-api", "BEGIN; UPDATE t SET n=1 WHERE id=1; SELECT pg_sleep(60); ROLLBACK")]; time.sleep(3)
    sessions.append(session("billing", "invoices", "BEGIN; UPDATE t SET n=2 WHERE id=1; ROLLBACK")); time.sleep(5)
    asks = ["SELECT pid,datid,datname,usesysid,usename,application_name,state,backend_type,backend_start,wait_event_type,wait_event,client_addr,backend_xid,left(query,40) AS query FROM pg_stat_activity ORDER BY pid",
            "SELECT pid,locktype,mode,granted,waitstart,relation FROM pg_locks WHERE NOT granted",
            "SELECT a.pid,pg_blocking_pids(a.pid) FROM pg_stat_activity a WHERE a.datname=current_database()",
            "SELECT pid,ssl FROM pg_stat_ssl ORDER BY pid", "SELECT count(*) FILTER (WHERE backend_type='client backend') AS seen,count(*) AS all_rows FROM pg_stat_activity",
            "SELECT datname,numbackends FROM pg_stat_database WHERE numbackends>0",
            "SELECT pid,backend_xmin,backend_xid,xact_start FROM pg_stat_activity ORDER BY pid", "SELECT pid,datname,phase FROM pg_stat_progress_vacuum"]
    if name.startswith("yb"):
        asks += ["SELECT pid,yb_backend_xid FROM pg_stat_activity", "SELECT * FROM yb_lock_status(NULL,NULL)", "SELECT pid,transaction_id,blocked_by,granted FROM yb_lock_status(NULL,NULL) WHERE NOT granted",
                 "SELECT count(*) FROM yb_active_session_history", "SELECT server_uuid IS NULL FROM \"gv$pg_stat_activity\" LIMIT 1"]
    for login in ("looks", "stats", user):
        say("\n----- as", login)
        for text in asks: say("\n>", text, "\n" + sql(text, login))
    if name.startswith("yb"):
        say("GRANT yb_db_admin ->", sql("GRANT yb_db_admin TO stats")); say(sql(asks[-3], "stats"))
        say("only yb_db_admin ->", sql("GRANT yb_db_admin TO looks")); say(sql(asks[-3], "looks")); say(sql(asks[0], "looks"))
    for one in sessions: one.kill()
    sh("docker", "rm", "-f", name)
trust = ["-e", "POSTGRES_HOST_AUTH_METHOD=trust"]
for name, image in (("pg19", "postgres:19.0"), ("pg15", "postgres:15")): server(name, image, [], ["psql"], "postgres", "postgres", trust)
server("yb", YB, ["bin/yugabyted", "start", "--background=false", "--callhome=false", "--ui=false"], ["bin/ysqlsh"], "yugabyte", "yugabyte", [])
