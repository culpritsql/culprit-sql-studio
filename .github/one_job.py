"""history_plans.py <releases joined by -> : what the statement about TimescaleDB's runs costs on a real server, the old form and cheaper ones
in turn, asked as the login of our guide, and whether they give the same rows with gaps in the numbers, after the retention, in an empty
history and without the right to the sequence. For notes/new-read-events/one_job_on_github.py. Needs no build."""
import hashlib, json, pathlib, re, subprocess, sys, time
sys.path.insert(0, "dev")
import postgres_read_cost as tool
V, LIMIT, NEWEST, NEAR = "timescaledb_information.job_history", 257, 100_000, 1_000
SEQ = "_timescaledb_internal.bgw_job_stat_history_id_seq"
iso = lambda e: f"pg_catalog.to_char(({e}) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')"
BY_SCAN = f"(SELECT n.id FROM {V} n ORDER BY n.id DESC LIMIT 1)"
GIVEN = "(SELECT s.last_value FROM pg_catalog.pg_sequences s WHERE s.schemaname='_timescaledb_internal' AND s.sequencename='bgw_job_stat_history_id_seq')"

def history(form, start, end):
    failed = "(r.succeeded IS FALSE)"
    if form == "old":
        first, ids = "", f"r.id>{BY_SCAN}-{NEWEST}"
    else:
        # As newest_run and numbers_up_to in timescale/jobs.rs.
        up_to = lambda column, last, numbers: f"{column}>(SELECT {last}.id-{numbers} FROM {last}) AND {column}<=(SELECT {last}.id FROM {last})"
        near = ",".join(f"(SELECT pg_catalog.max(n.id) FROM {V} n WHERE {up_to('n.id', 'last_number', numbers)})" for numbers in (NEAR, NEWEST))
        first = (f"last_number AS MATERIALIZED (SELECT s.last_value AS id FROM pg_catalog.pg_sequences s WHERE s.schemaname='_timescaledb_internal' AND s.sequencename='bgw_job_stat_history_id_seq'),"
                 f"newest AS MATERIALIZED (SELECT COALESCE({near},(SELECT pg_catalog.max(n.id) FROM {V} n)) AS id),")
        ids = up_to("r.id", "newest", NEWEST)
    window = f"{ids} AND r.start_time>='{start}'::timestamptz AND r.start_time<='{end}'::timestamptz"
    enough = ""
    if "enough" in form:
        few = window.replace(f"-{NEWEST}", f"-{2 * LIMIT}")
        enough = f" AND ({failed} OR r.start_time>=COALESCE((SELECT r.start_time FROM {V} r WHERE {few} ORDER BY r.start_time DESC OFFSET {LIMIT - 1} LIMIT 1),'-infinity'))"
    order = lambda run: f"is_the_last_failure DESC,failed DESC,{run}.start_time DESC,{run}.id DESC"
    columns = [f"{iso('stamp.at')} AS observed_at", "r.id::text AS native_run_id", "r.succeeded::text AS succeeded"]
    columns += [f"r.{native}::text AS {name}" for native, name in (("job_id", "job_id"), ("pid", "process_id"), ("sqlerrcode", "sql_state"), ("proc_schema", "proc_schema"), ("proc_name", "proc_name"))]
    columns += [f"{iso('r.start_time')} AS started_at", f"{iso('r.finish_time')} AS finished_at",
                f"(SELECT CASE WHEN pg_catalog.sum(o.runs)<{NEWEST} THEN pg_catalog.sum(o.runs) END FROM of_job o)::text AS all_rows"]
    return (f"WITH stamp AS (SELECT pg_catalog.clock_timestamp() AS at),{first}of_job AS MATERIALIZED (SELECT r.job_id,pg_catalog.count(*) AS runs,"
            f"pg_catalog.max(r.start_time) FILTER (WHERE {failed}) AS last_failure FROM {V} r WHERE {window} GROUP BY r.job_id),"
            f"chosen AS MATERIALIZED (SELECT r.id,r.start_time,{failed} AS failed,COALESCE({failed} AND r.start_time=f.last_failure,false) AS is_the_last_failure "
            f"FROM {V} r LEFT JOIN of_job f ON f.job_id=r.job_id WHERE {window}{enough} ORDER BY {order('r')} LIMIT {LIMIT}) "
            f"SELECT {','.join(columns)} FROM {V} r JOIN chosen c ON c.id=r.id CROSS JOIN stamp WHERE r.id=ANY(ARRAY(SELECT chosen.id FROM chosen)) ORDER BY {order('c')}")

FORMS = ["old", "new"]
LAST = FORMS[-1]
out = pathlib.Path("out"); out.mkdir(exist_ok=True)
images = {"15": "timescale/timescaledb:2.28.3-pg15", "16": "timescale/timescaledb:2.32.3-pg16", "17": tool.timescale_image(), "18": "timescale/timescaledb:2.32.3-pg18"}
SIZE = tool.SIZES["small"] | dict(jobs=500, runs=10)
faults = []

class Try:
    def __init__(self, server, release):
        self.server, self.release = server, release
        self.table = server.sql("SELECT oid::regclass FROM pg_class WHERE relname = 'bgw_job_stat_history' AND relkind = 'r'")
        self.jobs = "(SELECT array_agg(job_id ORDER BY job_id) FROM timescaledb_information.jobs WHERE job_id >= 1000)"
    def ask(self, text, limit_ms=60_000, check=True):
        """As the login of our guide, in a connection of its own."""
        said = self.server.inside("psql", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-U", tool.READER, "-d", tool.DATABASE,
                                  input=f"SET search_path = pg_catalog, pg_temp; SET default_transaction_read_only = on; SET statement_timeout = {limit_ms};\n{text};")
        if said.returncode and check: raise RuntimeError(said.stderr[-800:])
        return said.stdout.strip() if not said.returncode else None
    def fill(self, runs, apart=0.25, words="jsonb_build_object('job', jsonb_build_object('owner','owner','proc_name','job','proc_schema','app','max_runtime','00:00:00','max_retries',-1,'retry_period','00:05:00','schedule_interval','1 day','config',jsonb_build_object('note',repeat('x',120))))", clear=True):
        self.server.sql(("" if not clear else f"TRUNCATE {self.table};") + f"""WITH j AS (SELECT {self.jobs} AS ids)
INSERT INTO {self.table} (job_id, pid, execution_start, execution_finish, succeeded, data)
SELECT ids[1 + n % cardinality(ids)], 1, now() - make_interval(secs => {apart} * n), now() - make_interval(secs => {apart} * (n - 1)), n % 10 <> 0,
 CASE WHEN n % 10 = 0 THEN jsonb_build_object('error_data', jsonb_build_object('sqlerrcode', '22012', 'message', 'tried')) ELSE '{{}}' END || {words}
FROM j, generate_series({runs}, 1, -1) n;""")
        self.server.sql(f"VACUUM (ANALYZE) {self.table};")
    def burn(self, numbers):
        self.server.sql(f"SELECT count(nextval('{SEQ}')) FROM generate_series(1, {numbers});")
    def compare(self, what, forms=FORMS):
        """All forms see the same rows, because they ask in one transaction."""
        start, end = self.server.sql("SELECT now() - interval '24 hours'"), self.server.sql("SELECT now()")
        state = self.server.sql(f"SELECT 'rows ' || count(*) || ', newest ' || COALESCE(max(id)::text,'-') || ', given ' || COALESCE((SELECT last_value FROM pg_sequences WHERE sequencename = 'bgw_job_stat_history_id_seq')::text,'-') FROM {self.table}")
        said = self.ask("BEGIN ISOLATION LEVEL REPEATABLE READ;\n" + "\n".join(f"SELECT '=={form}';\n{history(form, start, end)};" for form in forms) + "\nCOMMIT")
        found = {part.split("\n")[0]: [line.split("|", 1)[1] for line in part.split("\n")[1:] if "|" in line] for part in said.split("==")[1:]}
        ms = {}
        for form in forms:
            plan = json.loads(self.ask("EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON) " + history(form, start, end)))[0]
            ms[form] = f"{plan['Planning Time'] + plan['Execution Time']:.0f} ms {plan['Plan']['Shared Hit Blocks'] + plan['Plan']['Shared Read Blocks']} pages"
        same = all(found[form] == found["old"] for form in forms)
        if not same: faults.append(f"{self.release}: {what}")
        print(f"   {what} ({state}): {len(found['old'])} rows, {'the same in every form' if same else 'OTHER ROWS: ' + str({form: len(rows) for form, rows in found.items()})}; {ms}", flush=True)

def millions(t):
    """From how many kept runs on does a form take longer than the 1 s that the read has for a statement?"""
    for runs in (300_000, 400_000, 1_000_000, 3_000_000):
        t.fill(runs)
        start, end = t.server.sql("SELECT now() - interval '24 hours'"), t.server.sql("SELECT now()")
        line = []
        for form in FORMS:
            took = []
            for turn in range(4):
                plan = json.loads(t.ask("EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON) " + history(form, start, end)))[0]
                if turn: took.append(plan["Planning Time"] + plan["Execution Time"])
            answered = t.ask(history(form, start, end), limit_ms=1000, check=False)
            line.append(f"{form}: {sorted(took)[1]:.0f} ms (up to {max(took):.0f}), {plan['Plan']['Shared Hit Blocks'] + plan['Plan']['Shared Read Blocks']} pages, {plan['Plan']['Temp Written Blocks']} temporary, {'NO ANSWER in 1 s' if answered is None else str(len(answered.splitlines())) + ' rows'}")
            if runs in (300_000, 3_000_000):
                (out / f"plan-{t.release}-{runs}-{form.replace(', ', '-').replace(' ', '-')}.txt").write_text(t.ask("EXPLAIN (ANALYZE, BUFFERS, VERBOSE) " + history(form, start, end)))
        print(f"   {runs} runs:", *line, sep="\n      ", flush=True)
        t.compare(f"{runs} runs without a gap")
    for more in (50_000, 150_000):
        t.burn(more)
        start, end = t.server.sql("SELECT now() - interval '24 hours'"), t.server.sql("SELECT now()")
        for form in FORMS:
            began = time.monotonic()
            try: said = f"{len(t.ask(history(form, start, end), limit_ms=1000).splitlines())} rows"
            except RuntimeError as error: said = str(error).strip().split("\n")[0]
            print(f"   3 million runs, and {more} more numbers that belong to none, {form}: {said}, after {1000 * (time.monotonic() - began):.0f} ms with the connection", flush=True)
        t.compare(f"3 million runs, and {more} more numbers that belong to none")

def gaps(t):
    t.server.sql(f"TRUNCATE {t.table}; ALTER SEQUENCE {SEQ} RESTART;")
    t.compare("an empty history that never had a run")
    t.fill(150_000, apart=0.5)
    for more in (40, 1_500, 150_000):
        t.burn(more); t.compare(f"{more} more numbers were given out and rolled back")
    t.fill(1_000, apart=1, clear=False); t.compare("1,000 runs behind that gap")
    t.server.sql(f"""INSERT INTO {t.table} (job_id, pid, execution_start, execution_finish, succeeded, data)
SELECT 1000 + n % 7, 1, date_trunc('minute', now()) - make_interval(hours => n % 20), now(), n % 3 = 0, '{{}}' FROM generate_series(1, 400) n;
INSERT INTO {t.table} (job_id, pid, execution_start) SELECT 1000 + n, n, now() - make_interval(hours => n) FROM generate_series(1, 23) n;""")
    t.compare("long runs that got a late number, several at the same moment, and 23 that still go on")
    open_one = subprocess.Popen(["docker", "exec", "-i", "-u", "postgres", t.server.name, "psql", "-X", "-q", "-U", "postgres", "-d", tool.DATABASE], stdin=subprocess.PIPE, text=True)
    open_one.stdin.write(f"BEGIN; INSERT INTO {t.table} (job_id, pid, execution_start) SELECT 1000, n, now() FROM generate_series(1, 3000) n; SELECT 1;\n"); open_one.stdin.flush()
    time.sleep(3); t.fill(10, apart=1, clear=False)
    t.compare("3,000 numbers of a transaction that is still open, and 10 runs behind them")
    open_one.kill()
    subprocess.run(["docker", "kill", "-s", "KILL", t.server.name], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["docker", "start", t.server.name], check=True, stdout=subprocess.DEVNULL); t.server.wait_until_ready()
    t.compare("after a crash of the server")
    t.fill(5, apart=1, clear=False); t.compare("5 runs after that crash")
    t.server.sql(f"DELETE FROM {t.table} WHERE id < (SELECT max(id) FROM {t.table}) - 300;"); t.compare("the retention has just removed all but the newest, and nobody has vacuumed")
    t.server.sql(f"DELETE FROM {t.table};"); t.compare("the retention has just removed every run")
    t.server.sql(f"VACUUM {t.table};"); t.compare("the same after a vacuum")

def rights(t, release):
    given = lambda: (t.ask(f"SELECT COALESCE({GIVEN}::text, 'nothing')"), t.server.sql(f"SELECT last_value FROM {SEQ}"))
    print(f"   with block 0 of the guide the login reads {given()[0]} of the sequence, and it is at {given()[1]}", flush=True)
    t.compare("the login belongs to no owner of a job")
    t.server.as_the_guide_says(tool.membership(release))
    said, really = given()
    print(f"   with the membership of the guide it reads {said}, and it is at {really}", flush=True)
    if said != really: faults.append(f"{release}: the login can't read the sequence")

def refused(t):
    t.fill(150_000, apart=0.5)
    t.server.sql(f"REVOKE ALL ON SEQUENCE {SEQ} FROM PUBLIC;")
    print("   without a right to the sequence the login reads", t.ask(f"SELECT COALESCE({GIVEN}::text, 'nothing')"), flush=True)
    t.compare("nobody gave the login the sequence")
    t.server.sql(f"GRANT SELECT ON SEQUENCE {SEQ} TO PUBLIC;")

def a_part(t):
    """The login sees only the runs of one job, and the others have a hundred thousand newer numbers."""
    t.server.sql(f"REVOKE owner FROM {tool.READER}; CREATE ROLE part LOGIN; GRANT USAGE ON SCHEMA app TO part; GRANT part TO {tool.READER};")
    t.server.sql("SET ROLE part;\nSELECT add_job('app.job', '1 day', initial_start => now() + interval '1 day');")
    own = t.server.sql("SELECT job_id FROM timescaledb_information.jobs WHERE owner::text = 'part'")
    t.fill(150_000, apart=0.5); t.compare("the login sees one of 501 jobs")
    t.server.sql(f"DELETE FROM {t.table} WHERE job_id = {own} AND id > (SELECT max(id) FROM {t.table}) - 120000;")
    t.compare("the runs that the login sees have older numbers than 120,000 others")

for release in sys.argv[1].split("-"):
    with tool.Server(images[release], SIZE) as server:
        server.grow()
        # They would keep the whole WAL of the millions of runs, and dead rows from a vacuum.
        server.sql("SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots;")
        server.sql("\n".join(f"ROLLBACK PREPARED 'measured_{i}';" for i in range(SIZE["prepared"])))
        t = Try(server, int(release))
        print(f"== {release}: {server.sql('SHOW server_version')}, TimescaleDB " + server.sql("SELECT extversion FROM pg_extension WHERE extname = 'timescaledb'"), flush=True)
        for step in (lambda: rights(t, int(release)), lambda: millions(t), lambda: gaps(t), lambda: refused(t), lambda: a_part(t)):
            try: step()
            except Exception as error: faults.append(f"{release}: {type(error).__name__} {str(error)[:900]}"); print(faults[-1], flush=True)
print("faults:", *faults, sep="\n")
sys.exit(bool(faults))
