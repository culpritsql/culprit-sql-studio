"""What the changed statements of a scan cost before and after the change, with 2,000 and with 10,500 tables.
For notes/new-read-events/one_job_on_github.py: lists_cost.py <releases joined by ->. The statements are in .github/lists/<release>.json."""
import json, pathlib, re, subprocess, sys, time
images = {"15": "postgres:15", "18": "postgres:18.6"}
NAME, ROUNDS, WAITING = "lists", 7, 40
out = pathlib.Path("out"); out.mkdir(exist_ok=True)
run = lambda *words, **more: subprocess.run(words, check=True, capture_output=True, encoding="utf-8", **more).stdout
def psql(sql, user="postgres", *words):
    done = subprocess.run(["docker", "exec", "-i", NAME, "psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-U", user, "-d", "measured", *words], input=sql,
                          capture_output=True, encoding="utf-8")
    assert done.returncode == 0, done.stderr[-2000:]
    return done.stdout
def up(database="measured"):
    for _ in range(120):
        if subprocess.run(["docker", "exec", NAME, "pg_isready", "-h", "127.0.0.1", "-d", database], capture_output=True).returncode == 0: return
        time.sleep(1)
    sys.exit("the server didn't start")
what = lambda sql: next(name for part, name in [
    ("AS calls, count(*) AS n", "statement totals"), ("shape) >= 5", "statement families"), ("toplevel::text || '/'", "statements"),
    ("'contype'", "constraints"), ("NOT k.convalidated", "unvalidated"), ("mxid_age", "multixact ages"), ("NOT w.granted", "lock waits"),
    ("'ordinal',a.attnum", "columns"), ("c.contype='f'", "foreign keys"), ("AS index_name, pg_relation_size", "index sizes"),
    ("listed.schema_name, listed.index_name", "index sizes"), ("FROM pg_index of_table", "indexes"), ("found.*", "tables"), ("", re.sub(r"\s+", " ", sql)[:60])] if part in sql)
results, failed = [], []
for release, tables in [(release, tables) for release in sys.argv[1].split("-") for tables in (2_000, 10_500)]:
    image, statements = images[release], json.loads(pathlib.Path(f".github/lists/{release}.json").read_text())
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    run("docker", "run", "-d", "--name", NAME, "--memory", "4g", "--shm-size", "1g", "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_DB=measured", image,
        "-c", "shared_preload_libraries=pg_stat_statements", "-c", "fsync=off", "-c", "max_locks_per_transaction=512", "-c", "autovacuum=off", "-c", "shared_buffers=512MB")
    up()
    psql(f"""CREATE EXTENSION pg_stat_statements; CREATE ROLE reader LOGIN; GRANT pg_monitor TO reader;
CREATE TABLE parent(id int PRIMARY KEY); INSERT INTO parent VALUES (1);
SELECT format('CREATE TABLE t_%1$s(id int PRIMARY KEY, parent int %2$s, a text, b timestamptz DEFAULT now(), c numeric, d int %3$s); CREATE INDEX ON t_%1$s(parent, d); INSERT INTO t_%1$s SELECT g, 1, repeat(''x'', 100), now(), g, g FROM generate_series(1, %4$s) g; ANALYZE t_%1$s',
  i, CASE WHEN i % 5 = 0 THEN 'REFERENCES parent(id)' ELSE '' END, CASE WHEN i % 10 = 0 THEN 'CHECK (d > 0)' ELSE '' END, 1 + i % 60) FROM generate_series(1, {tables}) i \\gexec
SELECT format('ALTER TABLE t_%s ADD CONSTRAINT later CHECK (c > 0) NOT VALID', i) FROM generate_series(1, {tables}, 50) i \\gexec
SELECT pg_stat_statements_reset() IS NOT NULL;
SELECT format('SELECT count(*), max(a) FROM t_%s WHERE d > 1', i) FROM generate_series(1, {min(tables, 4_800)}) i \\gexec""")
    psql("CHECKPOINT"); run("docker", "restart", NAME); up()
    for user, sql in [("postgres", "BEGIN; UPDATE parent SET id = 1 WHERE id = 1; SELECT pg_sleep(3000)")] + [
            ("postgres", f"BEGIN; INSERT INTO t_{i} VALUES (100000, NULL, 'x', now(), 1, 1); INSERT INTO t_{i + 1} VALUES (100000, NULL, 'x', now(), 1, 1); DELETE FROM parent WHERE id = 1") for i in range(1, WAITING + 1)]:
        run("docker", "exec", "-d", NAME, "psql", "-Xq", "-U", user, "-d", "measured", "-c", sql)
        if "pg_sleep" in sql: time.sleep(2)
    time.sleep(5)
    print(f"{release}, {tables:,} tables, {psql('SELECT count(*) FROM pg_stat_statements').strip()} statements, {psql('SELECT count(*) FROM pg_locks WHERE NOT granted').strip()} waiting", flush=True)
    for pair in statements:
        for age in ("old", "new"):
            run("docker", "exec", "-i", NAME, "tee", "/tmp/asked.sql", input=pair[age] + ";\n")
            times = []
            # The first run of a statement counts too: nothing of it is in the server's memory yet.
            try:
                for _ in range(ROUNDS):
                    said = psql("\\timing on\n\\o /tmp/answer\n\\i /tmp/asked.sql\n", "reader")
                    times.append(float(re.findall(r"Time: ([\d.]+) ms", said)[-1]))
            except AssertionError as refused:
                failed.append((release, what(pair[age]), age)); print("  REFUSED", *failed[-1], str(refused)[:300], flush=True)
                continue
            rows, size = run("docker", "exec", NAME, "sh", "-c", "wc -lc < /tmp/answer").split()
            first, rest = times[0], sorted(times[1:])
            results.append(dict(release=release, tables=tables, what=what(pair[age]), age=age, rows=int(rows), bytes=int(size), first_ms=first, median_ms=rest[len(rest) // 2], slowest_ms=rest[-1]))
            r = results[-1]
            print(f"  {r['what']:20} {age}  {int(rows):6} lines {int(size) / 1048576:6.2f} MiB  first {first:7.1f}  middle {r['median_ms']:7.1f}  slowest {r['slowest_ms']:7.1f} ms", flush=True)
(out / "lists.json").write_text(json.dumps(results, indent=1))
over = [r for r in results if r["age"] == "new" and max(r["first_ms"], r["slowest_ms"]) > 500]
print("over 500 ms:", over or "none")
sys.exit(bool(failed))
