"""What Live, `culprit blocking` and a scan say to logins with and without the rights, while somebody waits and while nobody does.
Real PostgreSQL 19 and 15 and YugabyteDB, and the command line program of the commit that is checked out."""
import os, pathlib, re, subprocess, time
OUT = pathlib.Path("/tmp/out"); OUT.mkdir(exist_ok=True)
fixtures = pathlib.Path("dev/smoke-providers.py").read_text()
YB = re.search(r'"(yugabytedb/yugabyte@sha256:\w+)"', fixtures)[1]
os.environ |= {"CULPRIT_KEYCHAIN": "off", "CULPRIT_HOME": "/tmp/home", "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_INCREMENTAL": "0", "PW": "only-here"}
begin = time.time()
with open(OUT / "build.txt", "w") as log: subprocess.run(["cargo", "build", "--locked", "-p", "culprit-cli"], stdout=log, stderr=log, check=True)
culprit = next(str(path) for path in pathlib.Path("target/debug").glob("culprit*") if path.is_file() and os.access(path, os.X_OK) and path.suffix == "")
print("built", culprit, round(time.time() - begin), "s", flush=True)
def sh(*words, wait=120, **more):
    try: done = subprocess.run(words, capture_output=True, text=True, timeout=wait, **more)
    except subprocess.TimeoutExpired: return "TIMED OUT"
    return (done.stdout + done.stderr).strip() + (f"\n[exit {done.returncode}]" if done.returncode else "")
def server(name, image, options, start, client, user, database, roles):
    out = open(OUT / f"{name}.txt", "w")
    def say(*text): print(*text, file=out, flush=True)
    sh("docker", "run", "-d", "--name", name, *options, image, *start, wait=600)
    address = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name)
    port = "5433" if name == "yb" else "5432"
    def words(login, application, text): return ["docker", "exec", "-e", "PGPASSWORD=only-here", "-e", f"PGAPPNAME={application}", name, *client, "-h", address, "-U", login, "-d", database, "-X", "-q", "-c", text]
    def sql(text, login=user): return sh(*words(login, "prepares", text))
    for _ in range(90):
        if "1 row" in sql("SELECT 1"): break
        time.sleep(2)
    say(sql("SELECT version()"))
    say(sql("CREATE TABLE orders(id int PRIMARY KEY,n int)"), sql("INSERT INTO orders VALUES (1,0),(2,0)"))
    for role, rights in {"payroll": "", "billing": "", **roles}.items():
        say(role, rights, sql(f"CREATE ROLE {role} LOGIN PASSWORD 'only-here'"), sql(f"GRANT {rights} TO {role}") if rights else "")
    say(sql("GRANT ALL ON orders TO payroll,billing"))
    for role in roles: say(sh(culprit, "--format", "text", "conn", "add", f"{name}-{role}", "--url", f"postgres://{role}@{address}:{port}/{database}?sslmode=disable", "--password-env", "PW", "--env", "production", "--engine", "yugabyte" if name == "yb" else "postgres"))
    session = lambda *of: subprocess.Popen(words(*of), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    idle = [session("payroll", "pool", "SELECT pg_sleep(900)") for _ in range(30 if name != "yb" else 5)]
    time.sleep(5)
    def look(moment):
        for role in roles:
            one = f"{name}-{role}"
            for ask in (["live", one], ["blocking", one], ["waits", one, "--now", "--seconds", "3"], ["--json", "blocking", one], ["--json", "live", one]):
                say(f"\n===== {moment}, {role} [{roles[role]}] $ culprit {' '.join(ask)}\n" + sh(culprit, *([] if ask[0] == "--json" else ["--format", "text"]), *ask))
    look("nobody waits")
    chain = [session("payroll", "orders-api", "BEGIN; UPDATE orders SET n=1 WHERE id=1; SELECT pg_sleep(900); ROLLBACK")]; time.sleep(4)
    chain.append(session("billing", "invoices", "BEGIN; UPDATE orders SET n=2 WHERE id=1; ROLLBACK")); time.sleep(4)
    look("one waits")
    for role in roles:
        one = f"{name}-{role}"
        for ask in (["scan", one], ["dashboard", one], ["doctor", one], ["resources", one]): say(f"\n===== one waits, {role} [{roles[role]}] $ culprit {' '.join(ask)}\n" + sh(culprit, "--format", "text", *ask, wait=240))
        (OUT / f"{one}-scan.json").write_text(sh(culprit, "--json", "scan", one, wait=240))
    for one in idle + chain: one.kill()
    sh("docker", "rm", "-f", name)
trust = ["-e", "POSTGRES_PASSWORD=only-here"]
few = ["-c", "max_connections=40"]
for name, image in (("pg19", "postgres:19.0"), ("pg15", "postgres:15")):
    server(name, image, trust, few, ["psql"], "postgres", "postgres", {"looks": "", "stats": "pg_read_all_stats"})
server("yb", YB, [], ["bin/yugabyted", "start", "--background=false", "--callhome=false", "--ui=false"], ["bin/ysqlsh"], "yugabyte", "yugabyte",
       {"looks": "", "stats": "pg_read_all_stats", "locks": "yb_db_admin", "sees_all": "pg_read_all_stats,yb_db_admin"})
print("done", round(time.time() - begin), "s")
