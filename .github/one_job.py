"""On GitHub, on one machine: what a branch has to show before it is handed in. Results go to the log, files to the artifact.
Usage: <script> <part> <parts> <commit before> <steps with __> [only the live tests with one of these words, with __]
Steps: bindings, units, consumers, also, live, incidents, polls, ui, rules, cost-<reads with _ and _and_>-<image>-<image>..., so cost-statement_counters-mysql_8_4."""
import importlib, os, pathlib, re, shutil, subprocess, sys, time
before, steps = sys.argv[3], sys.argv[4].split("__"); only = sys.argv[5].split("__") if len(sys.argv) > 5 else [""]
calm = {**os.environ, "CARGO_TERM_COLOR": "never"}; out = pathlib.Path("out").resolve(); out.mkdir(exist_ok=True); red = []
subprocess.run(["git", "checkout", "HEAD^", "--", ".github"], check=True); sys.path.insert(0, "dev"); sys.dont_write_bytecode = True
def run(title, *command, last=9000):
    began = time.time(); done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace", env=calm)
    print(f"#### {title}: exit {done.returncode} after {time.time() - began:.0f} s", flush=True)
    print("\n".join(re.findall(r"(?m)^test result.*$", done.stdout)[-12:]) if not done.returncode else done.stdout[-last:], flush=True)
    if done.returncode: red.append(title)
    return done
MINE = ("culprit-model", "culprit-mysql-portable", "culprit-mysql-knowledge", "culprit-mysql-provider")
EMOJI = r'''import subprocess, sys, threading, time, mysql.connector as c
on = lambda **more: c.connect(host="127.0.0.1", port=int(sys.argv[1]), user="root", password="", ssl_disabled=True, use_pure=True, charset="utf8mb4", **more)
a = on(autocommit=True); k = a.cursor(raw=True)
def ask(sql):
    k.execute(sql); return k.fetchall() if k.description else None
for sql in ("CREATE DATABASE shop", "USE shop", "CREATE TABLE t(a INT PRIMARY KEY, b INT, name VARCHAR(4000), `key` BINARY(16))", "INSERT INTO t VALUES (1,1,'','')"): ask(sql)
holder = on(database="shop"); h = holder.cursor(); h.execute("START TRANSACTION"); h.execute("UPDATE t SET b = 7 WHERE a = 1")
def waits(sql, values):
    try: d = on(database="shop"); q = d.cursor(prepared=values is not None); q.execute(sql, values) if values is not None else q.execute(sql)
    except Exception as e: pass
uuid = bytes.fromhex("9f8ec3c0e29b41d4a716446655440000")
for name, sql, values in [("plain", "UPDATE t SET name = 'Mary' WHERE a = 1", None), ("emoji as text", "UPDATE t SET name = '\U0001f600' WHERE a = 1", None), ("emoji prepared", "UPDATE t SET name = %s WHERE a = 1", ("\U0001f600",)), ("key of 16 bytes prepared", "UPDATE t SET b = 5 WHERE `key` = %s OR a = 1", (uuid,)), ("key from its text", "UPDATE t SET b = 5 WHERE `key` = UUID_TO_BIN('9f8ec3c0-e29b-41d4-a716-446655440000') OR a = 1", None), ("umlaut", "UPDATE t SET name = 'M\u00e4ry' WHERE a = 1", None)]:
    th = threading.Thread(target=waits, args=(sql, values)); th.start(); time.sleep(1)
    for whole in ("SELECT COUNT(*) FROM information_schema.INNODB_TRX", "SELECT COUNT(*) FROM information_schema.PROCESSLIST"):
        try: answer = repr(ask(whole))
        except Exception as e: answer = "REFUSED " + str(e)[:140]
        print("  ", name.ljust(26), whole.ljust(56), answer)
    for id, in ask("SELECT PROCESSLIST_ID FROM performance_schema.threads WHERE PROCESSLIST_COMMAND IN ('Query','Execute') AND PROCESSLIST_ID<>CONNECTION_ID() AND PROCESSLIST_USER='root'"): ask("KILL %d" % int(id))
    th.join()
'''
for step in steps:
    if step == "bindings":
        run("bindings", sys.executable, "-B", "dev/generated_bindings.py", "--write")
        subprocess.run(["git", "add", "-A", "app/src/gen", "packages"]); (out / "bindings.patch").write_text(subprocess.run(["git", "diff", "--cached", "--binary", "HEAD^", "--", "app/src/gen", "packages"], stdout=subprocess.PIPE, encoding="utf-8").stdout)
    elif step == "ui":
        subprocess.run(["npm", "install", "--silent", "-g", "bun"], check=True)
        run("ui", "bash", "-c", "cd app && bun install --frozen-lockfile && bun run check", last=4000)
    elif step == "units":
        for package in MINE: run(package, "cargo", "test", "--locked", "--no-fail-fast", "--all-features", "-p", package, "--lib")
    elif step == "consumers":
        run("consumers compile", "cargo", "check", "--locked", "--workspace", "--exclude", "culprit-app", "--all-targets")
        run("roster", "cargo", "test", "--locked", "--no-fail-fast", "-p", "culprit-provider-roster", "--lib", "mysql")
    elif step == "emoji":
        subprocess.run([sys.executable, "-m", "venv", "/tmp/v"], check=True); subprocess.run(["/tmp/v/bin/pip", "-q", "install", "mysql-connector-python"], check=True)
        pathlib.Path("/tmp/emoji.py").write_text(EMOJI)
        for version, port in (("mysql:9.7", 33297), ("mysql:8.4", 33284)):
            subprocess.run(["docker", "run", "-d", "--name", f"e{port}", "-p", f"127.0.0.1:{port}:3306", "-e", "MYSQL_ALLOW_EMPTY_PASSWORD=1", version], check=True, stdout=subprocess.DEVNULL)
            for _ in range(90):
                if subprocess.run(["docker", "exec", f"e{port}", "mysql", "-uroot", "--protocol=tcp", "-Ne", "SELECT 7"], capture_output=True, text=True).stdout.strip() == "7": break
                time.sleep(2)
            print(f"#### {version}", subprocess.run(["/tmp/v/bin/python", "/tmp/emoji.py", str(port)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout, sep="\n", flush=True)
            subprocess.run(["docker", "rm", "-f", "-v", f"e{port}"], stdout=subprocess.DEVNULL)
    elif step == "clippy":
        packages = [word for package in ("culprit-model", "culprit-portable-roster", "culprit-core", "culprit-mysql-portable", "culprit-mysql-knowledge", "culprit-mysql-provider", "culprit-postgres-family-knowledge") for word in ("-p", package)]
        run("clippy", "cargo", "clippy", "--locked", *packages, "--all-targets", "--", "-D", "warnings")
    elif step == "also":  # Others that read a text through the same masking.
        for package, *words in (("culprit-postgres-family-knowledge", "--lib"), ("culprit-postgres-knowledge", "--lib"), ("culprit-core", "--lib", "redact"), ("culprit-core", "--lib", "n1::"), ("culprit-portable-roster",), ("culprit-checks", "--lib", "case::"), ("culprit-workspace", "--test", "all", "golden::")):
            run(" ".join([package, *words]), "cargo", "test", "--locked", "--no-fail-fast", "-p", package, *words)
    elif step in ("live", "incidents", "polls"):  # Of the provider, of the whole way from a poll to an incident, and what a poll costs 9.7.
        package, *of = ("culprit-mysql-provider", "telemetry::native_tests::", "read::native_tests::", "preview::tests::live_", "interactive_tests::live::") if step == "live" else ("culprit-provider-roster", "bindings::mysql::real_server::operational::")
        built = run("build", "cargo", "test", "--locked", "-p", package, "--lib", "--no-run")
        if built.returncode: continue
        program = re.search(r"Executable unittests \S+ \((\S+)\)", built.stdout)[1]
        smoke = importlib.import_module("smoke-providers")
        for server in ("mysql-9.7", "mysql") if step == "polls" else ("mysql", "mariadb-10.11", "mysql-9.7", "mariadb-12.3", "mysql-8.0"):
            fixture = next(one for one in smoke.FIXTURES if one.name == server); tests = []
            for own in of:
                listed = subprocess.run([program, own, "--ignored", "--list"], stdout=subprocess.PIPE, encoding="utf-8").stdout
                tests += [line.removesuffix(": test") for line in listed.splitlines() if line.endswith(": test") and "restarted_server" not in line and any(word in line for word in (["without_the_servers_lists"] if step == "polls" else only))]
            began, bad = time.time(), 0
            with smoke.Database(fixture) as database:
                database.seed(); env = {**os.environ, **{key: str(value) for key, value in database.test_environment().items()}}
                if step == "polls": env["CULPRIT_POLL_COST"] = "1"
                for test in tests:
                    try:
                        done = subprocess.run([program, test, "--exact", "--ignored", "--nocapture"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace", env=env, timeout=150 if step == "live" else 600); said, code = done.stdout, done.returncode
                    except subprocess.TimeoutExpired as late:
                        said, code = late.stdout or "", "hangs"; said = said.decode(errors="replace") if isinstance(said, bytes) else said
                    if code: bad += 1; red.append(f"{server} {test}"); print(f"#### RED {server} {test}: {code}\n{said[-3000:]}", flush=True)
                    elif step == "polls": print(said[-20000:], flush=True)
                    elif only != [""]: print(f"  green: {test}", *[line[:400] for line in said.splitlines() if ": a statement" in line or "question about a lock" in line], sep="\n    ", flush=True)
            print(f"#### {server}: {len(tests)} tests in {time.time() - began:.0f} s with its start, red {bad}", flush=True)
    elif step.startswith("cost-"):
        import read_cost
        harness = str(read_cost.harness()); _, reads, *images = step.split("-"); reads = ",".join("mysql." + read.replace("_", "-") for read in reads.split("_and_"))
        for image in images:
            name = image.replace("_", ":", 1).replace("_", ".")
            command = [sys.executable, "-B", "dev/mysql_read_cost.py", str(out / f"{image}.json"), "--image", name, "--reads", reads, "--harness", harness, "--record"]
            print(f"#### cost on {name}", flush=True); began = time.time()
            if subprocess.run(command).returncode: red.append(f"cost on {name}")
            print(f"#### after {time.time() - began:.0f} s", flush=True)
            shutil.copytree("crates/engines/mysql/knowledge/src/reads/capture/recipes/measured_cost", out / "measured_cost", dirs_exist_ok=True)
    elif step == "rules":
        subprocess.run(["git", "checkout", "HEAD^", "--", "."], check=True); sys.stdout.flush(); began = time.time()
        rules = subprocess.run([sys.executable, "-B", "dev/rule_mutation.py", "--since", before, *("--package=" + package for package in MINE), "--minutes", "45"], env=calm).returncode
        print(f"#### changed rules: exit {rules} after {time.time() - began:.0f} s", flush=True)
        if rules: red.append("changed rules")
    else: raise SystemExit(f"no step {step}")
print("#### RED:", ", ".join(red) or "nothing"); sys.exit(bool(red))
