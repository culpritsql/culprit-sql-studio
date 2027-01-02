"""lab.py <year> <round.py> <sizes> <out> <sessions program> <pid of its build>"""
import hashlib, importlib.util, json, os, re, statistics, sys, time
from pathlib import Path
sys.path.insert(0, "dev")
import measure_investigations as m

year, round_file, sizes, out, program, building = sys.argv[1:7]
out = Path(out)
spec = importlib.util.spec_from_file_location("round", round_file); rnd = importlib.util.module_from_spec(spec); spec.loader.exec_module(rnd)
IMAGE = f"mcr.microsoft.com/mssql/server:{year}-latest"
SMALL = dict(jobs=5, outcomes=100, backups=500, suspects=10, databases=5, pools=2, plans=300, health_mb=1)

# Each statement of a batch that runs by itself, also the inner ones: what compiling it cost, what it used, and the start of its text.
KEPT = """SET QUOTED_IDENTIFIER ON; SET NOCOUNT ON;
SELECT CONCAT('KEPT ', q.stmt.value('declare namespace p="http://schemas.microsoft.com/sqlserver/2004/07/showplan"; (//p:QueryPlan/@CompileCPU)[1]','int'), ' ',
 q.stmt.value('declare namespace p="http://schemas.microsoft.com/sqlserver/2004/07/showplan"; (//p:QueryPlan/@CompileMemory)[1]','int'), ' ',
 q.stmt.value('declare namespace p="http://schemas.microsoft.com/sqlserver/2004/07/showplan"; (//p:StmtSimple/@StatementOptmEarlyAbortReason)[1]','varchar(40)'), ' ',
 s.execution_count, ' ', s.total_worker_time / 1000, ' ', s.max_worker_time / 1000, ' ', s.max_logical_reads, ' ', s.max_grant_kb, ' ', s.total_rows, ' | ',
 REPLACE(REPLACE(SUBSTRING(t.text, s.statement_start_offset / 2 + 1, 90), CHAR(13), ' '), CHAR(10), ' '))
FROM sys.dm_exec_query_stats s CROSS APPLY sys.dm_exec_sql_text(s.sql_handle) t
OUTER APPLY sys.dm_exec_text_query_plan(s.plan_handle, s.statement_start_offset, s.statement_end_offset) p CROSS APPLY (SELECT TRY_CONVERT(xml, p.query_plan) AS stmt) q
WHERE t.text LIKE N'%culprit%' AND t.text NOT LIKE N'%KEPT %' ORDER BY s.creation_time"""
SESSION = m.SETTINGS

def quoted(text): return "N'" + text.replace("'", "''") + "'"

def call(sql, values):
    """As the driver sends it: each number is a bigint."""
    if values is None: return sql
    names = [f"@P{at + 1}" for at in range(len(values))]
    return f"EXEC sys.sp_executesql {quoted(sql)}, N'{','.join(name + ' bigint' for name in names)}', {','.join(f'{name}={value}' for name, value in zip(names, values))}"

def send(server, name, requests, rounds=1, seconds=None):
    """Sends these one after the other in one session, and says what each cost and what came back."""
    file = "lab_" + hashlib.md5(f"{name}{time.time()}".encode()).hexdigest()[:10]
    server.record(file, False)
    batches = [SESSION]
    for at in range(rounds):
        batches += [f"SELECT /* culprit cost start {name} {at} */ 1", *requests, f"SELECT /* culprit cost end {name} {at} */ 1"]
    if seconds: m.STATEMENT_SECONDS = str(seconds)
    said = server.sql("".join(f"{batch}\nGO\n" for batch in batches), database="measured", host="again", exactly=True)
    server.sql("ALTER EVENT SESSION measured ON SERVER STATE = STOP;")
    runs = []
    for _, events in sorted(server.recorded(file).items()):
        statements, log, temp = [], 0, 0
        for event in events:
            if event["event"] == "transaction_log":
                if event["database_id"] == m.TEMPDB: temp += event["log_record_size"]
                else: log += event["log_record_size"]
            elif event["event"].endswith("_completed"):
                statements.append({"cpu": event["cpu_time"] / 1000, "ms": event["duration"] / 1000, "pages": event["logical_reads"], "disk": event["physical_reads"],
                                   "rows": event["row_count"], "log": log, "temp_log": temp})
                log = temp = 0
            elif event["error"]: statements.append({"error": event["error"][:300]})
            elif event["event"] == "attention": statements.append({"error": "stopped"})
        runs.append(statements)
    return runs, said

def rows_of(said):
    lines = [line.rstrip() for line in said.splitlines()]
    return sorted(line for line in lines if line and not line.startswith(("(", "Changed", "Msg", "HResult")) and line != "1")

def brief(runs):
    told = []
    for run in runs:
        good = [s for s in run if "cpu" in s]; bad = [s["error"] for s in run if "error" in s]
        if not good: told.append("nothing " + "; ".join(bad)); continue
        told.append(f"{len(good)} st slowest {max(s['ms'] for s in good):.0f} ms (first {good[0]['ms']:.0f}), cpu {sum(s['cpu'] for s in good):.0f}, most {max(s['cpu'] for s in good):.0f}, pages {sum(s['pages'] for s in good)}, "
                    f"disk {sum(s['disk'] for s in good)}, rows {sum(s['rows'] for s in good)}, log {sum(s['log'] for s in good)}/{sum(s['temp_log'] for s in good)}" + (" ERRORS " + "; ".join(bad[:2]) if bad else ""))
    return "\n      ".join(told)

def forget(server):
    # A round that asks about the plan cache itself throws only Culprit's own plans out.
    if getattr(rnd, "KEEPS_THE_CACHE", False): return m.forget_culprit(server)
    server.sql("DBCC FREEPROCCACHE WITH NO_INFOMSGS;")

def repeated(server, found, when, pauses, keep):
    """One text again and again: whether the server still has its plan from the time before. A text that has to be compiled again needs its CPU again."""
    chosen = getattr(rnd, "repeated", lambda: {})()
    if not chosen: return
    m.forget_culprit(server)
    for at, pause in enumerate(pauses):
        time.sleep(pause)
        for name, request in chosen.items():
            try: runs, _ = send(server, f"{name} again", [request])
            except Exception as problem: runs = [[{"error": str(problem)[:300]}]]
            found.setdefault(name, {}).setdefault(f"repeated {when}", []).append({"pause": pause, "run": runs[0] if runs else []})
        keep()
    for name in chosen:
        told = [(one["pause"], sum(s.get("cpu", 0) for s in one["run"]), sum(s.get("ms", 0) for s in one["run"]), [s["error"] for s in one["run"] if "error" in s]) for one in found[name][f"repeated {when}"]]
        print(f"## repeated {when} {name}: " + ", ".join(f"after {pause} s {ms:.0f} ms ({cpu:.0f} cpu){' ' + bad[0][:80] if bad else ''}" for pause, cpu, ms, bad in told), flush=True)
    print(server.sql("SET NOCOUNT ON; SELECT CONCAT('CACHED ', p.objtype, ' used ', p.usecounts, ' bytes ', p.size_in_bytes, ' ', RIGHT(t.text, 40)) FROM sys.dm_exec_cached_plans p CROSS APPLY sys.dm_exec_sql_text(p.plan_handle) t "
                     "WHERE t.text LIKE N'%again and again%' AND t.text NOT LIKE N'%CACHED %'; SELECT TOP (6) CONCAT('CLERK ', type, ' ', SUM(pages_kb) / 1024, ' MB') FROM sys.dm_os_memory_clerks GROUP BY type ORDER BY SUM(pages_kb) DESC", check=False), flush=True)

def lab(server, size, result, keep):
    found = result.setdefault(size["name"], {})
    numbers = [int(n) for n in server.value("SELECT object_id FROM sys.objects WHERE type = 'U' AND is_ms_shipped = 0 ORDER BY object_id", database="measured").split()]
    variants = rnd.variants(numbers, int(year), json.loads(Path(round_file).with_name("base-statements.json").read_text()),
                            lambda view: set(server.value(f"SELECT name FROM sys.system_columns WHERE object_id = OBJECT_ID(N'{view}')").split()))
    answers = {}
    for name, requests in variants.items():
        try:
            forget(server)
            cold, said = send(server, name, requests)
            kept = [line[5:] for line in server.sql(KEPT).splitlines() if line.startswith("KEPT ")]
            warm, _ = send(server, name, requests, rounds=3)
            rows = rows_of(said); answers[name] = rows; (out / "rows").mkdir(exist_ok=True)
            (out / "rows" / f"{size['name']}-{name}.txt").write_text("\n".join(rows[:60]))
            same = ""
            base = getattr(rnd, "SAME_AS", {}).get(name)
            if base:
                own, other = set(rows), set(answers.get(base, ()))
                same = f"same rows as {base}" if own == other else f"OTHER ROWS than {base}: {len(own - other)} more, {len(other - own)} fewer"
                if own != other: (out / "rows" / f"{size['name']}-{name}-other.txt").write_text("\n".join([*sorted(own - other)[:20], "-----", *sorted(other - own)[:20]]))
            found[name] = {"cold": cold, "warm": warm, "kept": kept, "rows": len(rows), "same": same}
            print(f"## {size['name']} {name}: {len(rows)} lines {same}\n cold {brief(cold)}\n warm {brief(warm)}", flush=True)
            for line in kept: print("    ", line, flush=True)
        except Exception as problem:
            found[name] = {"problem": str(problem)[:1500]}; print(f"## {size['name']} {name}: PROBLEM {str(problem)[:600]}", flush=True)
        keep()
    # The plan with what each operator did, for the last request of each.
    (out / "plans").mkdir(exist_ok=True)
    for name, requests in variants.items():
        try:
            said = server.sql(f"{SESSION}\nGO\nSET STATISTICS XML ON\nGO\n{requests[-1]}\nGO\n", database="measured", host="plans", exactly=True)
            plans = re.findall(r"<ShowPlanXML.*?</ShowPlanXML>", said, re.S)
            (out / "plans" / f"{size['name']}-{name}.xml").write_text("\n\n".join(plans))
        except Exception as problem: print("no plan of", name, str(problem)[:300])
    # Somebody else has changed one of the tables and hasn't committed yet.
    chosen = getattr(rnd, "BESIDE_A_CHANGE", [])
    if chosen and len(numbers) > 200:
        import threading
        table = server.value(f"SELECT QUOTENAME(OBJECT_SCHEMA_NAME({numbers[120]})) + '.' + QUOTENAME(OBJECT_NAME({numbers[120]}))", database="measured").strip()
        other = threading.Thread(target=lambda: server.sql(f"BEGIN TRAN; ALTER TABLE {table} ADD culprit_lab_column int NULL; WAITFOR DELAY '00:02:00'; ROLLBACK", database="measured", host="other", check=False))
        other.start(); time.sleep(6); began = time.time()
        for name in chosen:
            if time.time() - began > 105: print("no time for", name); continue
            try:
                runs, said = send(server, name, requests := variants[name])
                errors = [line for line in said.splitlines() if "Msg " in line or "time out" in line][:2]
                found.setdefault(name, {})["beside_a_change"] = runs
                print(f"## beside a change {name}\n      {brief(runs)} {errors}", flush=True)
            except Exception as problem: print(f"## beside a change {name}: PROBLEM {str(problem)[:300]}", flush=True)
            keep()
        other.join()
    repeated(server, found, "calm", [1] * 5, keep)
    if size["name"] != "medium" or not Path(program).is_file(): return
    with m.Load(server, program, [("measured idle", size["sessions"], "idle", "SELECT 1")]), m.crowded(server, program, size, "database"):
        time.sleep(20)
        for name, requests in variants.items():
            try:
                m.forget_culprit(server)
                runs, _ = send(server, name, requests, rounds=3)
                found.setdefault(name, {})["overloaded"] = runs
                print(f"## overloaded {name}\n      {brief(runs)}", flush=True)
                if getattr(rnd, "OVERLOADED_PLANS", False):
                    said = server.sql(f"{SESSION}\nGO\nSET STATISTICS XML ON\nGO\n{requests[-1]}\nGO\n", database="measured", host="plans", exactly=True, check=False)
                    (out / "plans" / f"overloaded-{name}.xml").write_text("\n\n".join(re.findall(r"<ShowPlanXML.*?</ShowPlanXML>", said, re.S)))
            except Exception as problem: print(f"## overloaded {name}: PROBLEM {str(problem)[:300]}", flush=True)
            keep()
        repeated(server, found, "overloaded", [1] * 6 + [5] * 12 + [30] * 10, keep)

result = {}
def keep(): (out / f"lab-{year}.json").write_text(json.dumps(result))
for name in sizes.split("+"):
    size = {**m.SIZES[name], "name": name, **(SMALL if name == "large" else {})}
    with m.Server(None, IMAGE, size["memory_gb"]) as server:
        server.prepare(); started = time.time(); server.grow(size); print(f"{name} grown in {time.time() - started:.0f} s", flush=True)
        if hasattr(rnd, "prepare"): rnd.prepare(server, size, int(year))
        if name == "medium":
            for _ in range(200):
                if Path(program).is_file() or not Path(f"/proc/{building}").exists(): break
                time.sleep(5)
        lab(server, size, result, keep)
