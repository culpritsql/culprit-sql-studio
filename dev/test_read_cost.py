"""What Culprit's reads cost: the numbers of a server's own log and views, and the file that keeps them. Without a database or Docker."""

from contextlib import redirect_stdout
import csv
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import postgres_read_cost as postgres
import read_cost

STATISTICS = ("! system usage stats:\n!\t{user:.6f} s user, 0.001000 s system, {elapsed:.6f} s elapsed\n"
              "!\t[{total:.6f} s user, 0.002000 s system total]\n!\t{memory} kB max resident size\n!\t0/0 [0/16] filesystem blocks in/out")


def line(message, detail="", *, session="6a.1", user=postgres.READER):
    """One row as the server writes it on each release. Later releases only have more columns at the end."""
    row = ["2026-12-30 10:00:00 UTC", user, "measured", "106", "172.17.0.1:5000", session, "3", "SELECT", "2026-12-30 09:59:59 UTC", "3/4", "0", "LOG",
           "00000", message, detail, "", "", "", "", "", "", "", "culprit", "client backend"]
    text = io.StringIO()
    csv.writer(text).writerow(row)
    return text.getvalue()


def used(user, elapsed, total, memory=9000):
    return STATISTICS.format(user=user, elapsed=elapsed, total=total, memory=memory)


def run(answered=True, rows=7, **numbers):
    return {"rows": rows, "elapsed_ms": 9, "used": {"cpu_ms": 3, **numbers}, **({} if answered else {"error": {"message": "canceled"}})}


class TheServersOwnNumbers(unittest.TestCase):
    def test_a_read_costs_what_its_whole_sessions_used(self):
        log = (line("connection authorized: user=culprit_reader") + line("PARSE MESSAGE STATISTICS", used(0.002, 0.004, 0.010))
               + line("EXECUTE MESSAGE STATISTICS", used(0.030, 0.050, 0.041, 12000)) + line("disconnection: session time: 0:00:00.1")
               + line("QUERY STATISTICS", used(0.001, 0.002, 0.007), session="6b.1") + line("QUERY STATISTICS", used(9, 9, 9), user="postgres"))
        rows = postgres.log_rows(log)
        self.assertEqual(postgres.from_log(rows), {"messages": 3, "cpu_ms": 52, "duration_ms": 56, "slowest_ms": 50, "session_kb": 12000})

    def test_a_plan_says_its_memory_and_its_workers(self):
        plan = {"Query Text": 'SELECT "a", 1', "Plan": {"Node Type": "Gather", "Workers Launched": 2, "Plans": [
            {"Sort Space Used": 100, "Sort Space Type": "Memory"}, {"Sort Space Used": 900, "Sort Space Type": "Disk"}, {"Peak Memory Usage": 40}]}}
        found = postgres.from_log(postgres.log_rows(line("duration: 1.234 ms  plan:\n" + json.dumps(plan, indent=2))))
        self.assertEqual((found["workers"], found["sort_kb"]), (3, 140))

    def test_the_views_say_pages_and_the_log(self):
        statement = {"query": "SELECT\n 1", "calls": 2, "total_exec_time": 4.5, "total_plan_time": 1.5, "shared_blks_hit": 10, "shared_blks_read": 3,
                     "shared_blks_dirtied": 1, "wal_bytes": 80, "temp_blks_written": 2, "local_blks_written": 0, "rows": 5}
        found = postgres.from_statements([statement, statement])
        self.assertEqual((found["statements"], found["logical_reads"], found["physical_reads"], found["log_bytes"], found["temp_kb"]), (4, 26, 6, 160, 32))
        self.assertEqual(found["dearest"][0], ["SELECT 1", 2, 6.0, 13, 5])

    def test_the_numbers_of_a_run_wait_until_all_its_sessions_have_ended(self):
        server = postgres.Server(postgres.IMAGE, postgres.SIZES["small"])
        half = line("EXECUTE MESSAGE STATISTICS", used(0.002, 0.004, 0.010))
        logs = iter([half, half + line("disconnection: session time: 0:00:00.1")])
        with patch.object(server, "sql", return_value="0"), patch.object(server, "read_log", side_effect=lambda: postgres.log_rows(next(logs))), \
                patch.object(postgres.time, "sleep") as pause:
            self.assertEqual(len(server.settled()), 2)
        self.assertEqual(pause.call_count, 1)
        with patch.object(server, "sql", side_effect=["1", "  process 7 of culprit", "t"]) as asked, patch.object(server, "read_log", return_value=postgres.log_rows(half)), \
                patch.object(postgres.time, "sleep"), patch.object(postgres.time, "monotonic", side_effect=[0, 16]), \
                self.assertRaisesRegex(RuntimeError, "(?s)process 7 of culprit.*session 6a.1 last wrote: EXECUTE MESSAGE STATISTICS"):
            server.settled()
        self.assertIn("pg_terminate_backend", asked.call_args.args[0])

    def test_a_script_that_counts_its_own_work_stops(self):
        server = postgres.Server(postgres.IMAGE, postgres.SIZES["small"])
        with patch.object(server, "start_counting"), patch.object(server, "read_log", return_value=[]), patch.object(server, "sql", return_value="1"), \
                self.assertRaisesRegex(RuntimeError, "its own work"):
            server.nobody_costs_nothing()


    def test_runs_that_the_reader_cannot_see_stop_the_script(self):
        server = postgres.Server(postgres.timescale_image(), postgres.SIZES["small"] | {"aggregates": 0})
        for seen in ("0", "100"):
            with patch.object(server, "sql", side_effect=lambda text: seen if text.startswith("SET ROLE") else "history"):
                if seen == "100":
                    server.grow_jobs()
                else:
                    with self.assertRaisesRegex(RuntimeError, "sees 0 of 100 runs"):
                        server.grow_jobs()


class TheServersContainer(unittest.TestCase):
    def test_timescale_comes_from_the_image_that_the_providers_are_tested_with(self):
        server = postgres.Server(postgres.timescale_image(), postgres.SIZES["small"])
        with patch.object(read_cost.subprocess, "run") as docker:
            server.start()
        self.assertIn("shared_preload_libraries=timescaledb,pg_stat_statements,auto_explain", docker.call_args.args[0])

    def test_no_secret_is_an_argument_and_none_is_printed(self):
        server = postgres.Server(postgres.IMAGE, postgres.SIZES["small"])
        with patch.object(read_cost.subprocess, "run") as docker:
            server.start()
        self.assertFalse(any(secret in " ".join(docker.call_args.args[0]) for secret in server.secrets))
        self.assertEqual(docker.call_args.kwargs["env"]["POSTGRES_PASSWORD"], server.password)
        self.assertEqual(server.redacted(f"a {server.password} b {server.reader_password}"), "a [redacted] b [redacted]")


# Stands in for the compiled test: it says what the real one says and waits for the same answers.
HARNESS = """#!{python}
import json, os, sys
settings = json.loads(os.environ["CULPRIT_READ_COST"])
print("running 1 test")
if settings["reads"] == ["b"]:
    print('SKIP {{"read": "b", "why": "only a case"}}')
    sys.exit(0)
for round in range(settings["rounds"]):
    for word, value in (("READY", {{"whole_server": False}}), ("COST", {{"answer": {{"rows": 1, "elapsed_ms": 2}}}})):
        print(word, json.dumps({{"read": settings["reads"][0], "round": round, **value}}), flush=True)
        assert sys.stdin.readline() == "\\n"
sys.exit({status} if settings["reads"] == ["a"] else 0)
"""


class Fingerprints(unittest.TestCase):
    def of(self, script, reads):
        with tempfile.TemporaryDirectory() as folder:
            program = Path(folder) / "tests"
            program.write_text(f"#!{sys.executable}\n{script}\n")
            program.chmod(0o700)
            with patch.object(read_cost, "built", return_value=str(program)):
                return read_cost.fingerprints("an-engine", 14, reads)

    def test_only_reads_that_are_measured_need_statements(self):
        line = f"STATEMENTS a {'0' * 64}"
        self.assertEqual(self.of(f"print({line!r})", ["a"]), {"a": "0" * 64})
        with self.assertRaisesRegex(RuntimeError, "release 14 has no statements of b"):
            self.of(f"print({line!r})", ["a", "b"])

    def test_a_program_that_fails_says_why(self):
        with self.assertRaisesRegex(RuntimeError, "(?s)an-engine doesn't say.*release 14.*nobody declares it"):
            self.of("import sys; print('STATEMENTS a ' + '0' * 64); sys.exit('nobody declares it')", ["a"])


class Sending(unittest.TestCase):
    def send(self, status, counted=lambda self: self.steps.append("end") or {"cpu_ms": 1}):
        class Server:
            reader_password, steps = "hidden", []
            start_counting = lambda self: self.steps.append("start")
            redacted = lambda self, said: said.replace("hidden", "[redacted]")

        with tempfile.TemporaryDirectory() as folder:
            program = Path(folder) / "harness"
            program.write_text(HARNESS.format(python=sys.executable, status=status))
            program.chmod(0o700)
            Server.counted = counted
            with redirect_stdout(io.StringIO()) as said:
                runs = read_cost.send(server := Server(), str(program), {"engine": "any"}, ["a", "b", "c"], 2, ("from", "until"))
        return runs, server.steps, said.getvalue()

    GOOD = {"rows": 1, "elapsed_ms": 2, "whole_server": False, "used": {"cpu_ms": 1}}

    def test_the_server_counts_from_just_before_a_run_until_just_after_it(self):
        runs, steps, said = self.send(0)
        self.assertEqual(steps, ["start", "end"] * 4)
        self.assertEqual(runs, {"a": [self.GOOD] * 2, "c": [self.GOOD] * 2})
        self.assertIn("b wasn't sent: only a case", said)

    def test_a_read_whose_test_program_fails_has_no_answer_and_the_others_are_still_sent(self):
        runs, _, _ = self.send(1)
        self.assertRegex(read_cost.why_not(runs["a"][-1]), "^run 2: the test program ended with 1")
        self.assertEqual(runs["c"], [self.GOOD] * 2)

    def test_the_scripts_own_reason_is_not_hidden_by_the_test_that_it_leaves(self):
        def counted(self):
            self.steps.append("end")
            if len(self.steps) == 4:
                raise RuntimeError("a session of hidden is still open")
            return {"cpu_ms": 1}

        runs, _, _ = self.send(0, counted)
        self.assertEqual(list(map(read_cost.why_not, runs["a"])), [None, "run 1: a session of [redacted] is still open"])
        self.assertEqual(runs["c"], [self.GOOD] * 2)

    def test_a_test_program_that_hangs_costs_only_its_own_read(self):
        with patch.object(read_cost, "STUCK_SECONDS", 0.2):
            runs, _, _ = self.send(0, lambda self: read_cost.time.sleep(1) if len(self.steps) == 1 else {"cpu_ms": 1})
        self.assertRegex(read_cost.why_not(runs["a"][-1]), "the test program ended with -9")


class TheRecord(unittest.TestCase):
    def test_the_worst_run_counts_and_details_add_only_what_they_alone_see(self):
        stages = {"cold": [run(cpu_ms=50, physical_reads=90)], "quiet": [run(cpu_ms=4, physical_reads=0), run(cpu_ms=6, physical_reads=1)],
                  "beside": [run(rows=9, cpu_ms=5)], "detail": [run(cpu_ms=400, sort_kb=30, strong_locks=["RowExclusiveLock"])],
                  "waits_for_a_change": [run(answered=False, cpu_ms=900)]}
        cost = read_cost.worst(stages)
        self.assertEqual({name: cost[name] for name in ("cpu_ms", "cold_cpu_ms", "physical_reads", "cold_physical_reads", "sort_kb", "rows", "strong_locks", "answered")},
                         {"cpu_ms": 6, "cold_cpu_ms": 50, "physical_reads": 1, "cold_physical_reads": 90, "sort_kb": 30, "rows": 9,
                          "strong_locks": ["RowExclusiveLock"], "answered": True})
        self.assertFalse(read_cost.worst(stages | {"beside": [run(answered=False)]})["answered"])
        self.assertIsNone(read_cost.worst({"cold": [run()]}))

    def result(self, statements, *, answered=True, size="small"):
        return {"server": "18.6", "measured_on": "2026-12-30", "emulated_cpu": False, "statements": {"a": statements},
                "sizes": {size: {"size": {"memory_gb": 4}, "reads": {"a": {"quiet": [run(answered)]}}}}}

    def test_a_read_without_usable_numbers_is_named_with_the_reason(self):
        result = self.result("x")
        self.assertEqual(read_cost.without_answer(["a"], result), [])
        result["sizes"]["small"]["reads"]["a"]["waits_for_a_change"] = [run(answered=False)]
        self.assertEqual(read_cost.without_answer(["a", "b"], result), ["b at small: it was never sent"])
        result["sizes"]["small"]["reads"]["a"]["cold"] = [run(answered=False)]
        self.assertEqual(read_cost.without_answer(["a"], result), ["a at small: canceled"])

    def test_a_script_with_other_stages_says_itself_what_an_answer_is(self):
        result = {"sizes": {"large": {"reads": {"a": {"busy": {"answers": ["put off", None]}, "apart": {"answers": ["ignored"]}}}}}}
        lost = read_cost.without_answer(["a"], result, ("apart",), worst=lambda stages: {"answered": False}, runs=lambda stage: stage["answers"],
                                        why=lambda run: run)
        self.assertEqual(lost, ["a at large: put off"])

    def test_older_numbers_stay_only_for_the_same_statements(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "new" / "18.json"
            kept = lambda: json.loads(path.read_text())["reads"]
            self.assertEqual(read_cost.record(self.result("x"), path), [])
            self.assertEqual(kept()["a"]["sizes"]["small"]["server"], "18.6")
            read_cost.record(self.result("x", size="large"), path)
            self.assertEqual(sorted(kept()["a"]["sizes"]), ["large", "small"])
            read_cost.record(self.result("y", size="large"), path)
            self.assertEqual((kept()["a"]["statements"], list(kept()["a"]["sizes"])), ("y", ["large"]))
            before = path.read_text()
            self.assertEqual(read_cost.record(self.result("y", answered=False), path), ["a at small"])
            self.assertEqual(path.read_text(), before)

    def test_the_files_in_the_repository_look_as_the_script_writes_them(self):
        files = sorted(postgres.RECORDS.glob("*.json"))
        self.assertEqual([path.stem for path in files], ["14", "15", "16", "17", "18"])
        for path in files:
            with tempfile.TemporaryDirectory() as folder:
                record = read_cost.Record(path)
                record.path = Path(folder) / path.name
                record.write()
                self.assertEqual(record.path.read_text(), path.read_text())


if __name__ == "__main__":
    unittest.main()
