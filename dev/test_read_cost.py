"""What Culprit's reads cost: the numbers of a server's own log and views, and the file that keeps them. Without a database or Docker."""

import contextlib
from contextlib import redirect_stdout
import csv
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, create_autospec, patch

import postgres_read_cost as postgres
import read_cost
import yugabyte_read_cost as yugabyte

STATISTICS = ("! system usage stats:\n!\t{user:.6f} s user, 0.001000 s system, {elapsed:.6f} s elapsed\n"
              "!\t[{total:.6f} s user, 0.002000 s system total]\n!\t{memory} kB max resident size\n!\t0/0 [0/16] filesystem blocks in/out")


def counter_set(row, source=yugabyte.LONG_WAITS):
    """A row of an operational answer, as the product writes it. A saved one shows that these are the right places."""
    return {"data": {"source": source, "body": {"kind": "counter-set", "data": row}}}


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

    def test_the_end_of_a_session_is_never_asked_of_its_parallel_workers(self):
        server = postgres.Server(postgres.IMAGE, postgres.SIZES["small"])
        with patch.object(server, "sql", return_value="0") as asked:
            server.end_sessions("culprit-beside")
        self.assertTrue(asked.call_args_list[0].args[0].endswith("application_name = 'culprit-beside' AND leader_pid IS NULL"))

    def test_a_script_that_counts_its_own_work_stops(self):
        server = postgres.Server(postgres.IMAGE, postgres.SIZES["small"])
        with patch.object(server, "start_counting"), patch.object(server, "read_log", return_value=[]), patch.object(server, "sql", return_value="1"), \
                self.assertRaisesRegex(RuntimeError, "its own work"):
            server.nobody_costs_nothing()


class WhenThePlacesForLocksRunOut(unittest.TestCase):
    """The damage is that somebody else's statement fails, so that is what the script looks for."""

    def test_the_log_says_who_had_no_place(self):
        full = lambda user: line("out of shared memory", user=user).replace(",00000,", ",53200,")
        said = full("postgres") + full(postgres.READER) + line("canceling statement", user="postgres")
        self.assertEqual(postgres.refused_beside(said), ["postgres: out of shared memory"])

    def test_a_run_that_costs_somebody_else_a_statement_has_a_fault(self):
        ran = lambda **more: {"rows": 1, "elapsed_ms": 1, **more}
        good = ran(used={"locked_beside": 12, "refused_beside": []})
        harmful = ran(used={"locked_beside": 12, "refused_beside": ["postgres: out of shared memory"]})
        proves_nothing = ran(used={"locked_beside": 0, "refused_beside": []})
        failed = ran(used={"locked_beside": 12, "refused_beside": []}, error={"message": "out of shared memory"})
        postgres.crowding([good, harmful, proves_nothing, failed])
        self.assertEqual([run["faults"] for run in (good, harmful, proves_nothing, failed)], [
            [], ["1 statements of other sessions had no place for their locks, the first: postgres: out of shared memory"],
            ["no other session took a lock meanwhile"], ["it failed although the server had places for 150 more locks"]])
        result = {"sizes": {"small": {"reads": {"a": {"quiet": [run()], "locks_fill_up": [good, harmful]}}}}}
        self.assertEqual(read_cost.without_answer(["a"], result), [f"a at small: {harmful['faults'][0]}"])

    def test_a_stage_with_places_left_stops_the_script(self):
        server = postgres.Server(postgres.IMAGE, postgres.SIZES["small"])
        for said, is_full in (("", False), (RuntimeError("SQL failed: ERROR:  out of shared memory"), True), (RuntimeError("syntax error"), False)):
            with patch.object(server, "sql", side_effect=[said]):
                self.assertEqual(server.has_no_place_for(300), is_full)
        with patch.object(server, "places_left", return_value=10_000), patch.object(postgres.Statement, "__enter__"), \
                patch.object(postgres.Statement, "__exit__") as ended, patch.object(server, "has_no_place_for", return_value=False), \
                self.assertRaisesRegex(RuntimeError, "would prove nothing"):
            postgres.Crowded(server, "locks_nearly_all_taken").__enter__()
        self.assertEqual(ended.call_count, 1)

    def test_a_read_and_the_session_beside_it_fit_into_the_places_that_are_left(self):
        most = postgres.read_cost.lock_limits
        with patch.object(read_cost, "declared", return_value="LOCKS a 64\nLOCKS b 64 and 1 of 20"):
            own = max(most("any", 14, 0).values())
        self.assertLess(own + postgres.LOCKS_BESIDE, postgres.PLACES_LEFT)


class TheServersContainer(unittest.TestCase):
    def test_a_standby_copies_its_primary_and_hides_the_password(self):
        primary = postgres.Server(postgres.IMAGE, postgres.SIZES["medium"])
        standby = postgres.Standby(primary)
        with patch.object(read_cost.subprocess, "run") as docker, patch.object(primary, "sql"):
            docker.return_value.stdout = "172.17.0.2\n"
            standby.start()
        words = docker.call_args.args[0]
        self.assertIn("pg_basebackup -h 172.17.0.2", " ".join(words))
        self.assertIn("max_connections=400", words)
        self.assertLess(words.index("--entrypoint"), words.index(postgres.IMAGE))
        self.assertFalse(any(secret in " ".join(words) for secret in standby.secrets))
        self.assertEqual((docker.call_args.kwargs["env"]["PGPASSWORD"], standby.reader_password), (primary.password, primary.reader_password))

    def test_timescale_comes_from_the_image_that_the_providers_are_tested_with(self):
        server = postgres.Server(postgres.timescale_image(), postgres.SIZES["small"])
        with patch.object(read_cost.subprocess, "run") as docker:
            server.start()
        self.assertIn("shared_preload_libraries=timescaledb,pg_stat_statements,auto_explain", docker.call_args.args[0])

    def test_waiting_in_vain_ends_with_what_the_server_shows(self):
        server = postgres.Server("an-image", postgres.SIZES["small"])
        with patch.object(read_cost, "STARTUP_TIMEOUT_SECONDS", -1):
            with patch.object(server, "sql", return_value="now: active Lock tuple: 3 sessions"):
                with self.assertRaisesRegex(TimeoutError, "^a row did not become ready:\nnow: active Lock tuple: 3 sessions$"):
                    server.wait_for(lambda: False, "a row")
            with patch.object(server, "sql", side_effect=RuntimeError(f"no server for {server.password}")), self.assertRaises(TimeoutError) as failed:
                server.wait_for(lambda: False, "a row")
        self.assertIn("a row did not become ready, and the server doesn't say why: no server for", str(failed.exception))
        self.assertNotIn(server.password, str(failed.exception))

    def test_no_secret_is_an_argument_and_none_is_printed(self):
        server = postgres.Server(postgres.IMAGE, postgres.SIZES["small"])
        with patch.object(read_cost.subprocess, "run") as docker:
            server.start()
        self.assertFalse(any(secret in " ".join(docker.call_args.args[0]) for secret in server.secrets))
        self.assertEqual(docker.call_args.kwargs["env"]["POSTGRES_PASSWORD"], server.password)
        self.assertEqual(server.redacted(f"a {server.password} b {server.reader_password}"), "a [redacted] b [redacted]")


class YugabyteDB(unittest.TestCase):
    def started(self, size):
        """What the script says to Docker when it starts such a server, and the server."""
        server = yugabyte.Server("an-image", yugabyte.SIZES[size])
        with patch.object(read_cost.subprocess, "run") as docker:
            server.start()
        return server, docker.call_args

    def test_every_read_has_something_to_show_at_every_size(self):
        for size in yugabyte.SIZES.values():
            for stage in ("cold", "quiet", yugabyte.QUICK, *yugabyte.BUSY, "waits_for_a_change", yugabyte.SLOW, yugabyte.ELSEWHERE, yugabyte.HANGING, yugabyte.FULL):
                read_cost.expect_something(yugabyte.READS, yugabyte.planted(size, stage))

    def test_a_node_that_has_just_started_knows_no_statement_and_no_session(self):
        least = lambda stage: {part.what or part.source: part.least for parts in yugabyte.planted(yugabyte.SIZES["crowd"] | {"costliest": "7"}, stage).values() for part in parts}
        cold, busy = least("cold"), least("beside")
        own = ("sessions", "statements", "statements that took the most time", "ended queries")
        self.assertEqual([cold[name] for name in own], [0] * 4)
        self.assertEqual([busy[name] for name in own], [1301, 300, 1, 2])
        self.assertEqual((cold["tables"], cold["nodes"], busy["sessions that wait"]), (100, 1, 200))

    def test_only_a_session_that_waits_for_a_lock_counts_as_waiting_and_only_with_its_blocker_is_the_answer_whole(self):
        row = lambda pid, waits, **wait: {"data": {"key": {"session": {"id": f"node:{pid}"}}, "waiting_on_lock": waits, "wait": {"native_type": "RPCWait: StorageFlush"} | wait}}
        records = [row(1, None), row(2, False), row(3, True), row(4, True, owners=[{"session": "node:1"}])]
        [there, waiting, named] = yugabyte.planted(yugabyte.SIZES["small"], "beside")["yugabyte.activity"]
        self.assertEqual([one.seen(records) for one in (there, waiting, named)], [4, 2, 1])

    def test_changes_that_the_storage_applies_late_are_told_apart_and_no_session_waits_for_another_one(self):
        def row(statement, shown="TableRead", why="slow-disk", node="node"):
            said = {"slow-ms": "9000", "slow-node": node, "waited-for": why} | ({"storage-event": shown} if shown else {})
            return counter_set({"identity": {"id": "a-request", "qualifiers": {"query-id": statement}}, "properties": said})
        size = yugabyte.SIZES["small"] | {"slow_statements": ("41", "42")}
        [single, several] = [part for part in yugabyte.planted(size, yugabyte.SLOW)["yugabyte.operational"] if "slow changes" in part.what]
        others = [row("7"), row("41", why="held-row"), row("41", node="another"), row("41", shown=None)]
        # A change that reads its row first can wait for the storage in either of the two.
        self.assertEqual([part.seen([row("41"), row("41", "TableWrite"), row("42", "StorageFlush"), *others]) for part in (single, several)], [2, 1])
        self.assertEqual([part.least for part in (single, several)], [yugabyte.WRITERS] * 2)
        server = yugabyte.Server("an-image", yugabyte.SIZES["small"])

        def slowed(statements):
            told = iter(statements)
            with patch.object(server, "inside") as inside, patch.object(yugabyte.Sessions, "__enter__"), patch.object(yugabyte.Sessions, "__exit__"), \
                    patch.object(server, "wait_for"), patch.object(yugabyte.time, "monotonic", side_effect=[100, 112]), patch.object(yugabyte.time, "sleep") as waited, \
                    patch.object(server, "sql", side_effect=lambda text: next(told) if "query_id" in text else "4"):
                with yugabyte.SlowStorage(server) as slow:
                    pass
            self.assertEqual([call.args[-1] for call in inside.call_args_list], ["8000", "0"], "the storage is quick again afterwards")
            waited.assert_called_once_with(48)  # An incident opens after 30 seconds of it, and this makes 60.
            return slow
        slow = slowed(("41", "42"))
        self.assertEqual(slow.statements, ("41", "42"))
        self.assertEqual([some.script for some in slow.sessions], ["\\set id 10 + :client_id\nUPDATE app.quick SET changes = changes + 1 WHERE id = :id;",
                                                                   "\\set id 20 + 10 * :client_id\nUPDATE app.quick SET changes = changes + 1 WHERE id BETWEEN :id AND :id + 9;"])
        for unknown in (("41", "41"), ("41", "")):
            with self.assertRaisesRegex(RuntimeError, "tell the slow changes apart"):
                slowed(unknown)

    def test_work_on_a_healthy_disk_may_not_count_as_slow_storage(self):
        slow = lambda ms: counter_set({"identity": {"id": "a-request"}, "properties": {"waited-for": "slow-disk", "slow-ms": str(ms)}})
        answer = {"sources": [{"source": yugabyte.LONG_WAITS, "state": "complete", "records": 1}]}
        lost = lambda stage, ms: [line for line in read_cost.hidden(yugabyte.planted(yugabyte.SIZES["cluster"], stage)["yugabyte.operational"], answer, [slow(ms)])
                                  if "at most" in line]
        self.assertEqual(yugabyte.OPENS_AFTER_MS, 30_000, "it's the limit of the product")
        for stage in ("quiet", yugabyte.QUICK, *yugabyte.BUSY, yugabyte.ELSEWHERE, yugabyte.HANGING):
            self.assertEqual(lost(stage, 30_000), ["it shows 1 requests that open an incident about slow storage in long-request-waits, and there are at most 0"], stage)
            self.assertEqual(lost(stage, 29_999), [], "one slow call beside a lot of work opens nothing")
        self.assertEqual([lost(stage, 30_000) for stage in (yugabyte.SLOW, yugabyte.FULL)], [[], []])
        [opens] = [part for part in yugabyte.planted(yugabyte.SIZES["small"], yugabyte.SLOW)["yugabyte.operational"] if "open an incident" in part.what]
        self.assertEqual(read_cost.hidden([opens], answer, [slow(29_999)]), [f"it shows 0 of 1 {opens.what} of {opens.source} and doesn't say why"])
        self.assertEqual(read_cost.hidden([opens], answer, [slow(30_000)]), [])
        parts = {part.what: part for part in yugabyte.planted(yugabyte.SIZES["small"], "beside")["yugabyte.operational"]}
        self.assertEqual([parts[what].seen([slow(5_012), slow(700)]) for what in (yugabyte.SLOW_CALLS, yugabyte.LONGEST_MS)], [2, 5_012])
        self.assertEqual([parts[what].seen([]) for what in (yugabyte.SLOW_CALLS, yugabyte.LONGEST_MS)], [0, 0])

    def test_the_script_reads_a_saved_record_of_the_product(self):
        saved = json.loads((read_cost.ROOT / "fixtures/retained/memory_clerks.json").read_text())
        [record, *_] = [record for part in saved if isinstance(part, list) for record in part]
        [row] = read_cost.bodies([record], "counter-set")
        self.assertEqual(record["data"] | counter_set(row, record["data"]["source"])["data"], record["data"], "the rows of these tests have this shape too")
        self.assertTrue(row["identity"]["id"] and row["identity"]["qualifiers"])
        self.assertTrue(all(counter["native_name"] and int(counter["value"]["value"]) >= 0 for counter in row["counters"]))

    def test_that_there_is_none_counts_only_if_the_same_check_sees_one_in_another_stage(self):
        none = f"requests that open an incident about slow storage of {yugabyte.LONG_WAITS}"
        self.assertEqual(read_cost.blind({none}, [{"seen": {none: 0}}, {"error": "late"}, {"seen": {none: 2}}]), [])
        self.assertEqual(read_cost.blind({none}, [{"seen": {none: 0}}, {"error": "late"}]), [f"nothing proves that the script can see {none}"])
        for sees, wrong in ((1, []), (0, [f"nothing proves that the script can see {name} of {yugabyte.LONG_WAITS}" for name in
                                          ("requests that open an incident about slow storage", "requests that wait for a row")])):
            seen = {f"{name} of {yugabyte.LONG_WAITS}": sees for name in ("requests that open an incident about slow storage", "requests that wait for a row")}
            run = {"rows": 1, "elapsed_ms": 2, "whole_server": False, "used": {"cpu_ms": 1}, "faults": [], "seen": seen}
            found, _ = self.stages("a program", [run], reads=["yugabyte.operational"])
            self.assertEqual(found["yugabyte.operational"][yugabyte.SLOW][-1]["faults"], wrong)

    def test_the_log_says_how_slow_the_storage_was_beside_healthy_work(self):
        seen = {f"{what} of {yugabyte.LONG_WAITS}": count for what, count in ((yugabyte.SLOW_CALLS, 6), (yugabyte.LONGEST_MS, 5_012))}
        runs = [{"used": {}, "elapsed_ms": 1, "faults": [], "seen": seen}, {"used": {}, "elapsed_ms": 1, "faults": [], "seen": {}}]
        _, said = self.stages("a program", runs)
        self.assertIn("slow storage: 6 requests, 5012 ms, 0 requests, 0 ms. An incident opens at 30000 ms", said)
        self.assertNotIn("slow storage:", self.stages("a program", runs[1:])[1])

    def test_others_work_on_the_slow_node_through_nodes_of_their_own(self):
        size = yugabyte.SIZES["five_nodes"]
        server = yugabyte.Server("an-image", size)
        other = server.through(4)
        self.assertEqual([one.client()[-1] for one in (server, other)], [server.name, "127.0.0.4"])
        self.assertEqual((other.bench()[-1], other.name), ("127.0.0.4", server.name))
        [part] = yugabyte.planted(size | {"others": [3, 4]}, yugabyte.FAR_CASE)[yugabyte.NODE_WORK]
        self.assertEqual(part.least, 3)

    def test_a_session_that_does_not_end_is_killed_and_the_run_goes_on(self):
        for left, killed in (("0", []), ("71", [("kill", "-9", "71")])):
            server = yugabyte.Server("an-image", yugabyte.SIZES["cluster"])
            there = iter([left, *["0"] * 2])

            def answer(text):
                self.assertEqual(ready.called, inside.called, "the server starts again if the system ends one of its processes")
                return "" if "terminate" in text else left if text.startswith("SELECT pid") else next(there)
            with patch.object(postgres.subprocess, "run"), patch.object(server, "sql", side_effect=answer), patch.object(server, "inside") as inside, \
                    patch.object(server, "wait_until_ready") as ready, patch.object(yugabyte.time, "sleep"), \
                    patch.object(server, "waits", return_value="what it waits for"), patch.object(read_cost.time, "monotonic", side_effect=[0, 61, 61]), \
                    redirect_stdout(io.StringIO()) as said:
                yugabyte.long_scan(server).__exit__()
            self.assertEqual([call.args for call in inside.call_args_list], killed)
            self.assertEqual("what it waits for" in said.getvalue(), bool(killed))

    def test_quick_changes_without_samples_end_the_run_and_none_of_them_waits_for_a_row_or_for_slow_storage(self):
        server = create_autospec(yugabyte.Server, instance=True)
        server.wait_for.side_effect = TimeoutError("samples of five statements")
        with patch.object(yugabyte, "Sessions", MagicMock()), self.assertRaises(TimeoutError):
            yugabyte.quick_changes(server)
        # Each of them is looked for by its own session, so the samples of others neither count nor stand in the way.
        inside = ("a function in SELECT", "a function in INSERT", "a trigger for UPDATE", "a trigger for INSERT")
        shown = {"committed": {"%": 40, "TableWrite": 25}, **{name: {"%": 40, "TableWrite": 0} for name in inside}, "somebody else": {"%": 300, "TableWrite": 300}}
        answers = lambda text: str(next(waits for name, waits in shown.items() if f"'{name}'" in text)[re.search("LIKE '(.+?)'", text)[1]])
        for session, wait, seconds, enough in ((None, None, None, True), ("committed", "TableWrite", 19, False), *((name, "%", 34, False) for name in inside)):
            server, looked = create_autospec(yugabyte.Server, instance=True), []
            server.sql.side_effect = lambda text: str(seconds) if session and f"'{session}'" in text and f"'{wait}'" in text else answers(text)
            server.wait_for.side_effect = lambda ready, what: looked.append(ready())
            sessions = [MagicMock() for _ in ("committed", *inside)]
            for some, name in zip(sessions, ("committed", *inside)):
                some.name = name
            with patch.object(yugabyte, "Sessions", side_effect=sessions) as started:
                yugabyte.quick_changes(server)
            self.assertEqual(looked, [enough], session)
        rows = [int(first) for call in started.call_args_list for first in re.findall(r"change_one\((\d+)", call.args[1])]
        self.assertEqual(rows, [1001, 2001], "one transaction would wait for the rows of the other")
        wait = lambda why, reason: counter_set({"identity": {"id": "a-request"}, "properties": {
            why: reason, "storage-event": "TableWrite", "waited-ms": "49000", "slow-ms": "49000"}})
        answer = {"sources": [{"source": yugabyte.LONG_WAITS, "state": "complete", "records": 1}]}
        parts = yugabyte.planted(yugabyte.SIZES["cluster"], yugabyte.QUICK)["yugabyte.operational"]
        wrong = lambda *found: [line for line in read_cost.hidden(parts, answer, [wait(*found)]) if "at most" in line]
        self.assertEqual(wrong("waited-for", "held-row"), ["it shows 1 requests that wait for a row in long-request-waits, and there are at most 0"])
        self.assertEqual(wrong("waited-for", "slow-disk"), ["it shows 1 requests that open an incident about slow storage in long-request-waits, and there are at most 0"])
        self.assertEqual(wrong("not-known-because", "not-allowed"), [], "it is long, and nobody can say why")

    def test_only_the_node_that_is_full_counts_and_with_the_numbers_of_the_server(self):
        def row(node, used, limit=64):
            counters = [{"native_name": name, "value": {"kind": "integer", "value": str(value)}} for name, value in (("tracked", used), ("hard_limit", limit)) if value]
            return counter_set({"identity": {"id": node}, "counters": counters}, "yb_servers_metrics")
        [full] = [part for part in yugabyte.planted(yugabyte.SIZES["cluster"] | {"full": "z"}, yugabyte.FULL)["yugabyte.operational"] if part.what == "full nodes"]
        self.assertEqual(full.least, 1)
        for rows, seen in (([row("z", 64)], 1), ([row("z", 63)], 0), ([row("a", 99), row("z", 9)], 0), ([row("z", 0, 0)], 0), ([{"data": {}}], 0)):
            self.assertEqual(full.seen(rows), seen, rows)

    def test_a_node_hangs_with_all_its_sessions_and_the_others_go_on(self):
        script = lambda i: self.signalled(i).replace("os.kill(pid, 19)", "print(pid)").replace("os.listdir('/proc')", "PROCESSES").replace("open(f'/proc/", "read(f'/proc/")
        node = lambda i: ["yb-tserver", f"--rpc_bind_addresses=127.0.0.{i}:9100"]
        processes = {1: (0, ["init"]), 10: (1, node(2)), 11: (10, ["postgres"]), 12: (11, ["postgres: a session"]), 20: (1, node(20)), 21: (20, ["postgres"])}

        def read(path):
            _, _, pid, what = path.split("/")
            parent, words = processes[int(pid)]
            return io.StringIO(f"{pid} (a name) S {parent} 0" if what == "stat" else "\0".join(words))
        for i, expected in ((2, "10\n11\n12\n"), (20, "20\n21\n")):
            with redirect_stdout(io.StringIO()) as said:
                exec(script(i), {"PROCESSES": [*map(str, processes), "version"], "read": read})
            self.assertEqual(sorted(said.getvalue().split()), expected.split())
        with self.assertRaisesRegex(SystemExit, "nobody runs node 5"):
            exec(script(5), {"PROCESSES": [*map(str, processes)], "read": read})

    def signalled(self, i):
        server = yugabyte.Server("an-image", yugabyte.SIZES["cluster"])
        with patch.object(server, "inside") as inside:
            server.signal_node(i, 19)
        return inside.call_args.args[2]

    def stages(self, harness, runs=None, size="small", reads=("yugabyte.activity",)):
        """What each read answered in all stages of a played server, and what the script printed. `runs` is what a read answers in each."""
        server = create_autospec(yugabyte.Server, instance=True, size=yugabyte.SIZES[size], port=5433, costliest="7", usual_rate=0.1)
        server.node.return_value, server.waits.return_value = "node", "what the node says about its waits"
        server.processor_seconds.return_value, server.work.return_value, server.memory_used_mb.return_value = 1.0, (1, 1.0), 900
        full = MagicMock(uuid="z", used_and_limit=lambda: [9, 8])
        slow = MagicMock(statements=("41", "42"))
        full.__enter__.return_value, slow.__enter__.return_value = full, slow
        played = [patch.object(yugabyte, name, MagicMock()) for name in ("Sessions", "WaitsElsewhere", "HangingNode", "KilledProcess")]
        played += [patch.object(yugabyte, name, MagicMock(return_value=one)) for name, one in (("FullNode", full), ("SlowStorage", slow))]
        played += [patch.object(yugabyte.postgres, "Statement", MagicMock()), patch.object(yugabyte.time, "sleep"),
                   patch.object(yugabyte, "workload", return_value=(MagicMock(), MagicMock(), MagicMock()))]
        if runs:
            played.append(patch.object(read_cost, "send", side_effect=lambda server, harness, connection, reads, *_: {read: runs for read in reads}))
        with contextlib.ExitStack() as stack, redirect_stdout(io.StringIO()) as said:
            for one in played:
                stack.enter_context(one)
            return yugabyte.measure(server, harness, list(reads), 1, lambda *_: None)["reads"], said.getvalue()

    def test_a_rehearsal_goes_through_every_stage_without_a_read(self):
        found, said = self.stages(None)
        self.assertEqual(found, {})
        healthy, slow = [said.index(words) for words in ("all healthy work is done", "the storage has slept 8 s before each change")]
        waits = [at.start() for at in re.finditer("what the node says about its waits", said)]
        self.assertEqual(len(waits), 2, "nobody can mistake the slow storage for healthy work")
        self.assertTrue(healthy < waits[0] < slow < waits[1], said)

    def test_a_read_that_misses_something_shows_what_the_node_says_about_its_waits(self):
        good = {"rows": 1, "elapsed_ms": 2, "whole_server": False, "used": {"cpu_ms": 1}, "faults": [], "seen": {}}
        alone = ["cold", "quiet", yugabyte.QUICK, *yugabyte.BUSY, "waits_for_a_change", yugabyte.SLOW]
        for size, stages in (("small", alone), ("cluster", [*alone, yugabyte.ELSEWHERE, yugabyte.HANGING, yugabyte.FULL])):
            for run, times in ((good, 2), (good | {"faults": ["it shows no session"]}, len(stages) + 2)):
                found, said = self.stages("program", [run], size)
                self.assertEqual(sorted(found["yugabyte.activity"]), sorted(stages))
                self.assertEqual(said.count("what the node says about its waits"), times)

    def test_the_record_of_the_plans_says_for_each_case_how_many_processes_a_question_had(self):
        run = {"rows": 1, "elapsed_ms": 2, "whole_server": False, "used": {"cpu_ms": 1, "workers": 1}, "faults": [], "seen": {}}
        found, _ = self.stages("a program", [run], reads=[yugabyte.NODE_WORK])
        self.assertEqual({stage: len(runs) for stage, runs in found[yugabyte.NODE_WORK].items()}, {yugabyte.KILLED_CASE: 1, yugabyte.SLOW_CASE: 1, "detail": 2})
        rust = (read_cost.ROOT / "crates/engines/yugabyte/knowledge/src/diagnostic_incident.rs").read_text()
        for incident in yugabyte.INCIDENTS.values():
            self.assertRegex(rust, rf"\b{incident}\(", "the program finds the incident by the product's own name for it")

    def test_the_two_questions_for_long_waits_are_also_counted_by_themselves(self):
        row = lambda query, took: {"query": query, "calls": 1, "rows": 1, "total_exec_time": took, "total_plan_time": 1, "shared_blks_hit": 0, "shared_blks_read": 0}
        rows = [row(f"SELECT 1 FROM {view} {yugabyte.THE_LONG_WAITS}", took) for view, took in (("yb_active_session_history(a)", 40), ('"gv$yb_active_session_history"', 200))]
        cost = yugabyte.Server("an-image", yugabyte.SIZES["small"]).from_statements([*rows, row("SELECT 1 FROM yb_active_session_history(a)", 7)])
        self.assertEqual((cost["long_waits_ms"], cost["long_waits_of_all_nodes_ms"]), (41, 201))
        rust = (read_cost.ROOT / "crates/engines/yugabyte/knowledge/src/docdb.rs").read_text()
        self.assertEqual(rust.count(yugabyte.THE_LONG_WAITS), 1, "the statement still has the words by which the script finds it")

    def test_one_size_has_more_sessions_than_an_answer_and_one_more_nodes_than_culprit_asks_one_by_one(self):
        self.assertGreater(yugabyte.SIZES["crowd"]["sessions"], 1000)
        self.assertGreater(yugabyte.SIZES["cluster"]["nodes"], 16)

    def test_the_server_keeps_the_numbers_that_the_script_reads_and_no_secret_is_an_argument(self):
        server, call = self.started("small")
        words = call.args[0]
        [flags] = [word for word in words if word.startswith("--tserver_flags=")]
        for setting in ("auto_explain.log_format=json", "log_destination=csvlog", "pg_stat_statements.max=20000"):
            self.assertRegex(flags, rf"ysql_pg_conf_csv={{[^}}]*{setting}")
        self.assertFalse(any(secret in " ".join(words) for secret in server.secrets))

    def test_the_node_that_gets_the_reads_is_one_and_not_all_of_its_cluster(self):
        server = yugabyte.Server("an-image", yugabyte.SIZES["cluster"])
        with patch.object(server, "sql", return_value="a1") as asked:
            self.assertEqual(server.node(), "a1")
        self.assertIn("host NOT LIKE '127.0.0.%'", asked.call_args.args[0])
        self.assertTrue(yugabyte.address_of(2).startswith("127.0.0."))
        for wrong in ("", "a1\nb2"):
            with patch.object(server, "sql", return_value=wrong), self.assertRaises(RuntimeError):
                server.node()

    def test_each_other_node_has_an_address_of_its_own(self):
        server = yugabyte.Server("an-image", yugabyte.SIZES["cluster"])
        with patch.object(server, "inside") as inside, patch.object(server, "wait_for"), patch.object(server, "cluster", return_value="its-cluster"):
            server.join_others()
        scripts = [call.args[2] for call in inside.call_args_list if call.args[0] == "sh"]
        for flag in ("rpc_bind_addresses", "pgsql_proxy_bind_address", "pgsql_proxy_webserver_port", "placement_zone"):
            self.assertEqual(len({re.search(rf"--{flag}=(\S+)", script)[1] for script in scripts}), 17, flag)
        self.assertEqual({re.search(r"--placement_uuid=(\S+)", script)[1] for script in scripts}, {"its-cluster"})

    def test_a_cluster_with_a_read_replica_is_not_measured(self):
        server = yugabyte.Server("an-image", yugabyte.SIZES["cluster"])
        for kinds, good in (("primary 18", True), ("primary 1\nread_replica 17", False), ("primary 17", False)):
            with patch.object(server, "sql", return_value=kinds), patch.object(yugabyte.read_cost, "STARTUP_TIMEOUT_SECONDS", -1):
                if good:
                    server.wait_for_all_nodes()
                else:
                    with self.assertRaisesRegex(TimeoutError, f"the cluster has {kinds}"):
                        server.wait_for_all_nodes()

    def test_a_node_works_for_others_too_and_only_the_rest_is_the_read_s(self):
        server = yugabyte.Server("an-image", yugabyte.SIZES["small"])
        with patch.object(postgres.Server, "counted", return_value={"cpu_ms": 9}), patch.object(server, "processor_seconds", return_value=14.0), \
                patch.object(yugabyte.time, "monotonic", return_value=110.0):
            server.began = 10.0, 100.0
            self.assertEqual(server.counted(), {"cpu_ms": 9}, "beside others nobody can tell")
            server.usual_rate = 0.3
            self.assertEqual(server.counted(), {"cpu_ms": 9, "node_cpu_ms": 1000})


# Stands in for the compiled test: it says what the real one says and waits for the same answers.
HARNESS = """#!{python}
import json, os, sys
settings = json.loads(os.environ["CULPRIT_READ_COST"])
print("running 1 test")
if settings["reads"] == ["b"]:
    print('SKIP {{"read": "b", "why": "only a case"}}')
    sys.exit(0)
for round in range(settings["rounds"]):
    with open(settings["records"], "w") as records:
        print(json.dumps({{"stream": "operational-samples", "data": {{"source": "pg_class", "name": "t_1"}}}}), file=records)
    for word, value in (("READY", {{"whole_server": False}}), ("COST", {{"answer": {answer}}})):
        print(word, json.dumps({{"read": settings["reads"][0], "round": round, **value}}), flush=True)
        assert sys.stdin.readline() == "\\n"
sys.exit({status} if settings["reads"] == ["a"] else 0)
"""


class Fingerprints(unittest.TestCase):
    def of(self, script, reads, ask=read_cost.fingerprints):
        with tempfile.TemporaryDirectory() as folder:
            program = Path(folder) / "tests"
            program.write_text(f"#!{sys.executable}\n{script}\n")
            program.chmod(0o700)
            with patch.object(read_cost, "built", return_value=str(program)):
                return ask("an-engine", 14, reads)

    def test_only_reads_that_are_measured_need_statements(self):
        line = f"STATEMENTS a {'0' * 64}"
        self.assertEqual(self.of(f"print({line!r})", ["a"]), {"a": "0" * 64})
        with self.assertRaisesRegex(RuntimeError, "release 14 has no statements of b"):
            self.of(f"print({line!r})", ["a", "b"])

    def test_a_program_that_fails_says_why(self):
        with self.assertRaisesRegex(RuntimeError, "(?s)an-engine doesn't say.*release 14.*nobody declares it"):
            self.of("import sys; print('STATEMENTS a ' + '0' * 64); sys.exit('nobody declares it')", ["a"])


    def test_a_read_with_more_locks_than_it_declares_has_no_usable_numbers(self):
        said = f"STATEMENTS a {'0' * 64}\nLOCKS a 64\nSTATEMENTS b {'0' * 64}\nLOCKS b 64 and 1 of 20"
        limits = self.of(f"print({said!r})", 6400, read_cost.lock_limits)
        self.assertEqual(limits, {"a": 64, "b": 384})
        for read, most in limits.items():
            within, above, unseen = run(locks=most), run(locks=most + 1), run()
            read_cost.too_many_locks(read, [within, above, unseen], limits)
            self.assertEqual(list(map(read_cost.why_not, (within, above, unseen))),
                             [None, f"it had {most + 1} locks at once and declares at most {most}", None])


class Sending(unittest.TestCase):
    # Nothing is known to be there.
    PLANTED = {read: [read_cost.Planted("pg_class", 0)] for read in ("a", "b", "c")}

    def send(self, status, counted=lambda self: self.steps.append("end") or {"cpu_ms": 1}, planted=None, answer='{"rows": 1, "elapsed_ms": 2}'):
        class Server:
            reader_password, steps = "hidden", []
            start_counting = lambda self: self.steps.append("start")
            redacted = lambda self, said: said.replace("hidden", "[redacted]")

        with tempfile.TemporaryDirectory() as folder:
            program = Path(folder) / "harness"
            program.write_text(HARNESS.format(python=sys.executable, status=status, answer=answer))
            program.chmod(0o700)
            Server.counted = counted
            with redirect_stdout(io.StringIO()) as said:
                runs = read_cost.send(server := Server(), str(program), {"engine": "any"}, ["a", "b", "c"], 2, ("from", "until"), planted or self.PLANTED)
        return runs, server.steps, said.getvalue()

    GOOD = {"rows": 1, "elapsed_ms": 2, "whole_server": False, "used": {"cpu_ms": 1}, "faults": [], "seen": {"rows of pg_class": 0}}

    def test_an_answer_shows_what_the_script_put_on_the_server(self):
        named = lambda name: lambda records: sum(record["data"]["name"] == name for record in records)
        runs, _, _ = self.send(0, planted=self.PLANTED | {"a": [read_cost.Planted("pg_class", 1, "table t_1", named("t_1"))],
                                                          "c": [read_cost.Planted("pg_class", 1, "table t_2", named("t_2"))]})
        self.assertIsNone(read_cost.why_not(runs["a"][0]))
        self.assertEqual((runs["a"][0]["seen"], runs["c"][0]["seen"]), ({"table t_1 of pg_class": 1}, {"table t_2 of pg_class": 0}))
        self.assertEqual(read_cost.why_not(runs["c"][0]), "it shows 0 of 1 table t_2 of pg_class and doesn't say why")

    def test_a_stage_in_which_no_round_shows_who_waits_has_no_numbers(self):
        late = '{"rows": 1, "elapsed_ms": 2, "sources": [{"source": "pg_class", "state": "collected", "records": 1, "unread_blockers": [{"stopped": "timed-out"}]}]}'
        waits = lambda count: {"a": [read_cost.Planted("pg_class", 1, "sessions that wait", lambda records: count, blockers=True)]}
        self.assertEqual([read_cost.why_not(run) for run in self.send(0, planted=self.PLANTED | waits(0), answer=late)[0]["a"]],
                         [None, "no round shows 1 sessions that wait of pg_class"])
        self.assertEqual([read_cost.why_not(run) for run in self.send(0, planted=self.PLANTED | waits(1), answer=late)[0]["a"]], [None, None])

    def test_a_read_of_which_nobody_says_what_it_has_to_show_isnt_sent(self):
        with self.assertRaisesRegex(RuntimeError, "what it put on the server for b, c"):
            self.send(0, planted={"a": self.PLANTED["a"], "b": []})

    def test_a_mistake_in_a_stage_shows_before_the_program_is_compiled(self):
        done = []
        with patch.object(read_cost, "harness", lambda: done.append("compiled") or "program"), redirect_stdout(io.StringIO()):
            self.assertEqual(read_cost.rehearsed(None, lambda: done.append("rehearsed")), "program")
            self.assertEqual(done, ["rehearsed", "compiled"])
            with self.assertRaises(ZeroDivisionError):
                read_cost.rehearsed(None, lambda: 1 / 0)
            self.assertEqual(read_cost.rehearsed("ready", lambda: 1 / 0), "ready")
        self.assertEqual(done, ["rehearsed", "compiled"])

    def test_a_rehearsal_sends_nothing_and_still_wants_to_know_what_is_there(self):
        class Server:
            start_counting = lambda self: done.append("start")
        done = []
        rehearse = lambda planted: read_cost.send(Server(), None, {}, ["a"], 1, ("from", "until"), planted)
        self.assertEqual((rehearse(self.PLANTED), done), ({}, ["start"]))
        with self.assertRaisesRegex(RuntimeError, "doesn't say what it put"):
            rehearse({})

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

    def test_a_read_that_was_refused_before_it_sent_anything_says_why(self):
        def counted(self):
            raise RuntimeError("the server counted 0 statements")

        refused = '{"error": {"message": "It is not valid.", "diagnostic": {"locator": "a_module:7"}}, "way": "approved"}'
        runs, _, _ = self.send(0, counted, answer=refused)
        self.assertEqual([read_cost.why_not(run) for run in runs["a"]], ["It is not valid. (a_module:7)"] * 2)
        self.assertIn("a (approved)", read_cost.told("open_case", "a", runs["a"]))
        runs, _, _ = self.send(0, counted)
        self.assertEqual(read_cost.why_not(runs["a"][-1]), "run 0: the server counted 0 statements")

    def test_a_test_program_that_hangs_costs_only_its_own_read(self):
        with patch.object(read_cost, "STUCK_SECONDS", 0.2):
            runs, _, _ = self.send(0, lambda self: read_cost.time.sleep(1) if len(self.steps) == 1 else {"cpu_ms": 1})
        self.assertRegex(read_cost.why_not(runs["a"][-1]), "the test program ended with -9")


class WhatAnAnswerHasToShow(unittest.TestCase):
    def hidden(self, *planted, **part):
        answer = {"sources": [{"source": "runs", "records": 0, "state": "partial", "complete_scope": False, **part}]}
        return read_cost.hidden(planted, answer, [])

    def test_fewer_rows_need_a_reason(self):
        runs = read_cost.Planted("runs", 100)
        self.assertEqual(self.hidden(runs), ["it shows 0 of 100 rows of runs and doesn't say why"])
        self.assertEqual(self.hidden(runs, records=100), [])
        for reason in ({"stopped": "row-limit"}, {"error_code": "lock-timeout"}):
            self.assertEqual(self.hidden(runs, **reason), [], reason)
        self.assertEqual(len(self.hidden(runs, state="not-applicable")), 1, "the script put them there")
        self.assertEqual(self.hidden(read_cost.Planted("runs", 0), state="not-applicable"), [])
        self.assertEqual(len(self.hidden(read_cost.Planted("jobs", 1))), 1, "the answer doesn't even name the source")

    def test_a_part_that_is_missing_needs_a_reason_even_if_everything_planted_is_there(self):
        answer = {"sources": [{"source": "runs", "records": 100, "state": "partial"}], "unexplained": ["runs"]}
        self.assertEqual(read_cost.hidden([read_cost.Planted("runs", 100)], answer, []), ["it lacks a part of runs and doesn't say why"])

    def test_a_question_about_a_lock_names_the_parts_that_it_lacks_with_a_reason(self):
        for reason, faults in (({"kind": "unlisted-holder"}, []), (None, ["it lacks locks and doesn't say why"])):
            answer = {"sources": [{"source": "blocking", "records": 2, "state": "partial"}], "missing": [{"part": "locks", "reason": reason}]}
            self.assertEqual(read_cost.hidden([read_cost.Planted("blocking", 2)], answer, []), faults)
            self.assertIn(f"locks ({reason['kind'] if reason else 'no reason'})", read_cost.told("detail", "blocking", [{**answer, "elapsed_ms": 1, "used": {}}]))

    def test_a_right_may_only_be_missing_where_the_guide_calls_it_optional(self):
        without = {"missing_right": {"named": ["SELECT ON runs"]}}
        self.assertEqual(len(self.hidden(read_cost.Planted("runs", 100), **without)), 1)
        self.assertEqual(self.hidden(read_cost.Planted("runs", 100, optional_right=True), **without), [])

    def test_a_row_without_its_value_needs_a_reason_too(self):
        value = read_cost.Planted("sequences", 3, "values", lambda records: 2, value=True)
        rows = lambda **part: read_cost.hidden([read_cost.Planted("sequences", 3), value], {"sources": [{"source": "sequences", "state": "partial", "records": 3, **part}]}, [])
        self.assertEqual(rows(), ["it shows 2 of 3 values of sequences and doesn't say why"])
        self.assertEqual(rows(unread_values={"column": "last_value", "locked": 1}), [])
        self.assertEqual(len(rows(unread_values={"locked": 1}, records=2)), 1, "a missing row isn't a missing value")

    def test_an_answer_may_say_why_it_lacks_who_waits_for_whom_but_not_in_every_round(self):
        late = {"records": 9, "unread_blockers": [{"stopped": "timed-out"}]}
        waits = read_cost.Planted("runs", 4, "sessions that wait", lambda records: 0, even_if_cut=True, blockers=True)
        self.assertEqual(self.hidden(waits, **late), [])
        for part, answer in ((waits, {"records": 9}), (read_cost.Planted("runs", 10), late)):
            self.assertEqual(len(self.hidden(part, **answer)), 1, "it doesn't say why this is missing")
        rounds = lambda *seen: [{"seen": {"sessions that wait of runs": count}} for count in seen]
        self.assertEqual(read_cost.never_shown([waits], rounds(0, 4, 0)), [])
        self.assertEqual(read_cost.never_shown([waits], rounds(0, 3)), ["no round shows 4 sessions that wait of runs"])
        self.assertEqual(read_cost.never_shown([read_cost.Planted("runs", 4)], rounds(0)), [], "each round says this itself")
        run = {"sources": [{"source": "runs", "state": "collected", "unread_blockers": late["unread_blockers"]}], "elapsed_ms": 1, "used": {}}
        self.assertIn("not all of runs: who waits for whom", read_cost.told("beside", "activity", [run]))

    def test_a_cut_answer_still_shows_what_comes_first(self):
        cut = {"records": 5, "stopped": "row-limit", "all_rows": 500}
        self.assertEqual(self.hidden(read_cost.Planted("runs", 100), **cut), [])
        first = read_cost.Planted("runs", 1, "failed runs", lambda records: 0, even_if_cut=True)
        self.assertEqual(self.hidden(first, **cut), ["it shows 0 of 1 failed runs of runs and doesn't say why"])
        for whole in ({"state": "unavailable", "stopped": "timed-out"}, {"error_code": "timeout"}):
            self.assertEqual(self.hidden(first, **whole), [], "nothing came, and it says why")


class PostgresLogin(unittest.TestCase):
    """What the script measures is what a login gets that somebody set up with the guide."""

    def server(self, image="postgres:18.6"):
        server = postgres.Server(image, postgres.SIZES["small"])
        server.said = []
        server.sql = server.said.append
        return server

    def test_the_login_has_the_rights_of_the_guide_and_no_others(self):
        for image, guide in (("postgres:18.6", "postgres"), ("timescale/timescaledb", "timescale")):
            server = self.server(image)
            server.let_the_reader_in()
            said = "\n".join(server.said)
            self.assertIn(f"PASSWORD '{server.reader_password}'", said)
            self.assertIn(f"GRANT CONNECT ON DATABASE {postgres.DATABASE} TO {postgres.READER};", said)
            told = [line for line in read_cost.guide_sql(guide)[0].splitlines() if line.startswith("GRANT")]
            self.assertEqual(said.count("GRANT"), len(told) + 1, "only the schema is a right that the guide needn't name")

    def test_the_membership_is_the_one_of_the_guide_for_the_release(self):
        since_16 = "GRANT owner TO culprit_reader WITH INHERIT FALSE;\nGRANT owner TO culprit_reader WITH SET FALSE;"
        for release in range(14, 19):
            server = self.server("timescale/timescaledb")
            server.as_the_guide_says(0)
            server.as_the_guide_says(postgres.membership(release))
            sent = "\n".join(line.strip() for line in server.said[1].splitlines() if not line.strip().startswith("--"))
            self.assertEqual(sent.strip(), since_16 if release >= 16 else "GRANT owner TO culprit_reader;")
            # What the guide writes for other releases can be a syntax error on this one.
            for since, reach in re.findall(r"PostgreSQL (\d+) and (later|older)", "\n".join(server.said)):
                self.assertTrue(release >= int(since) if reach == "later" else release <= int(since), f"{release} gets what is for {since} and {reach}")

    def test_an_older_release_of_yugabytedb_gets_no_right_that_it_refuses(self):
        right = "GRANT SET ON PARAMETER yb_enable_global_views TO culprit_reader;"
        for has_it, times in (("1", 1), ("0", 0)):
            server, said = yugabyte.Server("an-image", yugabyte.SIZES["small"]), []
            server.sql = lambda text: said.append(text) or has_it
            server.let_the_reader_in()
            sent = "\n".join(said)
            self.assertEqual(sent.count(right), times)
            self.assertIn("GRANT yb_db_admin TO culprit_reader;", sent)

    def test_a_stage_without_a_right_ends_if_the_login_has_it_in_another_way(self):
        server = self.server("timescale/timescaledb")
        for answer, expected, ends in (("f", False, False), ("t", False, True), ("t", True, False), ("f", True, True)):
            server.sql = lambda _: answer
            if ends:
                with self.assertRaisesRegex(RuntimeError, "would measure something else"):
                    server.reader_may_read(postgres.RUNS, expected)
            else:
                server.reader_may_read(postgres.RUNS, expected)

    def test_the_jobs_belong_to_an_ordinary_role_that_may_run_them(self):
        """A job of a superuser fails in the database of such a role, and one of a role without LOGIN never starts."""
        server = self.server("timescale/timescaledb")
        server.sql, server.wait_for = (lambda text: server.said.append(text) or "history"), lambda *_: None
        server.grow_jobs()
        self.assertRegex(server.said[0], f"CREATE ROLE owner LOGIN; ALTER DATABASE {postgres.DATABASE} OWNER TO owner;")
        makes = [text for text in server.said if re.search(r"\b(?:add_job|create_hypertable)\(|timescaledb\.continuous", text)]
        self.assertEqual(len(makes), 2 + postgres.SIZES["small"]["aggregates"] + len(postgres.LATE_VIEWS))
        for text in makes:
            self.assertTrue(text.startswith("SET ROLE owner;\n"), text)

    def test_one_size_keeps_more_runs_than_the_read_looks_at_and_the_newest_of_them_have_the_highest_ids(self):
        size, newest = postgres.SIZES_OF_TIMESCALE["history"], 100_000
        self.assertGreater(size["runs"], newest)
        self.assertLess(newest * size["seconds_between_runs"], 86_400, "all of them are from the day that the read asks for")
        server = postgres.Server("timescale/timescaledb", size)
        server.said = []
        server.sql, server.wait_for = (lambda text: server.said.append(text) or "history"), lambda *_: None
        server.grow_jobs()
        [history] = [text for text in server.said if "INSERT INTO history" in text]
        self.assertIn("secs => 0.25 * n)", history)
        self.assertIn("generate_series(300000, 1, -1) n", history)

    def test_a_guide_without_sql_is_a_mistake(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "any.md").write_text("# Any\n\n## Permissions and setup\n\nNone.\n\n## Else\n\n```sql\nSELECT 1;\n```\n")
            with self.assertRaisesRegex(RuntimeError, "no SQL"):
                read_cost.guide_sql("any", Path(folder))

    def test_every_read_has_something_to_show_at_every_size(self):
        for size in postgres.SIZES_OF_TIMESCALE.values():
            for stage in ("cold", "standby", "quiet", *postgres.BUSY, *read_cost.BESIDE):
                planted = postgres.planted(size, 14, stage)
                read_cost.expect_something([*postgres.READS, *postgres.QUESTIONS, postgres.TIMESCALE], planted)
        without_membership, without_history, quiet = (
            next(one for one in postgres.planted(postgres.SIZES["medium"], 18, stage)[postgres.TIMESCALE] if one.what == "runs")
            for stage in (postgres.WITHOUT_MEMBERSHIP, postgres.WITHOUT_HISTORY, "quiet"))
        self.assertEqual((without_history.least, quiet.least), (1000, 10000), "the view for a login without the history has only the failures")
        self.assertEqual([one.optional_right for one in (without_membership, without_history, quiet)], [True, False, False])
        for read in postgres.QUESTIONS:
            least = lambda stage: [one.least for one in postgres.planted(size, 18, stage)[read]]
            self.assertTrue(all(least("open_case")) and all(least("detail")) and not any(least("quiet")), f"{read} is only asked about an open case")
        new = {one.source for part in postgres.planted(size, 18, "quiet").values() for one in part}
        self.assertLessEqual({"pg_stat_io", "pg_stat_checkpointer", "pg_stat_subscription_stats"}, new)
        self.assertFalse({"pg_stat_io", "pg_stat_checkpointer", "pg_stat_subscription_stats"} & {one.source for part in planted.values() for one in part})

    def test_a_standby_shows_the_tables_of_its_primary_and_its_own_statistics(self):
        least = {part.source: part.least for parts in postgres.planted(postgres.SIZES["medium"], 18, "standby").values() for part in parts}
        self.assertEqual((least["pg_stat_user_tables"], least["pg_recovery"]), (2000, 1))
        self.assertEqual({least[own] for own in ("pg_replication_slots", "pg_prepared_xacts", "pg_stat_replication")}, {0})
        self.assertNotIn("pg_recovery", {part.source for parts in postgres.planted(postgres.SIZES["medium"], 18, "quiet").values() for part in parts})

    def test_what_it_looks_for_is_counted_once_in_the_records(self):
        session = lambda id, waits: {"stream": "activity-observations", "data": {"key": {"session": {"id": id}}, "waiting_on_lock": waits}}
        everybody, waiting = postgres.planted(postgres.SIZES["small"], 18, "beside")["postgres.activity"]
        records = [session("1", True), session("1", True), session("2", False)]
        self.assertEqual((everybody.seen(records), waiting.seen(records)), (2, 1))
        self.assertEqual({postgres.planted(postgres.SIZES["large"], 18, stage)["postgres.activity"][0].least for stage in postgres.CROWDED}, {2},
                         "the sleeping sessions are gone")
        statements, costliest = postgres.planted(postgres.SIZES["small"] | {"costliest": "77"}, 18, "quiet")["postgres.statement-counters"]
        block = {"data": {"body": {"statements": [["-5", {}], ["77", {}]]}}}
        every = {"data": {"key": "population", "body": {"kind": "statement-population", "data": {"statements": 6000, "since": {"unlisted": {"statements": 9}}}}}}
        self.assertEqual([statements.seen(records) for records in ([block], [block, every], [])], [2, 6000, 0], "it says how many there are")
        self.assertEqual([costliest.seen(records) for records in ([block, every], [every])], [1, 0], "a cut list has the costliest one")
        self.assertEqual((costliest.least, costliest.even_if_cut), (1, True))
        row = lambda source, name: {"stream": "operational-samples", "data": {"source": source, "body": {"name": name}}}
        self.assertEqual(read_cost.rows_with("jobs", '"fails"')([row("jobs", "fails"), row("jobs", "job"), row("runs", "fails")]), 1)
        counted = {"stream": "catalog", "data": {"catalog": {"identity": {"id": "1", "qualifiers": {"name": "app.t_1_id_seq"}}, "properties": {"current_value": "20"}}}}
        listed, valued, last = postgres.planted(postgres.SIZES["small"], 18, "quiet")["postgres.sequences"]
        self.assertEqual((listed.seen([counted]), valued.seen([counted, {"data": {"catalog": {"properties": {}}}}])), (1, 1))
        full = lambda value: {"data": {"catalog": {"identity": {"qualifiers": {"name": "app.zz_nearly_full"}}, "properties": {"current_value": value}}}}
        self.assertEqual((last.seen([counted, full("2147483100")]), last.seen([full("20")]), last.even_if_cut), (1, 0, True))
        self.assertEqual(postgres.planted(postgres.SIZES["small"], 18, "locks_fill_up")["postgres.sequences"][2].least, 0)
        self.assertEqual(read_cost.names(r'"t_\d+"')([row("jobs", "t_1"), row("jobs", "t_1"), row("jobs", "t_2")]), 2)


class ALineForPeople(unittest.TestCase):
    def test_it_tells_the_session_s_own_memory_from_the_shared_pages(self):
        run = lambda **used: {"used": {"cpu_ms": 5, "duration_ms": 6, "logical_reads": 7} | used, "rows": 8, "way": "approved"}
        self.assertEqual(read_cost.told("detail", "a", [run(own_memory_kb=40960, shared_memory_kb=163840), run()]),
                         "  detail: a (approved): 5 ms of processor, 6 ms, 7 pages, 8 rows, 40 MB of its own memory and 160 MB of shared pages")
        self.assertNotIn("memory", read_cost.told("quiet", "a", [run()]))
        self.assertEqual(postgres.memory_of("s", "RssAnon"), "substring(s from 'RssAnon:[[:space:]]+([0-9]+) kB')::int")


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

    def test_what_nobody_could_measure_is_recorded_as_none_and_never_as_nothing(self):
        beside = run(cpu_ms=4, log_bytes=None)
        cost = read_cost.worst({"open_case": [beside]})
        self.assertIn("log_bytes", cost)
        self.assertIsNone(cost["log_bytes"])
        self.assertEqual(read_cost.worst({"quiet": [run(cpu_ms=4, log_bytes=0)], "open_case": [beside]})["log_bytes"], 0, "it was measured once")

    def test_a_number_says_in_which_stage_an_answer_was_not_whole(self):
        ended = lambda state: run() | {"sources": [{"source": "tables", "state": state}]}
        self.assertEqual(read_cost.worst({"cold": [ended("unavailable")], "quiet": [ended("collected"), run()]})["incomplete_in"], {"cold": ["tables unavailable"]})
        self.assertNotIn("incomplete_in", read_cost.worst({"quiet": [ended("collected")], "waits_for_a_change": [ended("partial")]}))

    def result(self, statements, *, answered=True, size="small"):
        return {"server": "18.6", "measured_on": "2026-12-30", "emulated_cpu": False, "statements": {"a": statements},
                "sizes": {size: {"size": {"memory_gb": 4}, "reads": {"a": {"quiet": [run(answered)]}}}}}

    def test_a_read_without_usable_numbers_is_named_with_the_reason(self):
        result = self.result("x")
        self.assertEqual(read_cost.without_answer(["a"], result), [])
        result["sizes"]["small"]["reads"]["a"]["waits_for_a_change"] = [run(answered=False)]
        self.assertEqual(read_cost.without_answer(["a", "b"], result), ["b at small: it was never sent"])
        result["sizes"]["small"]["reads"]["a"]["waits_for_a_change"] = [run() | {"faults": ["it shows nothing"]}]
        self.assertEqual(read_cost.without_answer(["a"], result), ["a at small: it shows nothing"], "it may fail there, but not in silence")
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
