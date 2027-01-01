"""What the reads of MySQL and MariaDB cost: how the script reads the server's own numbers, and the files that keep them. Without a
database or Docker."""

from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

import mysql_read_cost as mysql
import read_cost

HEAD = "USER\tHOST\tEVENT_NAME\tCOUNT_STAR\tSUM_TIMER_WAIT\tMAX_TIMER_WAIT\tSUM_LOCK_TIME\tSUM_ROWS_EXAMINED\tSUM_ROWS_SENT\tSUM_CREATED_TMP_TABLES\tSUM_CREATED_TMP_DISK_TABLES\tSUM_SORT_ROWS"
SELECTS = "culprit_reader\t%\tstatement/sql/select\t3\t9000000000\t5000000000\t1000000000\t400\t20\t2\t1\t20"
SHOWS = "culprit_reader\t%\tstatement/sql/show_status\t1\t2000000000\t2000000000\t0\t600\t10\t1\t0\t0"

EVERY_READ = (*mysql.READS, *mysql.OWN_READS["mysql"], *mysql.OWN_READS["mariadb"], *mysql.QUESTIONS, "mysql.group-member-log")

def setUpModule():
    """A method that a test forgot to replace must not reach a real Docker."""
    for name in ("run", "Popen"):
        real = patch.object(subprocess, name, side_effect=AssertionError("a test wanted to start a program"))
        real.start()
        unittest.addModuleCleanup(real.stop)


def server(size="small", image=mysql.IMAGE):
    return mysql.Server(image, mysql.SIZES[size])


def done(code=0, out="", error=""):
    return subprocess.CompletedProcess([], code, out, error)


class TheServersOwnNumbers(unittest.TestCase):
    def test_a_read_costs_what_all_its_statements_used(self):
        found = mysql.from_statements(mysql.table("\n".join((HEAD, SELECTS, SHOWS))))
        self.assertEqual(found, {"statements": 4, "duration_ms": 11, "slowest_ms": 5, "lock_ms": 1, "rows_examined": 1000, "rows_sent": 30, "temp_tables": 3,
                                 "disk_temp_tables": 1, "sorted_rows": 20})

    def test_only_a_server_that_counts_processor_time_and_memory_says_them(self):
        rows = mysql.table("\n".join((HEAD + "\tSUM_CPU_TIME\tMAX_TOTAL_MEMORY", SELECTS + "\t4000000000\t2097152", SHOWS + "\t1000000000\tNULL")))
        found = mysql.from_statements(rows)
        self.assertEqual((found["cpu_ms"], found["session_kb"]), (5, 2048))

    def test_an_answer_without_rows_is_empty(self):
        self.assertEqual((mysql.table(""), mysql.table(HEAD)), ([], []))

    def test_mariadb_says_the_processor_time_in_another_place(self):
        one = server(image="mariadb:11.8")
        with patch.object(one, "settle"), patch.object(one, "server_counters", return_value={"logical_reads": 9}), patch.object(one, "sql", return_value="0.0125\n"), \
                patch.object(one, "file_ms", return_value=3), patch.object(one, "statements", return_value=mysql.table("\n".join((HEAD, SELECTS)))):
            found = one.counted()
        self.assertEqual((found["cpu_ms"], found["file_ms"]), (12, 3))

    def test_what_the_whole_server_counts_is_only_about_a_read_while_nothing_else_runs(self):
        one = server()
        one.before = {"logical_reads": 5}
        with patch.object(one, "settle"), patch.object(one, "server_counters", return_value={"logical_reads": 9}), patch.object(one, "file_ms", return_value=0), \
                patch.object(one, "statements", return_value=mysql.table("\n".join((HEAD, SELECTS)))):
            self.assertIsNone(one.counted()["logical_reads"], "nobody knows, and it doesn't say 0")
            one.alone = True
            self.assertEqual(one.counted()["logical_reads"], 4)

    def test_a_run_without_a_counted_statement_has_no_numbers_and_one_that_failed_keeps_its_reason(self):
        good, idle, refused = {"rows": 1, "used": {"statements": 3}}, {"rows": 1, "used": {"statements": 0}}, {"rows": 0, "used": {"statements": 0}, "error": {"message": "refused"}}
        for run, reason in ((good, None), (idle, "the server counted no statement of a read, so nothing says what it cost"), (refused, "refused")):
            one, kept = server("group"), {}
            sent = lambda *_: {read: [dict(run)] for read in _[3]}
            with patch.object(read_cost, "send", side_effect=sent), patch.object(mysql, "measure_group", side_effect=lambda _, stage, reads, rounds: stage("quiet", reads, rounds)), \
                    patch("builtins.print"):
                one.port = 3306
                mysql.measure(one, "harness", ["mysql.group-replication"], 1, lambda found, _: kept.update(found))
            self.assertEqual(read_cost.why_not(kept["mysql.group-replication"]["quiet"][0]), reason)

    def test_a_cold_read_names_the_statement_that_took_longest(self):
        used = {"cpu_ms": 9, "duration_ms": 119, "file_ms": 104, "slowest_ms": 114, "dearest": [["SELECT a", 114.2, 200, 0], ["SELECT b", 2.0, 5, 0]]}
        runs = [{"rows": 201, "elapsed_ms": 188, "used": used}]
        cold = mysql.told("cold", "mysql.indexes", runs)
        self.assertIn("119 ms, 104 of them for files, slowest statement 114 ms", cold)
        self.assertTrue(cold.endswith("\n    114.2 ms: SELECT a"))
        self.assertNotIn("SELECT", mysql.told("quiet", "mysql.indexes", runs))
        self.assertEqual(mysql.without_tags("/* culprit */ /* read:1-2-3 */ /* culprit:monitor */  SELECT  a FROM b"), "SELECT a FROM b")

    def test_a_script_that_counts_its_own_work_stops(self):
        one = server()
        with patch.object(one, "start_counting"), patch.object(one, "statements", return_value=[{}]), patch.object(mysql.time, "sleep"), \
                self.assertRaisesRegex(RuntimeError, "its own work"):
            one.nobody_costs_nothing()

    def test_the_numbers_of_a_run_wait_until_all_its_sessions_have_ended(self):
        one = server()
        with patch.object(one, "number", side_effect=[2, 1, 0]), patch.object(mysql.time, "sleep") as pause:
            one.settle()
        self.assertEqual(pause.call_count, 2)
        # A session that stays is named and ended, so the next read starts without it.
        left = [{"ID": "7", "COMMAND": "Sleep", "SECONDS": "16", "STATE": None, "STATEMENT": "SELECT 1"}]
        with patch.object(one, "number", return_value=1), patch.object(mysql.time, "sleep"), patch.object(mysql.time, "monotonic", side_effect=[0, 16]), \
                patch.object(one, "table", return_value=left), patch.object(one, "end_sessions") as ended, \
                self.assertRaisesRegex(RuntimeError, "session 7, Sleep for 16 s, no state: SELECT 1"):
            one.settle()
        ended.assert_called_once()


class TheServersContainer(unittest.TestCase):
    def test_each_line_of_the_error_log_is_one_that_the_server_reads_again(self):
        lines = mysql.log_lines(7, 1_800_000_000).splitlines()
        self.assertEqual(len(lines), 7)
        for line in lines:
            self.assertRegex(line, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z \d+ \[(Warning|Note|ERROR)\] \[MY-\d{6}\] \[\w+\] .")

    def test_a_program_that_an_image_does_not_have_stops_the_run_at_once_and_is_named(self):
        one = server()
        missing = done(127, error="exec: \"it\": executable file not found in $PATH")
        with patch.object(subprocess, "run", return_value=missing), patch.object(mysql.time, "sleep") as pause, patch("builtins.print"):
            with self.assertRaisesRegex(RuntimeError, "mysql:8.4 can't start mysql: .*not found"):
                one.wait_until_ready()
            with patch.object(one, "end_sessions"), self.assertRaisesRegex(RuntimeError, "mariadb:11.8 can't start mariadb-slap: .*not found"), \
                    mysql.Sessions(one, "idle", "SELECT 1", 2):
                self.fail("nobody is there")
        pause.assert_not_called()

    def test_nobody_waits_for_a_container_that_has_ended_by_itself(self):
        one = server()
        for state, expected in (("false\n", RuntimeError), ("true\n", TimeoutError)):
            says = lambda command, **_: done(0, state if "inspect" in command else "")
            with self.subTest(state), patch.object(subprocess, "run", side_effect=says), patch.object(mysql.time, "sleep"), patch("builtins.print"), \
                    patch.object(mysql.time, "monotonic", side_effect=range(0, 9000, 100)), patch.object(one, "sessions_of", return_value=[]), \
                    self.assertRaises(expected), mysql.Sessions(one, "idle", "SELECT 1", 2):
                self.fail("nobody is there")

    def test_the_other_sessions_come_from_the_same_image_for_every_server(self):
        for image in ("mysql:8.0", "mariadb:10.6"):
            one = server(image=image)
            with patch.object(subprocess, "run", return_value=done()) as docker, patch.object(one, "wait_for"), patch.object(one, "end_sessions"), \
                    mysql.Sessions(one, "idle", "SELECT 1", 2):
                pass
            started = docker.call_args_list[0].args[0]
            self.assertIn(mysql.OTHERS_IMAGE, started)
            self.assertNotIn(image, started)
            # A server makes its own certificate, which this client would refuse.
            self.assertIn("--disable-ssl-verify-server-cert", started)

    def test_no_secret_is_an_argument_and_none_is_printed(self):
        one = server()
        with patch.object(subprocess, "run", return_value=done()) as docker:
            one.start()
            one.client("SELECT 1")
            with patch.object(one, "wait_for"), patch.object(one, "end_sessions"), mysql.Sessions(one, "idle", "SELECT 1", 2):
                pass
        for call in docker.call_args_list:
            self.assertFalse(any(secret in " ".join(call.args[0]) for secret in one.secrets))
        self.assertEqual(one.redacted(f"a {one.password} b {one.reader_password}"), "a [redacted] b [redacted]")
        self.assertLessEqual(len(one.password), 32, "a member of a group logs in with it at the others, and that allows no more")

    def test_only_the_product_that_has_an_option_gets_it(self):
        self.assertIn(f"--log-error={mysql.ERROR_LOG}", server().options())
        maria = server(image="mariadb:10.6").options()
        self.assertIn("--userstat=ON", maria)
        self.assertFalse(any("cpu" in option or "wsrep" in option for option in maria))
        with patch.object(mysql, "galera_image", return_value=("mariadb:11.8-ubi", "/usr/lib/libgalera_smm.so")):
            cluster = server("cluster", "mariadb:11.8").options()
        self.assertLessEqual({"--wsrep-on=ON", "--thread-handling=pool-of-threads"}, set(cluster))


class AGroupOfServers(unittest.TestCase):
    def test_each_member_has_ports_of_its_own_and_talks_to_the_first_one(self):
        options = [mysql.Group.options(number) for number in (1, 2, 3)]
        self.assertEqual(server("group").options()[:len(options[0])], options[0])
        for name, different in (("--report-port", 3), ("--loose-group-replication-local-address", 3), ("--loose-group-replication-group-seeds", 1)):
            self.assertEqual(len({option for some in options for option in some if option.startswith(name)}), different, name)

    def test_the_last_member_leaves_only_after_the_reader_has_seen_it(self):
        one, asked = server("group"), []
        lists = iter([[], [], [{"COUNT_STAR": "3"}]])
        with patch.object(one, "statements", side_effect=lambda: asked.append("list") or next(lists)), patch.object(one, "settle"), \
                patch.object(mysql.time, "sleep"), patch.object(one, "sql", side_effect=lambda text, *options: asked.append((text, options))):
            mysql.Group(one).loses_one()
        self.assertEqual(asked, ["list"] * 3 + [("STOP GROUP_REPLICATION;", ("--port=3308",))])

    def test_a_member_that_does_not_start_ends_the_whole_group(self):
        one = server("group")
        with patch.object(subprocess, "run", return_value=done()) as docker, patch.object(mysql.Group, "join"), patch("builtins.print"), \
                patch.object(one, "wait_for", side_effect=TimeoutError("member 2")):
            with self.assertRaises(TimeoutError), mysql.Group(one):
                self.fail("the group isn't complete")
        removed = docker.call_args_list[-1].args[0]
        self.assertEqual(removed[:3], ["docker", "rm", "--force"])
        self.assertEqual(removed[-2:], [f"{one.name}-member-2", f"{one.name}-member-3"])
        self.assertFalse(any(one.password in word for call in docker.call_args_list for word in call.args[0]))


class WhatTheScriptPutThere(unittest.TestCase):
    def test_the_login_gets_exactly_what_the_guide_gives_it(self):
        for image, rights in (("mysql:8.4", "PROCESS, REPLICATION CLIENT"), ("mariadb:10.6", "PROCESS, REPLICA MONITOR")):
            one = server(image=image)
            with patch.object(one, "sql") as sent:
                one.let_the_reader_in()
            text = sent.call_args.args[0]
            self.assertIn(f"GRANT {rights} ON *.* TO '{mysql.READER}'@'%';", text)
            self.assertIn(f"GRANT SELECT ON `{mysql.DATABASE}`.* TO", text)
            self.assertIn(one.reader_password, text)
            self.assertNotRegex(text, "shop|<strong-password>")
            with patch.object(read_cost, "guide_sql", return_value=["GRANT PROCESS ON *.* TO someone;"]), patch.object(one, "sql"), \
                    self.assertRaisesRegex(RuntimeError, "any more"):
                one.let_the_reader_in()

    def test_each_read_has_to_show_something_at_every_size_and_stage(self):
        for size in mysql.SIZES.values():
            for stage in ("cold", "before", "quiet", "read_only", *mysql.BUSY, "waits_for_a_change", "open_transactions", "stopped_clients", "stalled", "open_case", "after_one_left"):
                read_cost.expect_something(EVERY_READ, mysql.planted(size, stage))

    def test_a_session_that_waits_and_the_one_it_waits_for_are_told_apart(self):
        session = lambda number, waits, age: {"stream": "activity-observations", "data": {
            "key": {"session": {"id": str(number)}}, "waiting_on_lock": waits, "transaction_age_ms": age, "idle": False}}
        size, idle = mysql.SIZES["small"], [session(number, False, None) for number in range(20)]
        holder, waiting, worker = session(20, False, "30000"), [session(number, True, "20000") for number in range(21, 25)], session(30, False, "3")
        there = mysql.planted(size, "beside")["mysql.activity"]
        self.assertEqual([mysql.planted(size, stage)["mysql.activity"][0].least for stage in ("before", "quiet")], [0, 20], "the others come after the first look")
        self.assertEqual([one.seen([*idle, holder, *waiting]) for one in there], [25, 4, 4, 1, 20, 0, 0])
        self.assertEqual([one.least for one in there], [25, 4, 1, 1, 0, 0, 0])
        lost = lambda records, **part: read_cost.hidden(there, {"sources": [{"source": "mysql-current-activity", "state": "collected", "records": 99, **part}]}, records)
        self.assertEqual(lost([*idle, holder, *waiting]), [])
        self.assertEqual(len(lost([*idle, worker, *waiting])), 1, "nobody sees who has the row")
        # An answer that has no room for all still shows both.
        cut = {"state": "partial", "stopped": {"collection-stopped": "row-limit"}}
        self.assertEqual(lost([holder, waiting[0]], **cut), [])
        self.assertEqual(len(lost(idle, **cut)), 2)
        there = mysql.planted(size, "open_transactions")["mysql.activity"]
        crowd, long, left_open = [session(number, False, "90000") for number in range(20)], session(40, False, None), session(41, False, "95000")
        left_open["data"]["idle"] = True
        self.assertEqual(lost([*crowd, long, left_open], **cut), [])
        self.assertEqual(len(lost([*crowd, left_open], **cut)), 1, "a thousand open transactions hide a long statement")
        self.assertEqual(len(lost([*crowd, long], **cut)), 1, "they hide who left a transaction open")

    def test_a_client_that_takes_no_rows_counts_only_with_its_application_and_its_rows(self):
        def session(number, state, application, sent):
            return {"stream": "activity-observations", "data": {"key": {"session": {"id": str(number)}}, "waiting_on_lock": None, "transaction_age_ms": None, "idle": False,
                                                                "wait": state and {"native_type": state}, "client": {"application": application}, "request_counters": {"rows_sent": sent}}}
        there = mysql.planted(mysql.SIZES["small"], "stopped_clients")["mysql.activity"][-1]
        self.assertEqual((there.least, mysql.planted(mysql.SIZES["small"], "quiet")["mysql.activity"][-1].least), (mysql.STOPPED_CLIENTS, 0))
        self.assertEqual(mysql.planted(mysql.SIZES["large"], "stopped_clients")["mysql.activity"][0].least, 25, "the others use another database")
        self.assertEqual(there.seen([session(1, "Sending to client", "mysql", "7"), session(2, "Writing to net", "mariadb", "0")]), 2)
        self.assertEqual(there.seen([session(1, "Sending to client", None, "7"), session(2, "Writing to net", "mariadb", None), session(3, None, "mysql", "7")]), 0)

    def test_whoever_connects_reads_its_number_behind_the_version(self):
        greeting = lambda kind, version, number: bytes([80, 0, 0, 0, kind]) + version + b"\0" + number.to_bytes(4, "little") + b"salt\0"
        self.assertEqual(mysql.session_number(greeting(10, b"8.4.13", 70_000)), 70_000)
        self.assertEqual(mysql.session_number(greeting(10, b"5.5.5-11.8.9-MariaDB", 256)), 256)
        for refused, said in ((b"", "nothing"), (greeting(255, b"\x10\x04Too many connections", 1), "Too many connections")):
            with self.assertRaisesRegex(ValueError, f"didn't greet a new connection, it said {said}"):
                mysql.session_number(refused)

    def test_those_who_connect_and_leave_never_need_all_ports_of_a_machine(self):
        """Linux gives 28,232 ports to those who connect, and keeps each for a minute after its connection has ended."""
        others = mysql.Newcomers(server())
        others.server.port = 3306
        connection = MagicMock()
        connection.__enter__.return_value.recv.return_value = bytes([80, 0, 0, 0, 10]) + b"8.4.13\0" + bytes(4)
        with patch.object(mysql.socket, "create_connection", return_value=connection), patch.object(others, "is_there", return_value=False):
            began = time.monotonic()
            thread = threading.Thread(target=others.come_and_go)
            thread.start()
            time.sleep(0.2)
            others.ended.set()
            thread.join()
            seconds = time.monotonic() - began
        self.assertGreater(len(others.gone), 1)
        self.assertLess((len(others.gone) - 1) / seconds * 60, 28_232 / 2)

    def test_others_who_connect_and_leave_are_timed_and_a_failure_is_no_number(self):
        others = mysql.Newcomers(server())
        others.greeted, others.gone = [1.0, 2.0, 60.25], [3.0, 4.0, 5.0]
        self.assertEqual(others.took(), {"times": 3, "until_greeted_ms": {"median": 2.0, "worst": 60.25}, "until_gone_ms": {"median": 4.0, "worst": 5.0}})
        others.failed = OSError("refused")
        with self.assertRaisesRegex(RuntimeError, "refused"):
            others.took()
        with self.assertRaisesRegex(RuntimeError, "nobody else"):
            mysql.Newcomers(server()).took()

    def test_the_server_has_a_place_for_everybody_who_is_there_at_once(self):
        for name, size in mysql.SIZES.items():
            most = max(size["sessions"] + size["waiting"], size.get("others", 0) + mysql.STOPPED_CLIENTS)
            self.assertLess(most + 20, size["connections"], name)
            self.assertEqual("others" in size, "reads" not in size, f"{name}: every size that measures the poll has them")

    def test_the_limit_of_the_server_comes_back_when_the_stopped_clients_are_gone(self):
        one, sent = server(), []
        with patch.object(one, "sql", side_effect=lambda text, *_: sent.append(text) or "60\n"), patch.object(one, "wait_for"), patch.object(one, "end_sessions") as ended, \
                patch.object(subprocess, "Popen") as started, patch.object(subprocess, "run", return_value=done()) as pipes:
            with mysql.StoppedClients(one, 3):
                self.assertEqual(started.call_args.args[0][-1].count("takes_nothing"), 3)
        ended.assert_called_once()
        self.assertIn("kill", pipes.call_args.args[0][-1])
        self.assertEqual([text for text in sent if text.startswith("SET")], [f"SET GLOBAL net_write_timeout = {limit};" for limit in (86400, 60)])

    def test_whoever_has_the_connections_or_holds_up_the_purge_is_expected_by_the_login(self):
        row = lambda source, login, surely: {"stream": "operational-samples", "data": {"source": source, "body": {"kind": "counters", "data": {"properties": {"login": login, "surely": surely}}}}}
        rows = [row("connections-by-client", "idle", "0"), row("oldest-read-view", "root", "0"), row("oldest-read-view", "idle", "1")]
        for stage, least in (("before", [0, 0]), ("quiet", [1, 0]), ("open_transactions", [1, 1])):
            clients, holder = mysql.planted(mysql.SIZES["small"], stage)["mysql.operational"][-2:]
            self.assertEqual([clients.least, holder.least], least)
            self.assertEqual([one.seen(rows) for one in (clients, holder)], [1, 0], "another session, or one that only may hold it up")
            self.assertEqual(holder.seen([*rows, row("oldest-read-view", "root", "1")]), 1)
            self.assertTrue(clients.even_if_cut and holder.even_if_cut)

    def test_a_server_without_a_backlog_is_no_place_to_measure_who_holds_up_the_purge(self):
        for kept, fails in ((mysql.KEPT_VERSIONS, True), (mysql.KEPT_VERSIONS + 1, False)):
            one = server()
            with patch.object(one, "sql"), patch.object(one, "number", return_value=kept):
                if fails:
                    self.assertRaisesRegex(RuntimeError, "old row versions", one.fall_behind_with_the_purge)
                else:
                    one.fall_behind_with_the_purge()

    def test_only_tables_that_a_migration_has_locked_may_be_missing(self):
        row = lambda number: {"stream": "operational-samples", "data": {"identity": f'["t_{number}"]', "body": {"kind": "catalog-counters", "data": {}}}}
        answer = {"sources": [{"source": "information_schema.tables", "state": "collected", "records": 0}]}
        held = 1 + mysql.RENAMED
        for stage, missing, expected in (("quiet", 0, 0), ("quiet", 1, 1), ("waits_for_a_change", held, 0), ("waits_for_a_change", held + 1, 1)):
            there = mysql.planted(mysql.SIZES["small"], stage)["mysql.tables"]
            self.assertEqual(len(read_cost.hidden(there, answer, [row(number) for number in range(100 - missing)])), expected)

    def test_a_statement_that_always_fails_and_a_heavy_one_are_found_by_their_numbers(self):
        """This is how the collector saves a block of statements."""
        names = [{"key": {"kind": kind}, "unit": unit, "number": "count"} for kind, unit in (("duration", "picoseconds"), ("executions", "count"), ("errors", "count"))]
        statement = lambda name, took, runs, errors: [name, {}, {"kind": "unknown"}, [took, runs, errors], []]
        often, long = mysql.FAILED_RUNS, int(mysql.HEAVY_RUNS * mysql.HEAVY_SECONDS * 1e12)
        block = {"totals": names, "statements": [statement("a", 5, often, 0), statement("b", 5, 90, often), statement("c", 5, often, often),
                                                 statement("d", long, mysql.HEAVY_RUNS, 0), statement("e", long // 2, mysql.HEAVY_RUNS, 0)]}
        self.assertEqual((mysql.always_fails(block), mysql.is_heavy(block)), (1, 1))
        self.assertEqual((mysql.always_fails({**block, "totals": names[:2]}), mysql.is_heavy({**block, "totals": names[1:]})), (0, 0))
        record = lambda block: {"stream": "operational-samples", "data": {"body": {"kind": "statement-counter-block", "data": block}}}
        for stage, least in (("before", 0), ("quiet", 1)):
            _, listed, failing, heavy = mysql.planted(mysql.SIZES["small"], stage)["mysql.statement-counters"]
            self.assertEqual((listed.seen([record(block)] * 2), failing.seen([record(block)]), heavy.seen([record(block)])), (10, 1, 1))
            self.assertEqual((failing.least, heavy.least, failing.even_if_cut, heavy.even_if_cut), (least, least, True, True))

    def test_a_column_that_filled_up_since_the_last_look_shows_its_new_number(self):
        row = lambda number: {"stream": "operational-samples", "data": {"identity": f'["{mysql.FULL_TABLE}"]', "body": {"kind": "catalog-counters", "data": {"next": number}}}}
        answer = {"sources": [{"source": "information_schema.tables", "state": "collected", "records": 0}]}
        rest = [{"stream": "operational-samples", "data": {"identity": f'["t_{number}"]', "body": {"data": {"next": "21"}}}} for number in range(100)]
        lost = lambda stage, number: len(read_cost.hidden(mysql.planted(mysql.SIZES["small"], stage)["mysql.sequences"], answer, [*rest, row(number)]))
        old, new = str(mysql.FIRST_NUMBER + 1), str(mysql.LAST_NUMBERS)
        self.assertEqual((lost("before", old), lost("quiet", old), lost("quiet", new)), (0, 1, 0))

    def test_only_a_cut_list_of_mariadb_may_lack_the_column_that_is_nearly_full(self):
        """The parts of its list go by the names of the tables, and this one has the last name."""
        rows = [{"stream": "operational-samples", "data": {"identity": f'["t_{number}"]', "body": {"data": {"next": "21"}}}} for number in range(100)]
        whole = {"source": "information_schema.tables", "state": "collected", "records": 100}
        cut = {**whole, "state": "partial", "tables": {"kind": "first", "read": 14_000, "of": 20_000, "stopped": "timed-out"}}
        lost = lambda product, part: [what for what in read_cost.hidden(mysql.planted(mysql.SIZES["small"], "quiet", product)["mysql.sequences"],
                                                                         {"sources": [part]}, rows) if "nearly full" in what]
        self.assertEqual([len(lost(product, part)) for product in ("mysql", "mariadb") for part in (whole, cut)], [1, 1, 1, 0])

    def test_one_error_is_there_once_and_most_others_are_newer(self):
        lines = mysql.log_lines(200, 1_800_000_000).splitlines()
        self.assertEqual([number for number, line in enumerate(lines) if mysql.ONLY_ONCE in line], [50])
        self.assertGreater(sum("[ERROR]" in line for line in lines[51:]), 40)

    def test_only_a_connection_without_a_greeting_waits_in_the_group_that_stands_still(self):
        one = mysql.StalledGroup(server("cluster", "mariadb:11.8"))
        for answer, waits in ((TimeoutError(), 1), ([b"J"], 1), ([b""], RuntimeError)):
            with patch.object(mysql.socket, "create_connection") as opened:
                opened.return_value.recv.side_effect = answer
                one.server.port = 3306
                if waits is RuntimeError:
                    self.assertRaisesRegex(RuntimeError, "before its greeting", one.connect)
                else:
                    one.connect()
                    self.assertEqual(len(one.waiting), waits)

    def test_a_question_has_to_name_who_has_the_lock_and_who_waits_for_it(self):
        there = lambda read, stage="open_case": [one.least for one in mysql.planted(mysql.SIZES["group"], stage)[read]]
        self.assertEqual([there(read) for read in (*mysql.QUESTIONS, mysql.CONFLICTS, "mysql.group-member-log")], [[1, 1], [2], [1], [1], [1], [1]])
        self.assertEqual(there("mysql.group-replication", "quiet"), [3], "all members of the group")

    def test_the_session_that_locked_a_table_is_in_the_way_without_a_transaction(self):
        session = lambda number, waits: {"stream": "activity-observations", "data": {"key": {"session": {"id": str(number)}}, "waiting_on_lock": waits, "transaction_age_ms": None}}
        holder, waiter = session(1, False), session(2, True)
        lost = lambda *records: read_cost.hidden(mysql.planted(mysql.SIZES["small"], mysql.TABLE_CASE)["mysql.blocking"],
                                                 {"sources": [{"source": "mysql-blocking", "state": "partial", "records": 2}]}, records)
        self.assertEqual([len(lost(*records)) for records in ((holder, waiter), (waiter,), (holder,))], [0, 1, 1])

    def test_each_question_is_asked_while_only_its_own_trouble_is_there(self):
        one, there, asked = server(), [], []

        class Trouble:
            def __init__(self, name):
                self.name = name

            def __enter__(self):
                there.append(self.name)

            def __exit__(self, *_):
                there.remove(self.name)

        with patch.object(mysql, "workload", return_value=(Trouble("row"), Trouble("wants the row"), None)), \
                patch.object(mysql, "locked_table", return_value=Trouble("table")), patch.object(mysql, "Sessions", return_value=Trouble("wants the table")), \
                patch.object(mysql, "Statement", return_value=Trouble("long")), patch.object(mysql, "Watch", return_value=Trouble("watch")), \
                patch.object(mysql, "StoppedReplica", return_value=Trouble("replica")), patch.object(mysql.time, "sleep"):
            mysql.ask_about_cases(one, lambda name, some, *_, **__: asked.append((name, *some, *({"row", "table", "replica"} & {*there}))), mysql.QUESTIONS, 5)
        blocking, table, long, writers = mysql.QUESTIONS
        self.assertEqual(asked, [("open_case", blocking, "row"), ("detail", blocking, "row"), ("open_case", table, "table"), ("detail", table, "table"),
                                 (mysql.TABLE_CASE, blocking, "table"), ("open_case", long), ("detail", long), ("open_case", writers, "replica"), ("detail", writers, "replica")])
        self.assertEqual(there, [])

    def test_a_replica_stops_with_a_duplicate_key_and_leaves_nothing_behind(self):
        for image, words in (("mysql:8.4", ("CHANGE REPLICATION SOURCE TO ", "FOR CHANNEL 'stopped'")), ("mariadb:11.8", ("CHANGE MASTER 'stopped' TO ",))):
            one, sent = server("small", image), []

            def client(text, *options, **_):
                sent.append(text)
                if "BINARY LOG" in text:
                    return done(1, error="You have an error in your SQL syntax") if "mariadb" in image else done(out="File\tPosition\nsource.000002\t157\n")
                if "MASTER STATUS" in text:
                    return done(out="File\tPosition\nsource.000002\t157\n")
                return done(out="Last_SQL_Errno\n1062\n" if text.startswith("SHOW") else "")

            with patch.object(one, "client", side_effect=client), patch.object(mysql.subprocess, "run") as docker:
                with mysql.StoppedReplica(one):
                    copies = next(text for text in sent if text.startswith("CHANGE"))
                    self.assertTrue(all(word in copies for word in (*words, "'source.000002'", "157")), copies)
                    self.assertEqual(sum("SET state" in text for text in sent), 20, "the server counts for each login")
            self.assertIn("RESET", sent[-1])
            self.assertEqual(docker.call_args.args[0][:3], ["docker", "rm", "--force"])

    def test_two_members_change_the_same_rows_until_the_question_has_its_answer(self):
        for size, image, counted in (("group", "mysql:8.4", "ERROR_NUMBER = 3101"), ("cluster", "mariadb:11.8", "statement/sql/commit")):
            one, sent, asked = server(size, image), [], []
            one.size = {**one.size, "logins": 12}
            one.alone = True
            with patch.object(one, "client", side_effect=lambda text, *options, **_: sent.append((text, options)) or done(out="3\n")):
                with mysql.WriteConflicts(one, 3307) as conflicts:
                    asked.append((one.alone, conflicts.fight.is_alive()))
                self.assertFalse(conflicts.fight.is_alive())
            self.assertEqual((asked, one.alone), ([(False, True)], True))
            changes = {options for text, options in sent if text.startswith("START TRANSACTION")}
            self.assertEqual(changes, {("--force", f"--user=app_{number}", f"--port={port}") for number in range(10) for port in (3306, 3307)})
            self.assertTrue(any(counted in text for text, _ in sent), size)
            self.assertEqual(sum(text == "SELECT 1;" for text, _ in sent), 12, "the server counts for each login")

    def test_only_a_server_with_a_second_member_is_asked_who_lost_against_it(self):
        self.assertEqual([name for name, size in mysql.SIZES.items() if mysql.CONFLICTS in size.get("reads", ())], ["cluster", "group"])

    def test_a_server_that_saw_no_deadlock_stops_the_run(self):
        one = server()
        for errors, expected in ((("", "ERROR 1213 (40001) at line 1: Deadlock found when trying to get lock"), None), (("", ""), RuntimeError)):
            with patch.object(one, "client", side_effect=[done(error=error) for error in errors]) as sent:
                if expected:
                    self.assertRaisesRegex(expected, "no deadlock", one.have_a_deadlock)
                else:
                    one.have_a_deadlock()
            first, second = (call.args[0] for call in sent.call_args_list)
            self.assertNotEqual(first, second, "each begins with the row that the other one wants")


class TheAnswersThatATestNeeds(unittest.TestCase):
    TYPES = "\n".join(f"""Field   {number}:  `{name}`
Catalog:    `def`
Database:   ``
Table:      `t`
Org_table:  ``
Type:       {kind}
Collation:  binary (63)
Length:     2
Max_length: 1
Decimals:   0
Flags:      {flags}

""" for number, name, kind, flags in ((1, mysql.NEXT_STATEMENT, "LONGLONG", "NOT_NULL BINARY NUM "), (1, "id", "LONG", "NOT_NULL "), (2, "note", "BLOB (uuid)", ""),
                                      (1, mysql.NEXT_STATEMENT, "LONGLONG", "NOT_NULL BINARY NUM ")))
    HEAD = '<?xml version="1.0"?>\n\n<resultset statement="SELECT" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">\n'

    def test_each_statement_gets_its_rows_with_the_names_and_types_of_the_server(self):
        mark = lambda number: f'{self.HEAD} <row><field name="{mysql.NEXT_STATEMENT}">{number}</field></row>\n</resultset>\n'
        rows = mark(0) + self.HEAD + ' <row><field name="id">7</field><field name="note" xsi:nil="true" /></row>\n <row><field name="id">8</field><field name="note">a\x01 secret &lt;b\nc</field></row>\n</resultset>\n' + mark(1)
        first, second = mysql.read_answers(rows, self.TYPES, 2, lambda text: text.replace("secret", "[redacted]"))
        self.assertEqual(first, {"answers": [{"columns": [["id", "LONG", "NOT_NULL"], ["note", "BLOB", ""]], "all_rows": 2,
                                              "rows": [{"id": "7", "note": None}, {"id": "8", "note": "a? [redacted] <b\nc"}]}]})
        self.assertEqual(second, {"answers": []})

    def test_the_reader_itself_asks_and_warnings_stay_with_their_statement(self):
        one, sent = server(), []
        with patch.object(one, "client", side_effect=lambda text, *options, password: sent.append((text, options, password)) or done()), \
                patch.object(mysql, "read_answers", side_effect=lambda rows, types, count, redacted: [{"answers": []}] * count):
            found = one.answers_to(["SELECT 1", "SHOW WARNINGS LIMIT 5", "SELECT 2"])
        self.assertEqual([answer["statement"] for answer in found], ["SELECT 1\nSHOW WARNINGS LIMIT 5", "SELECT 2"])
        for text, options, password in sent:
            self.assertEqual(text.splitlines(), ["DELIMITER $$", "SELECT 0 AS next_statement$$", "SELECT 1$$", "SHOW WARNINGS LIMIT 5$$", "SELECT 1 AS next_statement$$", "SELECT 2$$"])
            self.assertIn(f"--user={mysql.READER}", options)
            self.assertEqual(password, one.reader_password)

    def test_only_the_statements_of_the_latest_run_count(self):
        one = server()
        one.counting_since = "2026-12-30 12:00:00.000001"
        with patch.object(one, "table", return_value=[{"STATEMENT": "/* culprit */ SELECT 1".encode().hex()}]) as asked:
            self.assertEqual(one.logged(), ["/* culprit */ SELECT 1"])
        self.assertIn("event_time >= '2026-12-30 12:00:00.000001'", asked.call_args.args[0])


class TheRecord(unittest.TestCase):
    def test_a_read_is_only_missing_at_a_size_that_asked_for_it(self):
        good = {"quiet": [{"rows": 1, "elapsed_ms": 1, "used": {"cpu_ms": 1}}]}
        bad = {"quiet": [{"rows": 0, "elapsed_ms": 0, "used": {}, "error": {"message": "refused"}}]}
        result = {"sizes": {"small": {"asked": ["a", "b"], "reads": {"a": good, "b": bad}}, "cluster": {"asked": ["c"], "reads": {}}}}
        self.assertEqual(mysql.without_answer(result), ["b at small: refused", "c at cluster: it was never sent"])

    def test_a_version_belongs_to_the_file_of_its_release(self):
        self.assertEqual([mysql.release_of(version) for version in ("8.4.6", "8.0.46", "10.11.15-MariaDB-ubu2204", "11.8.3-MariaDB-log")],
                         ["mysql-8.4", "mysql-8.0", "mariadb-10.11", "mariadb-11.8"])

    def test_each_read_is_one_that_the_engine_declares(self):
        files = mysql.KNOWLEDGE.rglob("*.rs")
        declared = {read for path in files for read in re.findall(r'\bid: ReadId::new\("([^"]+)"\)', path.read_text())}
        self.assertEqual(set(EVERY_READ) - declared, set())

    def test_the_files_in_the_repository_look_as_the_script_writes_them(self):
        files = sorted(mysql.RECORDS.glob("*.json"))
        self.assertEqual([path.stem for path in files], ["mariadb-10.11", "mariadb-11.8", "mysql-8.0", "mysql-8.4", "mysql-9.7"])
        for path in files:
            with tempfile.TemporaryDirectory() as folder:
                record = read_cost.Record(path)
                record.path = Path(folder) / path.name
                record.write()
                self.assertEqual(record.path.read_text(), path.read_text())

    def test_the_count_of_own_sessions_that_is_measured_is_the_one_that_a_scan_sends(self):
        counted = mysql.source_text("scan/pressure.rs", "OWN_SESSIONS_MARKED_SQL")
        self.assertRegex(counted, r"^SELECT COUNT\(\*\) AS n FROM performance_schema\.user_variables_by_thread .* = \?$")
        self.assertRegex(mysql.own_session(), r"^\w+$")
        server = object.__new__(mysql.Server)
        with patch.object(mysql.Server, "sql", return_value="4001\t1500\n4002\t2500\n4001\t9000\n") as sql:
            self.assertEqual(server.count_own_sessions(3), {"sessions": 4001, "median_ms": 2.5, "worst_ms": 9.0})
        self.assertEqual(sql.call_args.args[0].count("WHERE VARIABLE_NAME = 'culprit_session'"), 3)


if __name__ == "__main__":
    unittest.main()
