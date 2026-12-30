"""What the reads of MySQL and MariaDB cost: how the script reads the server's own numbers, and the files that keep them. Without a
database or Docker."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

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
            self.assertNotIn("logical_reads", one.counted())
            one.alone = True
            self.assertEqual(one.counted()["logical_reads"], 4)

    def test_a_run_without_a_counted_statement_has_no_numbers(self):
        one = server()
        with patch.object(one, "settle"), patch.object(one, "server_counters", return_value={}), patch.object(one, "statements", return_value=[]), \
                self.assertRaisesRegex(RuntimeError, "no statement"):
            one.counted()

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
            for stage in ("cold", "quiet", "read_only", *mysql.BUSY, "waits_for_a_change", "open_transactions", "stalled", "open_case"):
                read_cost.expect_something(EVERY_READ, mysql.planted(size, stage))

    def test_a_session_that_waits_and_the_one_it_waits_for_are_told_apart(self):
        session = lambda number, waits, age: {"stream": "activity-observations", "data": {
            "key": {"session": {"id": str(number)}}, "waiting_on_lock": waits, "transaction_age_ms": age, "idle": False}}
        size, idle = mysql.SIZES["small"], [session(number, False, None) for number in range(20)]
        holder, waiting, worker = session(20, False, "30000"), [session(number, True, "20000") for number in range(21, 25)], session(30, False, "3")
        there = mysql.planted(size, "beside")["mysql.activity"]
        self.assertEqual([one.seen([*idle, holder, *waiting]) for one in there], [25, 4, 4, 1, 20])
        self.assertEqual([one.least for one in there], [25, 4, 1, 1, 0])
        lost = lambda records, **part: read_cost.hidden(there, {"sources": [{"source": "mysql-current-activity", "state": "collected", "records": 99, **part}]}, records)
        self.assertEqual(lost([*idle, holder, *waiting]), [])
        self.assertEqual(len(lost([*idle, worker, *waiting])), 1, "nobody sees who has the row")
        # An answer that has no room for all still shows both.
        cut = {"state": "partial", "stopped": {"collection-stopped": "row-limit"}}
        self.assertEqual(lost([holder, waiting[0]], **cut), [])
        self.assertEqual(len(lost(idle, **cut)), 2)
        there = mysql.planted(size, "open_transactions")["mysql.activity"]
        crowd = [session(number, False, "90000") for number in range(20)]
        self.assertEqual(lost([*crowd, session(40, False, None)], **cut), [])
        self.assertEqual(len(lost(crowd, **cut)), 1, "a thousand open transactions hide a long statement")

    def test_a_table_that_a_migration_has_locked_is_the_only_one_that_may_be_missing(self):
        row = lambda number: {"stream": "operational-samples", "data": {"identity": f'["t_{number}"]', "body": {"kind": "catalog-counters", "data": {}}}}
        answer = {"sources": [{"source": "information_schema.tables", "state": "collected", "records": 0}]}
        for stage, missing, expected in (("quiet", 0, 0), ("quiet", 1, 1), ("waits_for_a_change", 1, 0), ("waits_for_a_change", 2, 1)):
            there = mysql.planted(mysql.SIZES["small"], stage)["mysql.tables"]
            self.assertEqual(len(read_cost.hidden(there, answer, [row(number) for number in range(100 - missing)])), expected)

    def test_a_statement_that_always_fails_is_found_by_its_numbers(self):
        """This is how the collector saves a block of statements."""
        names = [{"key": {"kind": kind}, "unit": "count", "number": "count"} for kind in ("duration", "executions", "errors")]
        statement = lambda name, runs, errors: [name, {}, {"kind": "unknown"}, [5, runs, errors], []]
        block = {"totals": names, "statements": [statement("a", 7, 0), statement("b", 90, 7), statement("c", 7, 7)]}
        self.assertEqual(mysql.always_fails(block), 1)
        self.assertEqual(mysql.always_fails({**block, "totals": names[:2]}), 0)
        record = lambda block: {"stream": "operational-samples", "data": {"body": {"kind": "statement-counter-block", "data": block}}}
        _, listed, failing = mysql.planted(mysql.SIZES["small"], "quiet")["mysql.statement-counters"]
        self.assertEqual((listed.seen([record(block)] * 2), failing.seen([record(block)])), (6, 1))
        self.assertTrue(failing.even_if_cut)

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
        self.assertEqual([there(read) for read in (*mysql.QUESTIONS, "mysql.group-member-log")], [[1, 1], [2], [1], [1]])
        self.assertEqual(there("mysql.group-replication", "quiet"), [3], "all members of the group")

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
        declared = (read_cost.ROOT / "crates/engines/mysql/knowledge/src/reads/capture/recipes.rs").read_text()
        for read in EVERY_READ:
            self.assertIn(f'"{read}"', declared)

    def test_the_files_in_the_repository_look_as_the_script_writes_them(self):
        files = sorted(mysql.RECORDS.glob("*.json"))
        self.assertEqual([path.stem for path in files], ["mariadb-10.11", "mariadb-10.6", "mariadb-11.8", "mysql-8.0", "mysql-8.4"])
        for path in files:
            with tempfile.TemporaryDirectory() as folder:
                record = read_cost.Record(path)
                record.path = Path(folder) / path.name
                record.write()
                self.assertEqual(record.path.read_text(), path.read_text())


if __name__ == "__main__":
    unittest.main()
