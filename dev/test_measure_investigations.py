"""SQL Server readiness, container ownership and the recorded numbers, without a database or Docker."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import measure_investigations as costs

REPOSITORY = costs.RECORD.read_text()


class MeasurementServer(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"CULPRIT_COST_SA_PASSWORD": "unused"}))
        self.docker = self.enterContext(patch.object(costs.subprocess, "run"))
        self.docker.return_value.stdout = "127.0.0.1:14337\n"
        self.sql = self.enterContext(patch.object(costs.Server, "sql"))
        self.pause = self.enterContext(patch.object(costs.time, "sleep"))

    def removed(self):
        return [call.args[0][-1] for call in self.docker.call_args_list if call.args[0][:2] == ["docker", "rm"]]

    def test_setup_waits_for_database_recovery_and_agent_startup(self):
        self.sql.side_effect = ["", "clock speed 1.000\n", None, None, ""]
        with costs.Server(None, costs.IMAGE) as server:
            self.assertEqual(self.removed(), [])
            readiness = self.sql.call_args.args[0]
            self.assertIn("sys.databases", readiness)
            self.assertIn("Agent XPs", readiness)
            self.assertIn("value_in_use", readiness)
            self.assertEqual(self.pause.call_count, 2)
        self.assertEqual(self.removed(), [server.name])

    def test_an_overloaded_server_is_asked_again_until_it_has_memory_for_the_question(self):
        full = RuntimeError("SQL failed: Msg 8645, Level 17, State 1\nA timeout occurred while waiting for memory resources")
        answer = f"{'a' * 64} 0 0 0 0.5 0 1 SELECT 1\n"
        self.sql.side_effect = ["", "clock speed 1.000\n", "", full, full, answer]
        with costs.Server(None, costs.IMAGE) as server:
            self.assertEqual(costs.kept_of_each(server), {"a" * 64: [["SELECT 1", 0.0, 0.0, 0.0, 0.5, 0.0, 1.0]]})
            self.assertEqual(self.pause.call_count, 2)
            # Each question of the script goes the same way, also the one about the tables that a read names.
            self.sql.side_effect = [full, "42\n"]
            self.assertEqual(server.value("SELECT 42"), "42")
            # Nobody asks again for anything else, and not for ever.
            for refused, asked in ((RuntimeError("SQL failed: Msg 208, Level 16"), 1), (full, 10)):
                self.sql.reset_mock()
                self.sql.side_effect = refused
                with self.assertRaises(RuntimeError):
                    server.value("SELECT 42")
                self.assertEqual(self.sql.call_count, asked)

    def test_a_server_whose_clock_runs_too_fast_starts_again_before_anything_is_measured(self):
        self.sql.side_effect = ["", "clock speed 2.284\n", "", "clock speed 2.281\n", None, "", "clock speed 1.001\n", ""]
        with redirect_stdout(io.StringIO()), costs.Server(None, costs.IMAGE) as server:
            restarts = [call.args[0] for call in self.docker.call_args_list if call.args[0][1] == "restart"]
            self.assertEqual(restarts, [["docker", "restart", server.name]])

    def test_timeout_removes_only_the_container_started_by_the_measurement(self):
        self.sql.return_value = None
        for attached in ("existing", None):
            database = costs.Server(attached, costs.IMAGE)
            deadline = costs.read_cost.STARTUP_TIMEOUT_SECONDS + 1
            with patch.object(costs.time, "monotonic", side_effect=[0, deadline]), self.assertRaises(TimeoutError):
                with database:
                    self.fail("entered a server that never became ready")
            self.assertEqual(self.removed(), [] if attached else [database.name])

    def test_a_successful_measurement_leaves_an_existing_container_running(self):
        self.sql.return_value = ""
        with costs.Server("existing", costs.IMAGE):
            self.assertEqual(self.removed(), [])
        self.assertEqual(self.removed(), [])


class ReadsOfReplicas(unittest.TestCase):
    def refused(self, *reads):
        """What the script says to this choice, and that it built and started nothing for it."""
        said = io.StringIO()
        with (patch("sys.argv", ["measure", "unused.json", "--reads", ",".join(reads)]), patch.object(costs, "built") as built,
              patch.object(costs.resource, "setrlimit"), patch.object(costs.subprocess, "run", side_effect=ChildProcessError) as run,
              redirect_stderr(said)):
            try:
                costs.main()
            except SystemExit:
                built.assert_not_called()
                run.assert_not_called()
                return said.getvalue()
            except ChildProcessError:
                return None

    def test_the_two_reads_that_put_the_database_into_a_group_get_a_server_each(self):
        self.assertIn("measure them one after the other", self.refused("mssql.tables", costs.REPLICAS, costs.ON_A_COPY))
        for alone in (costs.REPLICAS, costs.ON_A_COPY):
            self.assertIsNone(self.refused(alone, "mssql.tables"))


class LostConnections(unittest.TestCase):
    """A server that takes no connection has a reason, and the run ends with it. No statement is sent twice."""

    RESET = ("Sqlcmd: Error: Microsoft ODBC Driver 18 for SQL Server : TCP Provider: Error code 0x68.\n"
             "Sqlcmd: Error: Microsoft ODBC Driver 18 for SQL Server : Client unable to establish connection.\n")
    REFUSED = "Msg 208, Level 16, State 1: Invalid object name 'missing'."

    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"CULPRIT_COST_SA_PASSWORD": "secret"}))
        self.server, self.asked = costs.Server("existing", costs.IMAGE), []
        self.enterContext(patch.object(costs.subprocess, "run", self.run_docker))
        self.said = self.enterContext(patch("builtins.print"))

    def run_docker(self, command, **options):
        """The server lets in only its administrator, and its log has the password in it."""
        asked = options.get("input") or command[1]
        self.asked.append(asked)
        if command[1] == "logs":
            return MagicMock(returncode=0, stdout="There is insufficient memory. secret", stderr="")
        if asked == costs.ROOM and costs.KEPT_FREE in command:
            return MagicMock(returncode=0, stdout="230 of 512 workers", stderr="")
        if options.get("input"):
            return MagicMock(returncode=1, stdout="", stderr=self.answer)
        raise costs.subprocess.TimeoutExpired(command, 60)

    def ask(self, answer):
        self.answer = answer
        with self.assertRaisesRegex(RuntimeError, answer.splitlines()[0][:40]):
            self.server.sql("DELETE app.big")
        self.assertEqual(self.asked.count("DELETE app.big"), 1)
        return "".join(str(argument) for call in self.said.call_args_list for argument in call.args)

    def test_the_run_ends_with_the_workers_the_memory_and_the_log_of_the_server(self):
        said = self.ask(self.RESET)
        for part in ("230 of 512 workers", "no answer within a minute", "There is insufficient memory. [redacted]"):
            self.assertIn(part, said)
        self.assertNotIn("secret", said)

    def test_a_statement_that_the_server_refuses_says_enough_itself(self):
        self.assertEqual(self.ask(self.REFUSED), "")

    def test_sql_server_may_use_three_quarters_of_the_memory_of_its_container(self):
        started = {}
        with patch.object(costs.subprocess, "run", lambda command, **options: started.update(command=command, **options)):
            costs.Server(None, costs.IMAGE, 8).start()
        self.assertEqual(started["command"][started["command"].index("--memory") + 1], "8g")
        self.assertEqual(started["env"]["MSSQL_MEMORY_LIMIT_MB"], "6144")


    def test_after_a_stage_the_container_says_what_it_has_used_beside_the_server(self):
        used = MagicMock(stdout="anon 3221225472\nfile 1048576\nfile_mapped 7\n")
        with patch.object(costs.Server, "value", return_value="230 of 512 workers"), patch.object(costs.subprocess, "run", return_value=used):
            self.assertEqual(self.server.room(), "230 of 512 workers. Its container has anon 3072 MB and file 1 MB")


class Grants(unittest.TestCase):
    """A batch has dear statements that want no memory. Only the price of the one that wants it says where it waits in a memory incident."""

    def stage(self, sent, kept):
        """The stage of a read that sent this text, with what the server keeps of it."""
        server = MagicMock(tables=set())
        server.value.return_value = kept
        event = {"event": "rpc_completed", "text": sent, "error": None, "query_hash": "0", "mode": None,
                 "object_id": 0, "dop": 0} | dict.fromkeys(("cpu_time", "duration", "logical_reads", "physical_reads", "writes", "row_count", "log_record_size"), 0)
        return costs.summary([[event]], [], server.tables, costs.kept_of_each(server))

    def test_each_statement_of_a_text_has_its_own_grant_and_price(self):
        batch = "a" * 64
        stage = self.stage(f"/* culprit:template:{batch} */ DECLARE @heads xml",
                           f"{batch} 0 0 0 231.008 0 1 INSERT @head  SELECT TOP(12)\n{batch} 1056 56 0 0.5 1056 1 SELECT h.ordinal FROM @head h  ORDER BY h.ordinal\n")
        self.assertEqual(stage["grants"], [["SELECT h.ordinal FROM @head h ORDER BY h.ordinal", 1056, 56, 0, 0.5, 1056, 1]])
        self.assertEqual(stage["workers"], 1)

    def test_a_statement_inside_another_one_counts_with_its_own_name_and_without_one(self):
        outer, inner = "a" * 64, "b" * 64
        sent = f"/* culprit:template:{outer} */ EXEC sys.sp_executesql N'SELECT /* culprit:template:{inner} */ 1'; EXEC sys.sp_executesql N'SELECT /* culprit */ N''x'' AS x'"
        stage = self.stage(sent, f"{inner} 5312 0 0 0.4 5312 1 SELECT 1\nnameless 1024 0 0 0.1 1024 2 SELECT /* culprit */ N'x' AS x\nnameless 9 9 0 9 9 9 SELECT /* culprit */ 2\n")
        self.assertEqual({grant[1] for grant in stage["grants"]}, {5312, 1024})
        self.assertEqual((stage["workers"], stage["templates"]), (2, [outer, inner]))


class SchemaLocks(unittest.TestCase):
    """One read lists them, so its measurement needs sessions that wait for one. They would change the numbers of every other read."""

    def stages(self, reads):
        """Each stage of a measurement with its reads and the sessions beside them."""
        beside, seen = [], []

        class Load:
            def __init__(self, _server, _program, sessions):
                self.names = [name for name, *_ in sessions]

            def __enter__(self):
                beside.extend(self.names)

            def __exit__(self, *_):
                del beside[-len(self.names):]

        def run(_, name, chosen, _rounds, **_options):
            seen.append((name, {read for read, wanted in chosen.items() if wanted}, set(beside)))

        self.enterContext(patch.object(costs, "Load", Load))
        self.enterContext(patch.object(costs, "Watch"))
        self.enterContext(patch.object(costs, "work_per_statement"))
        self.enterContext(patch.object(costs.time, "sleep"))
        self.enterContext(patch.object(costs.Stages, "run", run))
        costs.measure(MagicMock(), None, None, costs.SIZES["small"], reads, 5, True, lambda _: None)
        return seen

    def test_only_the_read_that_lists_schema_locks_meets_them(self):
        mine = {name for name, *_ in costs.schema_locks()}
        met = [(name, reads) for name, reads, beside in self.stages(["mssql.blocking", "mssql.page-writers"]) if beside & mine]
        self.assertEqual(met, [("schema_locks", {"mssql.blocking"}), ("detail_schema_locks", {"mssql.blocking"})])

    def test_a_measurement_of_other_reads_never_opens_them(self):
        mine = {name for name, *_ in costs.schema_locks()}
        self.assertFalse([name for name, _, beside in self.stages(["mssql.page-writers"]) if beside & mine])


class Statements(unittest.TestCase):
    def test_a_long_wait_is_told_with_its_statement_and_counts_for_nothing_else(self):
        def event(name, data):
            return costs.parsed(f'<event name="{name}"><action name="event_sequence"><value>1</value></action>{data}</event>')

        sent = ('<data name="cpu_time"><value>90000</value></data><data name="duration"><value>1026435</value></data>'
                '<data name="statement"><value>/* culprit */ SELECT {}</value></data>')
        waited = '<data name="wait_type"><value>66</value><text>PAGEIOLATCH_SH</text></data><data name="duration"><value>936</value></data>'
        run = [event("rpc_completed", sent.format(1)), event("wait_completed", waited), event("rpc_completed", sent.format(2))]
        self.assertEqual(costs.long_waits(run), [[1, " SELECT 2", "PAGEIOLATCH_SH", 936]])
        alone = [one for one in run if one["event"] != "wait_completed"]
        self.assertEqual(costs.long_waits(alone), [])
        self.assertEqual((costs.used_by(run), costs.each_statement(run)), (costs.used_by(alone), costs.each_statement(alone)))

    def test_what_is_written_to_the_log_belongs_to_the_statement_that_ends_after_it(self):
        numbers = dict.fromkeys(costs.NUMBERS, 0)
        log = lambda size, database: {**numbers, "event": "transaction_log", "log_record_size": size, "database_id": database}
        ended = lambda text, pages: {**numbers, "event": "rpc_completed", "text": text, "physical_reads": pages}
        run = [ended("SELECT  1", 3), log(100, 7), log(20, 7), log(900, costs.TEMPDB), ended("SELECT 2", 5), ended("SELECT 3", 0)]
        self.assertEqual([(text, pages, log) for text, *_, pages, log in costs.each_statement(run)],
                         [("SELECT 1", 3, 0), ("SELECT 2", 5, 120), ("SELECT 3", 0, 0)])


class RecordedNumbers(unittest.TestCase):
    """A run measures some reads. The numbers of the others come from another day, and often from another machine."""

    STATEMENTS = {"asked": "a1", "left_out": "b1", "never": "c1"}
    BEFORE = {"server": "16.0.1", "measured_on": "2026-12-27", "emulated_cpu": True}
    NOW = {"server": "16.0.2", "measured_on": "2026-12-31", "emulated_cpu": False}
    ORIGIN = NOW | {"memory_gb": 4}

    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.file = self.enterContext(patch.object(costs, "RECORD", Path(folder) / "measured_cost.json"))
        self.enterContext(patch.object(costs, "worst", side_effect=lambda stages: {"cpu_ms": stages["quiet"], "answered": stages.get("answered", True)}))
        busy = {"server_cpu_percent": 85, "first_cpu_ms": 9, "cpu_ms": 5}
        self.old = {"cpu_ms": 1} | self.BEFORE
        self.file.write_text(json.dumps({"16": {"reads": {
            "asked": {"statements": "a1", "sizes": {"small": self.old, "large": self.old}, "at_high_cpu": [busy | self.BEFORE]},
            "left_out": {"statements": "b1", "sizes": {"small": self.old}, "at_high_cpu": [busy | self.BEFORE]}}}}))

    def reads(self, release="16"):
        return json.loads(self.file.read_text())[release]["reads"]

    def record(self, read, stages, origin=NOW, **now):
        sizes = {"small": {"size": {"memory_gb": 4}, "reads": {read: stages}}}
        with patch.object(costs, "isnt_there", return_value=False):
            return costs.record(origin | {"statements": self.STATEMENTS | now, "sizes": sizes})

    def test_the_file_in_the_repository_looks_as_the_script_writes_it(self):
        self.file.write_text(REPOSITORY)
        record = costs.read_cost.Record(self.file, "16")
        record.write()
        self.assertEqual(self.file.read_text(), REPOSITORY)

    def test_another_release_has_numbers_of_its_own_and_only_if_there_are_any(self):
        before = self.reads()
        older = self.NOW | {"server": "14.0.3500.1 Developer Edition (64-bit)"}
        self.record("asked", {"quiet": 2, "answered": False}, older)
        self.assertEqual(list(json.loads(self.file.read_text())), ["16"], "a release without a number would be approved")
        self.record("asked", {"quiet": 2}, older)
        self.assertEqual(self.reads(), before)
        self.assertEqual(list(json.loads(self.file.read_text())), ["14", "16"])
        self.assertEqual(self.reads("14")["asked"]["sizes"]["small"]["server"], older["server"])

    def test_recording_one_read_leaves_the_origin_of_all_other_numbers(self):
        before = self.reads()
        self.record("asked", {"quiet": 2})
        after = self.reads()
        self.assertEqual(after["asked"]["sizes"], {"small": {"cpu_ms": 2, "answered": True} | self.ORIGIN, "large": self.old})
        self.assertEqual(after["asked"]["at_high_cpu"], before["asked"]["at_high_cpu"])
        self.assertEqual(after["left_out"], before["left_out"])
        self.assertNotIn("never", after, "a read without a number has no entry")

    def test_the_cost_on_a_busy_server_has_an_origin_of_its_own(self):
        run = {"cpu_ms": 7.0}
        busy = {"quiet": 2, **{state: {} for state in ("cpu_60", "cpu_85", "cpu_100")}}
        with patch.object(costs, "told", return_value={"cpu_percent": 90, "first": run, "worst": run}):
            self.record("never", busy)
        measured = self.reads()["never"]
        self.assertEqual(measured["statements"], "c1")
        self.assertEqual(measured["at_high_cpu"], [{"server_cpu_percent": 90, "first_cpu_ms": 7, "cpu_ms": 7} | self.ORIGIN] * 3)

    def test_numbers_of_other_statements_are_dropped(self):
        self.record("asked", {"quiet": 2}, asked="a2")
        self.assertEqual(self.reads()["asked"], {"statements": "a2", "sizes": {"small": {"cpu_ms": 2, "answered": True} | self.ORIGIN}})

    def test_a_read_without_an_answer_has_no_cost_and_is_named(self):
        before = self.reads()
        self.assertEqual(self.record("asked", {"quiet": 2, "answered": False}), ["asked at small"])
        self.assertEqual(self.reads(), before)
        self.assertEqual(self.record("asked", {"quiet": 2}), [])


class Answers(unittest.TestCase):
    PUT_OFF = {"error": {"message": "stopped", "detail": {"collection-stopped": "pressure"}, "pressure": {"metric": "runnable_tasks", "value": 5.0}}}
    CUT_OFF = {"error": {"message": "stopped", "detail": {"collection-stopped": "row-limit"}, "pressure": None}, "rows": 0}

    def test_a_stage_says_how_many_runs_answered_and_why_the_others_did_not(self):
        self.assertEqual(costs.answered([{"rows": 3}, {"rows": 3}, self.PUT_OFF, self.CUT_OFF, self.CUT_OFF]),
                         "2 of 5 runs answered with 3 rows, 1 put off by runnable_tasks 5, 2 row-limit")
        self.assertEqual(costs.answered([{"rows": 0}]), "1 of 1 runs answered with 0 rows")
        self.assertEqual(costs.answered([{"not_asked": "no request is in this state now"}]), "0 of 1 runs answered, 1 no request is in this state now")

    def test_an_error_whose_detail_is_only_a_word_is_told_too(self):
        self.assertEqual(costs.why_not({"error": {"message": "refused", "detail": "permission-denied"}}), "refused")


class NeedlessWaits(unittest.TestCase):
    """Who waits for whom has to be known during a shortage of query memory too."""

    def found(self, metric, grants, recorded=None):
        put_off = {"error": {"message": "stopped", "pressure": {"metric": metric, "value": 6.0}}}
        run = {"statements": 3} | dict.fromkeys(("cpu_time", "duration", "logical_reads", "physical_reads", "log_bytes", "tempdb_log_bytes"), 1)
        stage = {"runs": [run], "answers": [{"rows": 3}], "spills": 0, "tempdb_kb": 0, "workers": 1, "plans": 1, "table_locks": []}
        stages = {"quiet": {**stage, "grants": grants}, "busy": {**stage, "grants": [], "answers": [put_off]}}
        kept = {"asked": {"statements": "a1", "sizes": {"medium": {"grant_kb": recorded or 0}}}}
        with tempfile.TemporaryDirectory() as folder, patch.object(costs, "RECORD", Path(folder) / "measured_cost.json") as file:
            file.write_text(json.dumps({"16": {"reads": kept}}))
            return costs.needless_waits({"server": "16.0.1", "statements": {"asked": "a1", "other": "b1"}, "sizes": {"small": {"reads": {"asked": stages}}}})

    def test_a_read_without_a_grant_never_waits_behind_those_who_want_one(self):
        self.assertEqual(self.found("grant_waiters", []), ["asked"])
        self.assertEqual(self.found("grant_waiters", [["SELECT 1", 1056, 56, 0, 0.5, 1056, 1]]), [])
        self.assertEqual(self.found("grant_waiters", [], recorded=1056), [], "it reserves memory on a larger server")

    def test_the_other_reasons_to_step_back_stay(self):
        for metric in ("process_physical_low", "runnable_tasks"):
            self.assertEqual(self.found(metric, []), [])


class Worst(unittest.TestCase):
    """What a row of a read says is the highest number that was ever seen, and not the one of a lucky stage."""

    def test_pages_and_log_count_in_every_stage_and_time_only_where_no_plan_is_recorded(self):
        def stage(most, log, ms):
            run = {"statements": 1, "cpu_time": ms * 1000, "duration": ms * 1000, "logical_reads": 1, "physical_reads": most, "log_bytes": log, "tempdb_log_bytes": 0}
            return {"runs": [run], "answers": [{"rows": 1}], "grants": [], "spills": 0, "tempdb_kb": 0, "workers": 1, "plans": 1, "table_locks": []}
        cost = costs.worst({"quiet": stage(128, 0, 20), "detail": stage(768, 1130, 900), "rights_quiet": stage(5, 2000, 800)})
        self.assertEqual((cost["cold_physical_reads"], cost["cold_log_bytes"]), (768, 2000))
        self.assertEqual((cost["duration_ms"], cost["cpu_ms"]), (20, 20))

    def test_a_read_that_only_the_stage_with_plans_sent_has_no_numbers(self):
        self.assertIsNone(costs.worst({"quiet": {"runs": []}, "detail": {"runs": []}}))


class LongChains(unittest.TestCase):
    """More sessions wait than a list has places. An incident without the one in front blames somebody who only waits."""

    def lost(self, answer, state="blocked_1200"):
        return costs.without_the_head({"sizes": {"small": {"reads": {"sessions": {state: {"answers": [{"cut_off": None, "chains_begin_with": []} | answer]}}}}}})

    def test_the_head_stays_and_the_missing_are_counted(self):
        self.assertEqual(self.lost({"cut_off": [1000, 1260], "chains_begin_with": ["measured blocker"]}), [])
        for wrong in ({"cut_off": [1000, 1260], "chains_begin_with": ["measured waiter"]}, {"chains_begin_with": ["measured blocker"]},
                      {"cut_off": [500, 1260], "chains_begin_with": ["measured blocker"]}):
            self.assertEqual(len(self.lost(wrong)), 1, wrong)
        self.assertEqual(len(self.lost({}, "blocked_1200_past_the_check")), 1)

    def test_a_shorter_queue_and_a_read_that_lists_nobody_say_nothing(self):
        self.assertEqual(self.lost({}, "blocked_1000"), [])
        put_off = {"answers": [{"error": {"message": "stopped"}}]}
        self.assertEqual(costs.without_the_head({"sizes": {"small": {"reads": {"other": {"blocked_1200": put_off}}}}}), [])


class LoadTexts(unittest.TestCase):
    """The load program replaces `@n` and `@i`. A server refuses what is left of a text that declares one of them, and then there is no load."""

    def test_a_text_that_declares_a_replaced_name_is_refused_before_anything_starts(self):
        for sql in ("DECLARE @i int = 0", "DECLARE @k int, @n AS bigint", "DECLARE @name sysname", "SELECT @ids = 1"):
            with self.assertRaises(ValueError, msg=sql):
                costs.Load(None, None, [("measured", 1, "once", sql)])

    def test_the_loads_of_the_measurement_use_them_only_as_numbers(self):
        size = costs.SIZES["small"]
        every = [*costs.light(size), costs.PARALLEL, *costs.incident(size, "server"), *costs.schema_locks(), *costs.compilations(), costs.large_grants(), costs.small_grants(), costs.paced(), costs.endless()]
        self.assertEqual(costs.Load(None, None, every).sessions, every)


class Crowds(unittest.TestCase):
    """Fewer than a list takes would never make the read ask a second time."""
    WORKERS_OF_FOUR_PROCESSORS = 512

    def test_the_largest_size_has_more_than_a_list_takes_and_a_worker_for_each(self):
        size = costs.SIZES["large"]
        for polled in ("database", "server"):
            crowd = {name: count for name, count, *_ in [*costs.light(size), costs.PARALLEL, *costs.incident(size, polled)]}
            # Both the request and its task are in the list.
            self.assertGreater(2 * crowd["measured pages"], costs.MOST_PAGE_WAITS)
            self.assertGreater(sum(crowd.values()), costs.MOST_TASKS)
            self.assertLess(sum(crowd.values()), self.WORKERS_OF_FOUR_PROCESSORS - 100, "somebody would wait for a worker")
            self.assertEqual("measured elsewhere" in crowd, polled == "server")

    def missed(self, read, *found, polled="server", name="large", server="16.0.1"):
        size = costs.SIZES[name]
        answers = [one if "error" in one else {"rows": 1, "found": one} for one in found]
        return costs.missed({"server": server, "polled": polled, "sizes": {name: {"size": size, "reads": {read: {"busy": {"answers": answers}}}}}})

    def test_a_read_that_missed_the_planted_trouble_is_named(self):
        pages, waits = "mssql.page-wait-tasks", {"pages of database 2": 8, "pages of database 5": 40, "unknown pages of database 6": 8}
        self.assertEqual(self.missed(pages, {}, waits), [], "one run that found all of it is enough")
        self.assertEqual(self.missed(pages, {"pages of database 5": 64}), [], "a list that is cut can leave out a whole database")
        self.assertEqual(self.missed(pages, {"pages of database 5": 30}), [f"{pages} at large: 30 page waits where at least 40 are planted"])
        two = {"pages of database 2": 8, "pages of database 5": 16}
        self.assertEqual(self.missed(pages, two, name="medium"),
                         [f"{pages} at medium: 24 page waits where at least 16 are planted, 2 databases where at least 3 are planted"])
        self.assertEqual(self.missed(pages, two, name="medium", polled="database"), [])
        self.assertEqual(self.missed("mssql.focused-request-memory", {"waiting": 0}),
                         ["mssql.focused-request-memory at large: 1 rows where at least 1 are planted, 0 waiting where at least 1 are planted"])

    def test_a_read_that_never_answered_missed_it_too_and_one_that_was_not_measured_did_not(self):
        read = "mssql.current-request-work"
        self.assertEqual(self.missed(read, {"plans": 1}), [])
        self.assertEqual(self.missed(read, {"not_asked": "no request runs now"}), [f"{read} at large: 0 plans where at least 1 are planted"])
        self.assertEqual(costs.missed({"server": "16.0.1", "polled": "server", "sizes": {"large": {"size": costs.SIZES["large"], "reads": {}}}}), [])

    def test_a_read_that_its_own_check_put_off_each_time_is_judged_by_what_it_found_before(self):
        put_off = {"error": {"pressure": {"metric": "runnable_tasks", "value": 6}}}
        of = lambda **stages: costs.missed({"server": "16.0.1", "polled": "server", "sizes": {"small": {"size": costs.SIZES["small"], "reads": {costs.NAMING: {
            name: {"answers": answers} for name, answers in stages.items()}}}}})
        found, nothing = {"rows": costs.NAMED}, {"rows": 0}
        self.assertEqual(of(quiet=[found], beside=[found, put_off], busy=[put_off, put_off]), [])
        missed = [f"{costs.NAMING} at small: 0 rows where at least {costs.NAMED} are planted"]
        self.assertEqual(of(quiet=[nothing], beside=[nothing], busy=[put_off]), missed)
        self.assertEqual(of(quiet=[found], busy=[put_off, nothing]), missed, "it answered there and found nothing")

    def test_a_release_that_has_nothing_to_ask_missed_nothing_and_one_other_reason_is_enough_to_look(self):
        read, wanted = "mssql.page-wait-targets", "mssql.page-wait-targets at large: 0 page waits where at least 1 are planted"
        unsupported = {"error": {"code": "unsupported", "message": "not on this release"}}
        refused = {"error": {"code": "permission_denied", "message": "no right"}}
        self.assertEqual(self.missed(read, unsupported, unsupported), [])
        self.assertEqual(self.missed(read, unsupported, refused), [wanted])
        self.assertFalse(costs.isnt_there({"busy": {"answers": [{"not_asked": "no request waits"}]}}), "nobody asked it")

    def test_only_a_whole_read_is_sent_again_past_its_check(self):
        sent = lambda *texts: [{"event": "rpc_completed", "text": text} for text in texts]
        cut = {"error": {"detail": {"collection-stopped": "pressure"}, "pressure": {"metric": "runnable_tasks", "value": 6}}}
        stages = costs.Stages(None, None, None)
        stages.found = {read: {"quiet": {"answers": [{"rows": 1}, {"rows": 1}]}, "beside": {"answers": [{"rows": 1}, cut]},
                               "busy": {"answers": [cut, cut]}} for read in ("list", "point")}
        stages.found["point"]["beside"] = {"answers": [cut, cut]}
        stages.found["never"] = {name: {"answers": [cut, cut]} for name in ("quiet", "beside", "busy")}
        for name, whole in (("quiet", "calm"), ("beside", "beside")):
            stages.remember(name, {(read, round): sent(f"{whole} {round}", "the rest") if round == 0 else sent(f"{whole} {round}")
                                   for read in stages.found for round in (0, 1)})
        # The last whole read counts, also if it's from the stage before.
        self.assertEqual(stages.sent, {"list": ["beside 0", "the rest"], "point": ["calm 1"]})
        with redirect_stdout(io.StringIO()) as said:
            self.assertEqual(stages.refused("busy"), {"list": True, "point": True})
        self.assertIn("never: no read was whole before", said.getvalue())

    def test_a_running_plan_counts_its_rows_by_itself_since_sql_server_2019(self):
        read, tasks = "mssql.current-execution-profile", {"tasks": 4}
        self.assertEqual(self.missed(read, tasks, server="14.0.3500.1"), [])
        self.assertEqual(len(self.missed(read, tasks, server="15.0.4400.1")), 1)

    def test_the_parallel_request_runs_before_others_ask_for_all_of_the_query_memory(self):
        size, order = costs.SIZES["small"], []
        load = lambda _server, _program, sessions: MagicMock(__enter__=lambda _: order.append([name for name, *_ in sessions]))
        server = MagicMock()
        server.wait_for = lambda *wanted: costs.Server.wait_for(server, *wanted)
        # The request doesn't run yet when the server is asked for the first time.
        server.sql.side_effect = lambda text, check: order.append(text) or (None if order.count(text) == 1 else "")
        with patch.object(costs, "Load", load), patch.object(costs.read_cost.time, "sleep"), costs.crowded(server, "program", size, "server"):
            order.append("measured")
        first, *waited, then, measured = order
        self.assertIn("measured parallel", first)
        self.assertIn("measured grant", then)
        self.assertEqual((waited, measured), ([costs.RUNS_IN_PARALLEL] * 2, "measured"))

    def test_a_refused_login_reads_which_right_is_missing(self):
        refused = {"code": "permission_denied", "message": "GRANT VIEW SERVER STATE", "detail": {"collection-stopped": "source-unavailable"}}
        self.assertEqual(costs.why_not({"error": refused}), "GRANT VIEW SERVER STATE")
        self.assertEqual(costs.why_not({"error": {**refused, "code": "query_failed"}}), "source-unavailable")

    def test_the_native_test_learns_which_poll_comes_before_each_question(self):
        server, sent = MagicMock(port=1, password="p", others="o", release=14), []
        run = lambda *_, env, **__: sent.append(json.loads(env["CULPRIT_INVESTIGATION_COST"])) or SimpleNamespace(returncode=0, stdout="", stderr="")
        with patch.object(costs, "targets"), patch.object(costs, "window"), patch.object(costs.subprocess, "run", run):
            costs.targets.return_value, costs.window.return_value = {}, []
            for polled in ("database", "server"):
                costs.send(server, "harness", {}, 1, polled=polled)
        self.assertEqual([(settings["polled"], settings["release"]) for settings in sent], [("database", 14), ("server", 14)])


class Memory(unittest.TestCase):
    def test_each_size_has_its_own_and_an_argument_replaces_it(self):
        memory = lambda *options: [size["memory_gb"] for size in costs.with_memory(["small", "medium", "large"], *options).values()]
        self.assertEqual(memory(None, None), [4, 4, 12])
        self.assertEqual(memory(8, None), [8, 8, 8])
        self.assertEqual(memory(None, "existing"), [None] * 3, "nobody knows how much a container has that somebody else started")
