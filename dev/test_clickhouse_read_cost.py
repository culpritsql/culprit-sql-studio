"""What the reads of ClickHouse cost: how the script reads the server's own numbers, and what it put there before. Without a database or Docker."""

import json
import re
import subprocess
import threading
import unittest
from unittest.mock import MagicMock, patch

import clickhouse_read_cost as clickhouse
import read_cost

EVERY_READ = [*clickhouse.READS, *clickhouse.QUESTIONS]
ENDED = {"query": "/* culprit */ SELECT 1", "ms": 3, "cpu_us": 1500, "rows_read": 10, "bytes_read": 2048, "disk_bytes": 0, "memory": 4096, "answer_bytes": 1024, "code": 0, "write_locks": 0}


def setUpModule():
    """A method that a test forgot to replace must not reach a real Docker or a real server."""
    for place, name in ((subprocess, "run"), (subprocess, "Popen"), (clickhouse, "HTTPConnection")):
        real = patch.object(place, name, side_effect=AssertionError("a test wanted to start a program or to reach a server"))
        real.start()
        unittest.addModuleCleanup(real.stop)


def server(size="small"):
    one = clickhouse.Server(clickhouse.IMAGE, clickhouse.SIZES[size])
    one.port, one.filled_until = 8123, float("inf")
    return one


class TheServersOwnNumbers(unittest.TestCase):
    def test_a_read_costs_what_all_its_statements_used(self):
        refused = ENDED | {"query": "SELECT many\nFROM nowhere", "ms": 9, "cpu_us": 2600, "memory": 1 << 20, "code": 158, "write_locks": 2}
        found = clickhouse.from_statements([ENDED, refused], {"failures": clickhouse.words_of("SELECT many FROM nowhere")})
        self.assertEqual(found, {"statements": 2, "duration_ms": 12, "slowest_ms": 9, "cpu_ms": 4, "rows_read": 20, "kb_read": 4, "disk_kb": 0, "memory_kb": 1024, "answer_kb": 2,
                                 "refused": 1, "write_locks": 2, "dearest": [["failures", 9, 10, 1024, 158], ["SELECT 1", 3, 10, 4, 0]]})

    def test_the_names_come_from_the_files_of_the_product(self):
        known = clickhouse.words_of_files()
        for name in known:
            text = (clickhouse.KNOWLEDGE / f"sql/{name}.sql").read_text()
            as_logged = re.sub(r"\{\w+:([^}]+)\}", r"_CAST('2027-01-01 00:00:00', '\1')", text.replace("/* culprit */", ""))
            self.assertEqual(clickhouse.named(as_logged, known), name)

    def test_the_numbers_of_a_run_wait_until_all_its_statements_have_ended(self):
        one = server()
        with patch.object(one, "rows", side_effect=[[{}], [{}], []]), patch.object(clickhouse.time, "sleep") as pause:
            one.settle()
        self.assertEqual(pause.call_count, 2)
        with patch.object(one, "rows", return_value=[{"query_id": "culprit-7"}]), patch.object(clickhouse.time, "sleep"), \
                patch.object(clickhouse.time, "monotonic", side_effect=[0, 16]), self.assertRaisesRegex(RuntimeError, "culprit-7"):
            one.settle()

    def test_a_script_that_counts_its_own_work_stops(self):
        one = server()
        with patch.object(one, "start_counting"), patch.object(one, "statements", return_value=[ENDED]), patch.object(clickhouse.time, "sleep"), \
                self.assertRaisesRegex(RuntimeError, "its own work"):
            one.nobody_costs_nothing()

    def test_no_read_is_measured_once_the_copied_logs_have_ended(self):
        one = server()
        one.filled_until = clickhouse.time.time() + 30
        with patch.object(one, "settle"), patch.object(one, "ask") as asked, self.assertRaisesRegex(RuntimeError, "copied logs end"):
            one.start_counting()
        asked.assert_not_called()

    def test_only_a_cold_read_finds_the_caches_empty(self):
        one, sent = server(), []
        with patch.object(one, "settle"), patch.object(one, "ask", side_effect=sent.append):
            one.start_counting()
            self.assertFalse(any("CACHE" in text for text in sent))
            one.forgets = True
            one.start_counting()
        self.assertTrue(any("DROP MARK CACHE" in text for text in sent))
        self.assertIn("now64", sent[-1], "what empties the caches is no work of the read")


class TheServersContainer(unittest.TestCase):
    def test_no_secret_is_an_argument_and_none_is_printed(self):
        one = server()
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")) as docker:
            one.start()
        self.assertFalse(any(secret in " ".join(docker.call_args.args[0]) for secret in one.secrets))
        with patch.object(one, "reply", return_value=(False, f"no such user {one.reader_password}")), self.assertRaises(RuntimeError) as failed:
            one.ask(f"CREATE USER reader IDENTIFIED BY '{one.reader_password}'")
        self.assertNotIn(one.reader_password, str(failed.exception))

    def test_the_login_gets_exactly_what_the_guide_gives_it(self):
        one, sent = server(), []
        with patch.object(one, "ask", side_effect=lambda text, **_: sent.append(text)):
            one.prepare()
        rights = [text for text in sent if text.startswith("GRANT") and clickhouse.READER in text]
        self.assertIn(f"GRANT SHOW TABLES, SHOW COLUMNS ON {clickhouse.DATABASE}.* TO {clickhouse.READER}", rights)
        self.assertGreater(len(rights), 10)
        self.assertFalse(any("analytics" in text for text in sent))
        with patch.object(read_cost, "guide_sql", return_value=["GRANT SELECT ON shop.* TO culprit_reader;"]), self.assertRaisesRegex(RuntimeError, "another database"):
            one.prepare()

    def test_a_statement_ends_at_its_semicolon_and_a_comment_is_none(self):
        self.assertEqual(clickhouse.statements_of("-- why; how\nGRANT a\n  ON b;\n\nGRANT c;\n"), ["GRANT a\n  ON b", "GRANT c"])

    def test_the_others_are_ended_also_when_they_never_all_came(self):
        one, sent, connections = server(), [], [MagicMock(), MagicMock()]
        with patch.object(clickhouse, "HTTPConnection", side_effect=connections), patch.object(one, "wait_for", side_effect=TimeoutError("2 requests")), \
                patch.object(one, "ask", side_effect=sent.append), self.assertRaises(TimeoutError), clickhouse.computes(one, 2):
            self.fail("nobody is there")
        self.assertRegex(sent[0], r"^KILL QUERY WHERE user = 'worker' .* SYNC$")
        for connection in connections:
            connection.close.assert_called_once()

    def test_steady_work_that_fails_ends_the_run(self):
        one, asked = server(), threading.Event()
        with patch.object(one, "ask", side_effect=lambda *_, **more: asked.set() or (_ for _ in ()).throw(RuntimeError("no memory"))), \
                self.assertRaisesRegex(RuntimeError, "no memory"), clickhouse.SteadyWork(one, 1):
            asked.wait(5)


class WhatTheScriptPutThere(unittest.TestCase):
    def test_each_read_has_to_show_something_at_every_size_and_stage(self):
        for name, size in clickhouse.SIZES.items():
            for stage in ("cold", "quiet", "beside", *clickhouse.TROUBLE):
                read_cost.expect_something(clickhouse.asked_at(name, EVERY_READ), clickhouse.planted(size, stage))
        self.assertEqual(clickhouse.asked_at("large", EVERY_READ), list(clickhouse.READS))
        self.assertEqual(clickhouse.asked_at("small", EVERY_READ), EVERY_READ)

    def test_every_source_belongs_to_the_product(self):
        declared = "".join(path.read_text() for path in clickhouse.KNOWLEDGE.glob("*.rs"))
        places = {one.source for size in clickhouse.SIZES.values() for reads in clickhouse.planted(size, "quiet").values() for one in reads}
        self.assertEqual({place for place in places if f'"{place}"' not in declared}, {"clickhouse-current-request-work"})

    def test_only_a_server_that_logs_its_plans_has_to_show_a_pair(self):
        least = lambda stage, **more: clickhouse.planted(clickhouse.SIZES["small"] | more, stage)[clickhouse.RECORDED][-1].least
        self.assertEqual([least(clickhouse.PARTS_CASE), least(clickhouse.PLANS_CASE), least(clickhouse.PLANS_CASE, plans=False)], [0, 1, 0])

    def test_copies_come_one_after_the_other_until_the_end(self):
        one, sent = server(), []
        with patch.object(one, "ask", return_value="event_time\nquery_id"), patch.object(one, "many", side_effect=lambda texts, **_: sent.extend(texts)):
            one.copy("query_log", "SELECT 1", {"query_id": "'a'"}, 500, 1000, 1500)
            with self.assertRaisesRegex(RuntimeError, "query_log has no user"):
                one.copy("query_log", "SELECT 1", {"user": "'a'"}, 1, 0, 1)
        self.assertEqual([text.split("numbers(")[1].split(")")[0] for text in sent], ["0, 100000", "100000, 100000", "200000, 50000"])
        self.assertIn("toInt64(1000000000 + number * 2000)", sent[0])
        self.assertIn("REPLACE(toDateTime(at) AS event_time, 'a' AS query_id)", sent[0])

    def test_the_large_log_is_almost_as_large_as_culprit_lets_it_be_read(self):
        limit = re.search(r"\breach: Reach::log\(([0-9_]+)\)", (clickhouse.KNOWLEDGE / "sending_stops.rs").read_text())
        one, sent = server("large"), []
        with patch.object(one, "number", return_value=2400), patch.multiple(one, ask=lambda _: None, forget=lambda: None), patch.object(one, "many", side_effect=lambda texts, **_: sent.extend(texts)):
            clickhouse.fill_a_week(one)
        copied = sum(int(re.search(r"numbers\(\d+, (\d+)\)", text)[1]) for text in sent)
        # The other statements go on while the reads are measured, and they add to the log too.
        rows = copied + 2 * clickhouse.SIZES["large"]["rate"] * 2400
        self.assertEqual(rows, 29_000_000)
        self.assertTrue(0.9 * int(limit[1]) < rows < int(limit[1]))


class Stages(unittest.TestCase):
    def stages(self, size, reads, used, harness="harness"):
        one, seen, kept = server(size), [], {}

        def send(_, __, connection, some, rounds, *___):
            seen.append((some, connection["case_polls"], connection["incident"]))
            return {read: [{"rows": 1, "elapsed_ms": 1, "used": dict(used)}] for read in some} if harness else {}

        beside = MagicMock()
        with patch.object(read_cost, "send", side_effect=send), patch.multiple(clickhouse, Sessions=beside, SteadyWork=beside, Trouble=beside, fill_a_week=beside, too_many_parts=beside), \
                patch.object(clickhouse, "a_slower_plan", return_value=True), patch.multiple(one, wait_until_up=beside, work=lambda: [1, 1], processor_seconds=lambda: 0), \
                patch.object(clickhouse.time, "sleep"), patch("builtins.print"):
            clickhouse.measure(one, harness, reads, 1, lambda found: kept.update(found))
        return kept, seen

    def test_the_incidents_ask_their_questions_by_themselves(self):
        kept, seen = self.stages("small", EVERY_READ, {"statements": 2})
        self.assertEqual(set(kept[clickhouse.OPERATIONAL]), {"cold", "quiet", "beside", "trouble", "trouble_beside"})
        self.assertEqual(set(kept[clickhouse.ACTIVITY]), {"cold", "quiet", "beside"})
        self.assertEqual(seen[-3:], [([clickhouse.RECORDED], 4, "PartsLimit"), ([clickhouse.RECORDED], 4, "DistributedQueryRegression"), ([clickhouse.RUNNING], 4, None)])
        self.assertTrue(all(polls == 0 for _, polls, _ in seen[:-3]), "a schedule sends the others")

    def test_a_poll_is_not_asked_for_more_rows_than_it_has_room_for(self):
        for read in ("query_families", "failures", "replicas"):
            self.assertIn(f"max_rows: {clickhouse.ROOM},", (clickhouse.KNOWLEDGE / f"{read}.rs").read_text())
        most = max(one.least for size in clickhouse.SIZES.values() for one in clickhouse.planted(size, "quiet")[clickhouse.OPERATIONAL])
        self.assertEqual(most, clickhouse.ROOM)

    def test_only_the_large_server_has_a_week_in_its_log(self):
        kept, _ = self.stages("large", list(clickhouse.READS), {"statements": 2})
        self.assertIn("week", kept[clickhouse.OPERATIONAL])
        self.assertNotIn("week", kept[clickhouse.NODE])

    def test_a_run_without_a_counted_statement_has_no_numbers(self):
        for used, reason in (({"statements": 2}, None), ({"statements": 0}, "the server's log has no statement of a read, so nothing says what it cost")):
            kept, _ = self.stages("small", [clickhouse.ACTIVITY], used)
            self.assertEqual(read_cost.why_not(kept[clickhouse.ACTIVITY]["quiet"][0]), reason)

    def test_a_rehearsal_goes_through_every_stage_without_a_read(self):
        kept, seen = self.stages("small", EVERY_READ, {}, harness=None)
        self.assertEqual((kept, len(seen)), ({}, 8))

    def test_all_stages_count_and_nobody_says_that_there_was_no_lock(self):
        run = lambda ms: {"rows": 1, "elapsed_ms": 9, "used": {"slowest_ms": ms, "write_locks": 0, "dearest": [["timeline", ms, 1, 1, 0]]}}
        cost = clickhouse.worst({"cold": [run(7)], "quiet": [run(3)], "trouble": [run(5)]})
        self.assertEqual(cost, {"slowest_ms": 7, "write_locks": 0, "rows": 1, "elapsed_ms": 9, "answered": True})
        self.assertIsNone(clickhouse.worst({}))
        self.assertIn("the slowest timeline with 5 ms", clickhouse.told("quiet", "a", [run(3), run(5)]))
        json.dumps(cost)
