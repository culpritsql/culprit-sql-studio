"""SQL Server readiness, container ownership and the recorded numbers, without a database or Docker."""

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import measure_investigations as costs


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

    def test_a_server_whose_clock_runs_too_fast_starts_again_before_anything_is_measured(self):
        self.sql.side_effect = ["", "clock speed 2.284\n", "", "clock speed 2.281\n", None, "", "clock speed 1.001\n", ""]
        with redirect_stdout(io.StringIO()), costs.Server(None, costs.IMAGE) as server:
            restarts = [call.args[0] for call in self.docker.call_args_list if call.args[0][1] == "restart"]
            self.assertEqual(restarts, [["docker", "restart", server.name]])

    def test_timeout_removes_only_the_container_started_by_the_measurement(self):
        self.sql.return_value = None
        for attached in ("existing", None):
            database = costs.Server(attached, costs.IMAGE)
            deadline = costs.STARTUP_TIMEOUT_SECONDS + 1
            with patch.object(costs.time, "monotonic", side_effect=[0, deadline]), self.assertRaises(TimeoutError):
                with database:
                    self.fail("entered a server that never became ready")
            self.assertEqual(self.removed(), [] if attached else [database.name])

    def test_a_successful_measurement_leaves_an_existing_container_running(self):
        self.sql.return_value = ""
        with costs.Server("existing", costs.IMAGE):
            self.assertEqual(self.removed(), [])
        self.assertEqual(self.removed(), [])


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


class RecordedNumbers(unittest.TestCase):
    """A run measures some reads. The numbers of the others come from another day, and often from another machine."""

    STATEMENTS = {"asked": "a1", "left_out": "b1", "never": "c1"}
    BEFORE = {"server": "16.0.1", "measured_on": "2026-12-27", "emulated_cpu": True}
    NOW = {"server": "16.0.2", "measured_on": "2026-12-31", "emulated_cpu": False}

    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.file = self.enterContext(patch.object(costs, "RECORD", Path(folder) / "measured_cost.json"))
        self.enterContext(patch.object(costs, "worst", side_effect=lambda stages: {"cpu_ms": stages["quiet"]}))
        busy = {"server_cpu_percent": 85, "first_cpu_ms": 9, "cpu_ms": 5}
        self.old = {"cpu_ms": 1} | self.BEFORE
        self.file.write_text(json.dumps({"reads": {
            "asked": {"statements": "a1", "sizes": {"small": self.old, "large": self.old}, "at_high_cpu": [busy | self.BEFORE]},
            "left_out": {"statements": "b1", "sizes": {"small": self.old}, "at_high_cpu": [busy | self.BEFORE]},
            "never": {"not_measured": "only on Azure"}}}))

    def reads(self):
        return json.loads(self.file.read_text())["reads"]

    def record(self, read, stages, **now):
        costs.record(self.NOW | {"statements": self.STATEMENTS | now, "sizes": {"small": {"reads": {read: stages}}}})

    def test_recording_one_read_leaves_the_origin_of_all_other_numbers(self):
        before = self.reads()
        self.record("asked", {"quiet": 2})
        after = self.reads()
        self.assertEqual(after["asked"]["sizes"], {"small": {"cpu_ms": 2} | self.NOW, "large": self.old})
        self.assertEqual(after["asked"]["at_high_cpu"], before["asked"]["at_high_cpu"])
        self.assertEqual({read: after[read] for read in ("left_out", "never")}, {read: before[read] for read in ("left_out", "never")})

    def test_the_cost_on_a_busy_server_has_an_origin_of_its_own(self):
        run = {"cpu_ms": 7.0}
        busy = {"quiet": 2, **{state: {} for state in ("cpu_60", "cpu_85", "cpu_100")}}
        with patch.object(costs, "told", return_value={"cpu_percent": 90, "first": run, "worst": run}):
            self.record("never", busy)
        measured = self.reads()["never"]
        self.assertNotIn("not_measured", measured)
        self.assertEqual(measured["statements"], "c1")
        self.assertEqual(measured["at_high_cpu"], [{"server_cpu_percent": 90, "first_cpu_ms": 7, "cpu_ms": 7} | self.NOW] * 3)

    def test_numbers_of_other_statements_are_dropped(self):
        self.record("asked", {"quiet": 2}, asked="a2")
        self.assertEqual(self.reads()["asked"], {"statements": "a2", "sizes": {"small": {"cpu_ms": 2} | self.NOW}})
