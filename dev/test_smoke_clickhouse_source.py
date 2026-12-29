"""Exercise the checks of ClickHouse's reads without a server."""
import importlib.util
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("smoke-clickhouse-source.py")
spec = importlib.util.spec_from_file_location("smoke_clickhouse_source", SCRIPT)
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)


class ListOfRunningRequests(smoke.Server):
    """Shows so many other requests, one number for each time that it's asked. The last one stays."""

    def __init__(self, *running):
        super().__init__("container", "0")
        self.running, self.asked = list(running), []

    def reply(self, statement, **settings):
        self.asked.append(statement)
        if statement.startswith("SELECT count()"):
            return True, str(self.running.pop(0) if len(self.running) > 1 else self.running[0])
        return True, '{"query_id":"first-slot-request"}' if "FORMAT JSONEachRow" in statement else ""


class LogsOfAnsweredRequests(TestCase):
    def setUp(self):
        self.now = 0
        clock = self.enterContext(patch.object(smoke, "time"))
        clock.monotonic.side_effect = lambda: self.now
        clock.sleep.side_effect = self.wait

    def wait(self, seconds):
        self.now += seconds

    def test_logs_are_written_only_after_every_answered_request_has_logged_its_end(self):
        server = ListOfRunningRequests(2, 1, 0)
        server.write_logs()
        self.assertEqual(["FLUSH" in statement for statement in server.asked], [False, False, False, True])

    def test_a_request_that_never_ends_is_named_and_no_log_is_written(self):
        server = ListOfRunningRequests(1)
        with self.assertRaisesRegex(AssertionError, "first-slot-request"):
            server.write_logs()
        self.assertFalse([statement for statement in server.asked if "FLUSH" in statement])

    def test_no_check_writes_the_logs_without_waiting(self):
        self.assertEqual(SCRIPT.read_text().count("SYSTEM FLUSH LOGS"), 1)
