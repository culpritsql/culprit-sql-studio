"""Exercise the ClickHouse harness without a server or a compiler."""
from contextlib import contextmanager, redirect_stdout
import importlib.util
from io import StringIO
from pathlib import Path
from threading import Barrier, Event
from unittest import TestCase
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("smoke_clickhouse", Path(__file__).with_name("smoke-clickhouse.py"))
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)


SERVERS = ["clickhouse-one", "clickhouse-two", "clickhouse-three"]


class ClickHouseFixture(TestCase):
    def setUp(self):
        self.enterContext(redirect_stdout(StringIO()))
        self.compile = self.enterContext(patch.object(smoke, "test_binary", return_value="compiled"))
        self.execute = self.enterContext(patch.object(smoke, "run_test"))
        self.enterContext(patch.object(smoke, "fixture", self.server))
        self.ports = {name: str(port) for port, name in enumerate(["clickhouse", *SERVERS])}
        self.closed = []
        self.ready = None

    @contextmanager
    def server(self, name):
        try:
            if self.ready:
                self.ready.wait(timeout=5)
            yield {"CULPRIT_TEST_CLICKHOUSE_PORT": self.ports[name]}
        finally:
            self.closed.append(name)

    def test_local_default_shares_one_server(self):
        smoke.main()
        self.compile.assert_called_once()
        self.assertEqual(self.closed, ["clickhouse"])
        self.assertEqual(self.cases_on("clickhouse"), list(smoke.TESTS))

    def test_each_schema_has_one_owner_and_all_cases_use_the_same_binary(self):
        self.ready = Barrier(len(SERVERS))
        smoke.main(parallel=True)
        self.compile.assert_called_once()
        self.assertCountEqual(self.closed, SERVERS)
        self.assertCountEqual([case for server in SERVERS for case in self.cases_on(server)], smoke.TESTS)
        self.assertEqual(len(set(smoke.TESTS)), self.execute.call_count)

    def test_a_server_that_is_done_takes_the_next_test_that_waits(self):
        self.ready = Barrier(len(SERVERS))
        others_ran = Event()
        last = smoke.TESTS[-1]

        def run(_binary, test, _environment):
            if test == smoke.TESTS[0]:
                self.assertTrue(others_ran.wait(timeout=5))
            elif test == last:
                others_ran.set()
        self.execute.side_effect = run
        smoke.main(parallel=True)
        ran = [self.cases_on(server) for server in SERVERS]
        self.assertIn([smoke.TESTS[0]], ran)
        self.assertCountEqual([case for cases in ran for case in cases], smoke.TESTS)

    def cases_on(self, name):
        tests = []
        for call in self.execute.call_args_list:
            binary, test, env = call.args
            self.assertEqual(binary, "compiled")
            if env["CULPRIT_TEST_CLICKHOUSE_PORT"] == self.ports[name]:
                tests.append(test)
        return tests

    def test_error_reaches_the_caller_after_all_servers_close(self):
        self.ready = Barrier(len(SERVERS))
        self.execute.side_effect = RuntimeError("failed query")
        with self.assertRaisesRegex(RuntimeError, "failed query"):
            smoke.main(parallel=True)
        self.assertCountEqual(self.closed, SERVERS)
        self.assertEqual(self.execute.call_count, len(SERVERS))
