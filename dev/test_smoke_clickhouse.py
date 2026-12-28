"""Exercise the ClickHouse harness without a server or a compiler."""
from contextlib import contextmanager, redirect_stdout
import importlib.util
from io import StringIO
from pathlib import Path
from threading import Barrier
from unittest import TestCase
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("smoke_clickhouse", Path(__file__).with_name("smoke-clickhouse.py"))
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)


class ClickHouseFixture(TestCase):
    def setUp(self):
        self.enterContext(redirect_stdout(StringIO()))
        self.compile = self.enterContext(patch.object(smoke, "test_binary", return_value="compiled"))
        self.execute = self.enterContext(patch.object(smoke, "run_test"))
        self.enterContext(patch.object(smoke, "fixture", self.server))
        self.ports = {"clickhouse": "01", "clickhouse-evidence": "02", "clickhouse-views": "03"}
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
        self.assertEqual(self.cases_on("clickhouse"), [*smoke.EVIDENCE_TESTS, *smoke.VIEW_TESTS])

    def test_each_schema_has_one_owner_and_all_cases_use_the_same_binary(self):
        self.ready = Barrier(2)
        smoke.main(parallel=True)
        self.compile.assert_called_once()
        self.assertCountEqual(self.closed, ["clickhouse-evidence", "clickhouse-views"])
        self.assertEqual(self.cases_on("clickhouse-evidence"), list(smoke.EVIDENCE_TESTS))
        self.assertEqual(self.cases_on("clickhouse-views"), list(smoke.VIEW_TESTS))
        self.assertEqual(len(set(smoke.EVIDENCE_TESTS + smoke.VIEW_TESTS)), self.execute.call_count)

    def cases_on(self, name):
        tests = []
        for call in self.execute.call_args_list:
            binary, test, env = call.args
            self.assertEqual(binary, "compiled")
            if env["CULPRIT_TEST_CLICKHOUSE_PORT"] == self.ports[name]:
                tests.append(test)
        return tests

    def test_error_reaches_the_caller_after_both_servers_close(self):
        self.ready = Barrier(2)
        self.execute.side_effect = RuntimeError("failed query")
        with self.assertRaisesRegex(RuntimeError, "failed query"):
            smoke.main(parallel=True)
        self.assertCountEqual(self.closed, ["clickhouse-evidence", "clickhouse-views"])
        self.assertEqual(self.execute.call_count, 2)
