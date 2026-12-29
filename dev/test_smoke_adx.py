"""Exercise the native Kusto harness without Docker, Cargo or an Azure account."""
from contextlib import contextmanager, redirect_stdout
import importlib.util
from io import StringIO
from pathlib import Path
import subprocess
from threading import Barrier, Lock
from unittest import TestCase
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("smoke_adx", Path(__file__).with_name("smoke-adx.py"))
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)


class KustoFixture(TestCase):
    def setUp(self):
        self.enterContext(patch.object(smoke.platform, "system", return_value="Linux"))
        self.machine = self.enterContext(patch.object(smoke.platform, "machine", return_value="x86_64"))
        self.compile = self.enterContext(patch.object(smoke, "test_binary", return_value="compiled"))
        self.execute = self.enterContext(patch.object(smoke, "run_test"))
        self.enterContext(patch.object(smoke, "wait_for_engine"))
        self.containers = []
        self.created = 0
        self.enterContext(patch.object(smoke, "command", side_effect=self.docker))
        self.enterContext(patch.object(smoke, "remove", side_effect=self.containers.remove))

    def docker(self, args, **kwargs):
        self.assertEqual(args[0], "docker")
        if args[1] == "run":
            self.assertEqual(args[args.index("--cpus") + 1], str(smoke.CPUS))
            self.assertEqual(self.containers, [])
            self.created += 1
            output = f"owned-{self.created}"
            self.containers.append(output)
        else:
            self.assertIn(args[1], ("port", "logs"))
            self.assertEqual(self.containers, [args[2]])
            output = "127.0.0.1:12345"
        return subprocess.CompletedProcess(args, 0, stdout=output)

    def test_build_once_and_isolate_every_scenario(self):
        smoke.main()
        self.compile.assert_called_once()
        self.assertEqual(self.created, len(smoke.TESTS))
        self.assertGreater(self.created, 1)
        self.assertEqual(len(smoke.TESTS), len(set(smoke.TESTS)))
        self.assertEqual([(call.args[0], call.args[1]) for call in self.execute.call_args_list],
                         [("compiled", test) for test in smoke.TESTS])
        # A test never asks more at once than its emulator has processors for.
        self.assertEqual({call.args[2]["CULPRIT_TEST_KUSTO_CPUS"] for call in self.execute.call_args_list}, {str(smoke.CPUS)})
        self.assertEqual(self.containers, [])

    def test_parallel_scenarios_share_the_build_but_never_a_live_emulator(self):
        lock = Lock()
        first_pair = Barrier(2)
        ports = []
        active = set()

        @contextmanager
        def isolated():
            with lock:
                port = len(ports) + 1
                ports.append(port)
                active.add(port)
                self.assertLessEqual(len(active), 2)
            try:
                if port <= 2:
                    first_pair.wait(timeout=5)
                yield port
            finally:
                with lock:
                    active.remove(port)

        with patch.object(smoke, "fixture", isolated):
            smoke.main(parallel=True)
        self.compile.assert_called_once()
        self.assertCountEqual([call.args[1] for call in self.execute.call_args_list], smoke.TESTS)
        self.assertCountEqual([call.args[2]["CULPRIT_TEST_KUSTO_PORT"] for call in self.execute.call_args_list],
                              [str(port) for port in ports])
        self.assertFalse(active)

    def test_timeout_shows_progress_removes_current_container_and_stops(self):
        self.execute.side_effect = subprocess.TimeoutExpired("synthetic", 1, output=b"delivery window 1")
        with redirect_stdout(StringIO()) as log, self.assertRaises(subprocess.TimeoutExpired):
            smoke.main()
        self.execute.assert_called_once()
        self.assertIn("delivery window 1", log.getvalue())
        self.assertEqual(self.containers, [])

    def test_unsupported_host_refused_before_build_or_container(self):
        self.machine.return_value = "arm64"
        with self.assertRaisesRegex(RuntimeError, "x86 Linux"):
            smoke.main()
        self.compile.assert_not_called()
        self.assertEqual(self.created, 0)
        self.assertEqual(self.containers, [])
