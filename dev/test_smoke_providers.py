import importlib.util
import io
import json
import os
import re
import selectors
import socket
import subprocess
from pathlib import Path
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch


sys.path.insert(0, str(Path(__file__).parent))
import shared_tests
import telemetry_fixture
from replication_fixtures import OwnedNetwork
spec = importlib.util.spec_from_file_location("smoke_providers", Path(__file__).with_name("smoke-providers.py"))
smoke = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = smoke
spec.loader.exec_module(smoke)
# No test may compile Rust. Whoever calls main() gets these programs, which nobody starts.
smoke.test_programs = Mock(return_value={})
container_spec = importlib.util.spec_from_file_location("smoke_container", Path(__file__).with_name("smoke-container.py"))
container = importlib.util.module_from_spec(container_spec)
container_spec.loader.exec_module(container)


def tests_of(name):
    """Every test of a plain fixture, whichever of its servers runs it."""
    return [test for tests in smoke.parts(smoke.fixture_named(name)).values() for test in tests]


def compiled(*crates):
    """Stand-ins for the programs of a build. Each path says which one was started."""
    return patch.dict(smoke.PROGRAMS, {(crate, target): Mock(path=f"{crate}/{target}", folder=f"folder of {crate}")
                                       for crate in crates for target in ("lib", "all")}, clear=True)


class ContainerAllocator(unittest.TestCase):
    def test_collector_initializes_jemalloc_on_both_linux_targets(self):
        for arch in ["x86_64", "aarch64"]:
            container.verify_allocator(f"1: calling init: /lib/{arch}-linux-gnu/libjemalloc.so.2\n")

    def test_loader_searches_and_warnings_are_not_successful_initialization(self):
        loaded = "1: calling init: /lib/x86_64-linux-gnu/libjemalloc.so.2\n"
        for diagnostics in ["", "1: trying file=/lib/libjemalloc.so.2",
                            "ERROR: ld.so: object cannot be preloaded\n" + loaded,
                            loaded + "<jemalloc>: Invalid conf pair: bad:true"]:
            with self.subTest(diagnostics=diagnostics), self.assertRaises(ValueError):
                container.verify_allocator(diagnostics)


class ContainerSchema(unittest.TestCase):
    def assets(self):
        return {"routes": [{"table": table, "mapping": f"{table}Mapping", "format": "json",
                            "blob_prefix": f"ready/{table}/", "blob_suffix": ".ndjson"}
                           for table in sorted(container.ANALYTICAL_TABLES)]}

    def test_all_native_tables_and_publication_have_exact_routes_independent_of_order(self):
        assets = self.assets()
        assets["routes"].reverse()
        container.verify_schema(assets)

    def test_an_unchanged_route_count_cannot_hide_missing_publication_or_an_unrelated_stream(self):
        for replacement in ["CulpritObjectsV1", "unrelated-table"]:
            assets = self.assets()
            publication = next(route for route in assets["routes"] if route["table"] == "CulpritPublishedRangesV1")
            publication.update(table=replacement, mapping=f"{replacement}Mapping", blob_prefix=f"ready/{replacement}/")
            with self.assertRaisesRegex(ValueError, "exactly once"):
                container.verify_schema(assets)

    def test_missing_duplicate_or_changed_ready_file_routes_are_rejected(self):
        for change in ["missing", "duplicate", "mapping", "format", "blob_prefix", "blob_suffix"]:
            assets = self.assets()
            if change == "missing":
                assets["routes"].pop()
            elif change == "duplicate":
                assets["routes"].append(assets["routes"][0].copy())
            else:
                assets["routes"][0][change] = "unrelated-route"
            with self.assertRaisesRegex(ValueError, "exactly once"):
                container.verify_schema(assets)


class SshFixtureIsolation(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "uses a Unix executable and agent path")
    def test_explicit_ssh_bypasses_the_user_bin_and_disables_the_agent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake_ssh = root / "ssh"
            fake_ssh.write_text("#!/bin/sh\nexit 99\n")
            fake_ssh.chmod(0o700)
            with patch.dict(os.environ, {"PATH": directory, "SSH_AUTH_SOCK": str(root / "agent.sock")}):
                try:
                    fixture = smoke.SshDatabase()
                except RuntimeError as error:
                    self.skipTest(str(error))
                self.addCleanup(fixture.directory.cleanup)
                fixture.commands.run = Mock()
                fixture.configure_client("2222", "ssh-ed25519 fixture-public-key")
                args = fixture.commands.run.call_args.args[0]
                self.assertNotEqual(Path(args[0]), fake_ssh)
                self.assertTrue(Path(args[0]).is_absolute())
                reply = subprocess.run([*args[:3], "-G", "fixture-bastion"], capture_output=True, text=True,
                                       timeout=15, check=True)
                self.assertIn("identityagent none", reply.stdout.splitlines())
                self.assertIn("identityfile " + str(fixture.files / "client"), reply.stdout.splitlines())


class DevRunnerTimeout(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "uses Unix process replacement")
    def test_deadline_owns_the_fixture_pid(self):
        from test_workspace import launcher

        fixture = "import os, sys; print(os.getpid(), flush=True); sys.stdin.buffer.read()"
        with launcher() as isolated:
            with subprocess.Popen([isolated, sys.executable, "-c", fixture], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as process:
                try:
                    with selectors.DefaultSelector() as ready:
                        ready.register(process.stdout, selectors.EVENT_READ)
                        self.assertTrue(ready.select(timeout=10), "the timed process never entered")
                    fixture_pid = int(process.stdout.readline())
                    self.assertEqual(fixture_pid, process.pid)
                    with self.assertRaises(subprocess.TimeoutExpired):
                        process.wait(timeout=0)
                    process.kill()
                    process.wait(timeout=10)
                    with self.assertRaises(ProcessLookupError):
                        os.kill(fixture_pid, 0)
                finally:
                    if process.poll() is None:
                        process.stdin.close()
                        process.wait(timeout=10)


class NothingStaysBehind(unittest.TestCase):
    def test_whoever_removes_a_container_removes_its_volume_too(self):
        """Docker keeps the data of a server otherwise, until nothing else fits on the disk."""
        kept = []
        for path in subprocess.check_output(["git", "ls-files", "-z", "dev", "deploy", "docs"], cwd=Path(__file__).parents[1],
                                            text=True).split("\0"):
            if not path.endswith((".py", ".sh", ".md")) or Path(path).name.startswith("test_"):
                continue
            for line in (Path(__file__).parents[1] / path).read_text().splitlines():
                removes = re.search(r"""docker rm\b|docker["'], ["']rm\b|docker\(["']rm\b""", line)
                if removes and not re.search(r"--volumes|-v\b|-fv\b", line):
                    kept.append(f"{path}: {line.strip()}")
        self.assertEqual(kept, [])


class DisposableOwnership(unittest.TestCase):
    def database(self, owner=None):
        database = smoke.Database(smoke.FIXTURES[0], files_on_disk=True)
        database.commands = Mock()
        database.commands.run.return_value = (0, (owner or database.owner) + "\n")
        return database

    def test_cancelled_start_removes_only_its_owned_container_and_volumes(self):
        database = self.database()
        with patch.object(database, "start", side_effect=KeyboardInterrupt), redirect_stdout(io.StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                with database:
                    self.fail("a cancelled start must not enter the context")
        removal = database.commands.run.call_args_list[-1].args[0]
        self.assertEqual(removal, ["docker", "rm", "--force", "--volumes", database.name])
        self.assertIn(smoke.OWNER_LABEL, database.commands.run.call_args_list[0].args[0][3])

    def test_cleanup_refuses_a_container_with_another_runs_label(self):
        database = self.database(owner="another-run")
        with self.assertRaisesRegex(RuntimeError, "ownership label"):
            database.close()
        self.assertEqual(database.commands.run.call_count, 1)

    def test_missing_container_needs_no_cleanup(self):
        database = self.database()
        database.commands.run.return_value = (1, "not found")
        database.close()
        self.assertEqual(database.commands.run.call_count, 1)

    def test_restart_refuses_foreign_or_missing_containers_before_mutation(self):
        for result in [(0, "another-owner\n"), (1, "missing")]:
            database = self.database()
            database.commands.run.return_value = result
            with self.assertRaises(RuntimeError):
                database.restart()
            self.assertEqual(database.commands.run.call_count, 1)

    def ask_for_a_restart(self, database, selection=smoke.RESTART_TEST):
        """What a live test gets that asks its runner for a restart, and every command that the runner ran for it."""
        answers = []

        def live_test(*_, **__):
            environment = run_tests.call_args.args[3]
            with socket.create_connection(("127.0.0.1", int(environment["CULPRIT_SMOKE_RESTART"])), timeout=10) as runner:
                answers.append(runner.makefile().read())
            return True

        database.test_environment = Mock(return_value={})
        with patch.object(smoke, "run_tests", side_effect=live_test) as run_tests:
            try:
                database.test("culprit-postgres-provider", selection)
            finally:
                self.commands = [call.args[0] for call in database.commands.run.call_args_list]
        return answers

    def test_a_live_test_gets_its_own_server_restarted_and_the_new_port(self):
        database = self.database()
        port = str(database.fixture.port)
        replies = {"inspect": database.owner, "restart": database.name, "port": "127.0.0.1:50002"}
        database.commands.run.side_effect = lambda args, **_: (0, replies[args[1]] + "\n")
        self.assertEqual(self.ask_for_a_restart(database), ["50002"])
        self.assertEqual(self.commands[1:], [["docker", "restart", database.name], ["docker", "port", database.name, port]])
        self.assertEqual(database.port, "50002", "later tests use it as well")

    def test_a_live_test_can_not_restart_the_server_of_another_run(self):
        database = self.database(owner="another-run")
        with self.assertRaisesRegex(RuntimeError, "ownership label"):
            self.ask_for_a_restart(database)
        self.assertFalse(any("restart" in command for command in self.commands))

    def restart_with(self, code, test):
        """Whoever asks gets what the command prints, and `test` runs meanwhile. Returns every process that began."""
        launched = []
        def launch(*args, start=subprocess.Popen, **kwargs):
            launched.append(start(*args, **kwargs))
            return launched[-1]
        restart = lambda: smoke.Commands([]).run([sys.executable, "-c", code])[1].strip()
        with patch.object(smoke.subprocess, "Popen", launch), smoke.restarts_on_request(restart) as environment:
            with socket.create_connection(("127.0.0.1", int(environment["CULPRIT_SMOKE_RESTART"])), timeout=30) as asked:
                test(asked, launched)
        return launched

    @unittest.skipUnless(os.name == "posix", "the Docker runner uses POSIX process groups")
    def test_a_restart_runs_its_commands_beside_the_test(self):
        answers = []
        self.restart_with("print(50002)", lambda asked, _: answers.append(asked.recv(16)))
        self.assertEqual(answers, [b"50002"])

    @unittest.skipUnless(os.name == "posix", "the Docker runner uses POSIX process groups")
    def test_an_interrupted_test_waits_for_the_command_of_its_restart(self):
        restarts = []
        def interrupted(_, launched):
            deadline = time.monotonic() + 30
            while not launched and time.monotonic() < deadline:
                time.sleep(0.01)
            restarts.extend(launched)
            raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.restart_with("import time; time.sleep(0.5)", interrupted)
        self.assertEqual([process.returncode for process in restarts], [0])

    def test_only_the_test_that_restarts_its_server_can_ask_for_it(self):
        database = self.database()
        with self.assertRaises(KeyError):
            self.ask_for_a_restart(database, "read::native_tests::")
        # And a test that never asks doesn't keep the runner waiting.
        with patch.object(smoke, "run_tests") as run_tests:
            database.test("culprit-postgres-provider", smoke.RESTART_TEST)
        self.assertIn("CULPRIT_SMOKE_RESTART", run_tests.call_args.args[3])

    def test_the_extension_package_is_there_before_the_server_starts_with_its_own_settings(self):
        with_the_package = []
        for part, database, _ in [*smoke.servers(smoke.FIXTURES[0], None),
                                  *smoke.servers(smoke.FIXTURES[0], [("culprit-postgres-provider", "wire::tests::")])]:
            if not database.has_hypopg:
                self.assertIsNone(database.launch_configuration, part)
                continue
            with_the_package.append(part)
            plain = smoke.Database(smoke.FIXTURES[0])
            plain.owner = database.owner
            commands = []
            database.commands = Mock()
            database.commands.run.side_effect = lambda args, **_: commands.append(args) or (0, "")
            database.wait_until_ready = Mock()
            with redirect_stdout(io.StringIO()):
                database.start()
            [created] = [command for command in commands if command[1] == "create"]
            image = created.index(database.fixture.image)
            self.assertEqual(created[created.index("--entrypoint") + 1], "bash")
            _, setup, _, *server = created[image + 1:]
            self.assertRegex(setup, r'apt-get install .* postgresql-19-hypopg; } && exec docker-entrypoint.sh "\$@"$')
            self.assertEqual(server, [*plain.configuration()[1], *database.options])
        self.assertEqual(with_the_package, ["reads", "chosen tests"], "whoever asks for hypothetical indexes")

    def test_readiness_deadline_cannot_wait_forever_after_restart(self):
        database = self.database()
        database.commands.run.side_effect = lambda args, **_: (
            0, f"{database.owner}\trunning\t0\n" if args[1] == "inspect" else "127.0.0.1:55439\n",
        )
        database.sql = Mock(return_value=(1, "starting"))
        with patch.object(smoke.time, "monotonic", side_effect=[0, 1, smoke.STARTUP_BUDGET + 1]), patch.object(smoke.time, "sleep"):
            with self.assertRaisesRegex(TimeoutError, "did not become ready"):
                database.wait_until_ready()
        database.sql.assert_called_once_with("SELECT 1;", database="postgres", check=False, timeout=5)
        self.assertEqual(database.commands.run.call_args_list[-1].args[0], ["docker", "logs", "--tail", "60", database.name])

    def test_exited_or_dead_owned_fixture_stops_before_sql_or_a_readiness_sleep(self):
        for state in ["exited", "dead"]:
            with self.subTest(state=state):
                database = self.database()
                database.commands.run.side_effect = lambda args, **_: (
                    0, f"{database.owner}\t{state}\t1\n" if args[1] == "inspect" else "127.0.0.1:55439\n",
                )
                database.sql = Mock()
                with patch.object(smoke.time, "sleep") as sleep:
                    with self.assertRaisesRegex(RuntimeError, "stopped during startup"):
                        database.wait_until_ready()
                    sleep.assert_not_called()
                database.sql.assert_not_called()
                self.assertEqual(database.commands.run.call_args_list[-1].args[0], ["docker", "logs", "--tail", "60", database.name])

    def test_a_server_that_stopped_ends_its_tests_and_shows_its_log(self):
        for state, passed in [("exited", False), ("running", False), ("exited", True)]:
            with self.subTest(state=state, passed=passed), patch.object(smoke, "run_tests", return_value=passed) as run:
                database = self.database()
                database.port = "55439"
                database.commands.run.side_effect = lambda args, **_: (0, f"{database.owner}\t{state}\t139\n")
                tests = [(smoke.WORKSPACE, "first::"), (smoke.WORKSPACE, "second::")]
                if state == "exited" and not passed:
                    with self.assertRaisesRegex(RuntimeError, r"stopped during the tests \(exited, exit 139\)"):
                        database.verify(tests)
                    self.assertEqual(database.commands.run.call_args_list[-1].args[0], ["docker", "logs", "--tail", "60", database.name])
                else:
                    database.verify(tests)
                self.assertEqual(run.call_count, 1 if state == "exited" and not passed else 2)

    def test_foreign_readiness_owner_stops_without_sql_or_reading_its_logs(self):
        database = self.database()
        database.commands.run.side_effect = lambda args, **_: (
            0, "foreign\trunning\t0\n" if args[1] == "inspect" else "127.0.0.1:55439\n",
        )
        database.sql = Mock()
        with self.assertRaisesRegex(RuntimeError, "exact owned fixture disappeared"):
            database.wait_until_ready()
        database.sql.assert_not_called()
        self.assertFalse(any(call.args[0][1] == "logs" for call in database.commands.run.call_args_list))


class PostgresOutputConsumerAcceptance(unittest.TestCase):
    def database(self):
        database = smoke.PostgresOutputConsumerDatabase(smoke.FIXTURES[0])
        database.test = Mock()
        return database

    def test_exact_native_library_selector_has_a_receipt_directory(self):
        database = self.database()
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"CULPRIT_NATIVE_SAFETY_RECEIPT_DIR": directory}), redirect_stdout(io.StringIO()):
            database.verify()
            database.test.assert_called_once_with(
                "culprit-workspace", smoke.POSTGRES_OUTPUT_CONSUMER_TEST,
                environment={"CULPRIT_NATIVE_SAFETY_RECEIPT_DIR": directory},
            )

    def test_unrelated_or_broad_native_selection_is_refused_before_test_dispatch(self):
        for tests in [[("culprit-postgres-provider", "")], [("culprit-workspace", "checks_synthesis::")],
                      [("culprit-workspace", smoke.POSTGRES_OUTPUT_CONSUMER_TEST + "extra")]]:
            database = self.database()
            with self.assertRaisesRegex(RuntimeError, "explicit native library selector"):
                database.verify(tests)
            database.test.assert_not_called()

    def test_fixture_is_explicit_and_reuses_existing_cluster_marker_without_unrelated_seed(self):
        database = self.database()
        self.assertIn(f"cluster_name=culprit_owned_{database.owner}", database.configuration()[1])
        database.prepare_database = Mock()
        database.sql = Mock()
        database.prepare_hypopg = Mock()
        database.seed()
        database.prepare_database.assert_called_once_with()
        database.sql.assert_not_called()
        database.prepare_hypopg.assert_not_called()

    def test_missing_real_native_matches_cannot_pass(self):
        commands = Mock()
        commands.run.return_value = (0, "test result: ok. 0 passed; 0 failed; 1 filtered out\n")
        with compiled(smoke.WORKSPACE), redirect_stdout(io.StringIO()), \
                self.assertRaisesRegex(RuntimeError, "did not execute any live tests"):
            smoke.run_tests(commands, "culprit-workspace", smoke.POSTGRES_OUTPUT_CONSUMER_TEST, {}, engine="postgres")
        self.assertEqual(commands.run.call_args.args[0][0], "culprit-workspace/lib")


class Receipts(unittest.TestCase):
    """What the tests of a server write down."""
    VARIABLE = "CULPRIT_NATIVE_COST_RECEIPT_DIR"

    def environments(self, *servers, chosen=None):
        """What the tests of each server get, in one job that keeps the files."""
        with patch.object(smoke, "run_tests", return_value=True) as execute:
            for name in servers:
                database = smoke.Database(smoke.fixture_named("mssql", name=name))
                database.port = "1433"
                database.test(smoke.PROVIDER_ROSTER, smoke.MSSQL_MONITORING_LOGIN_TEST, environment=chosen)
        return [call.args[3].get(self.VARIABLE) for call in execute.call_args_list]

    def test_two_servers_of_one_job_never_write_the_same_file(self):
        with tempfile.TemporaryDirectory() as kept, patch.dict(os.environ, {self.VARIABLE: kept}):
            first, second, again = map(Path, self.environments("mssql-2017", "mssql-2025", "mssql-2017"))
            self.assertEqual((first.parent, second.parent, again), (Path(kept), Path(kept), first))
            self.assertNotEqual(first, second)
            for directory in (first, second):
                self.assertEqual(directory.stat().st_mode & 0o777, 0o700)

    def test_a_directory_that_a_test_already_has_stays(self):
        with tempfile.TemporaryDirectory() as kept, patch.dict(os.environ, {self.VARIABLE: kept}):
            self.assertEqual(self.environments("mssql-2017", chosen={self.VARIABLE: "/its/own"}), ["/its/own"])
            self.assertEqual(list(Path(kept).iterdir()), [])

    def test_nothing_stays_if_nobody_named_a_directory(self):
        with patch.dict(os.environ):
            os.environ.pop(self.VARIABLE, None)
            [directory] = self.environments("mssql-2017")
        self.assertFalse(Path(directory).exists())


def fixtures_in_ci():
    workflow = (Path(smoke.ROOT) / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    return {name for names in re.findall(r'fixtures: "([^"]*)"', workflow) for name in names.split()}


class PostgresReleases(unittest.TestCase):
    root = Path(smoke.ROOT)

    def test_every_release_that_the_statements_are_written_for_has_a_server_in_ci(self):
        declaration = (self.root / "crates/engines/postgres/knowledge/src/reads/declaration.rs").read_text(encoding="utf-8")
        listed = re.search(r"pub const RELEASES: &\[Release\] = &\[(.*?)\];", declaration, re.DOTALL)[1]
        known = re.findall(r'release\("(\d+)", &\[\1\]\)', listed)
        self.assertEqual(list(smoke.POSTGRES_RELEASE_IMAGES), [f"postgres-{release}" for release in known])
        for release, image in zip(known, smoke.POSTGRES_RELEASE_IMAGES.values(), strict=True):
            self.assertEqual(image.removeprefix("postgres:").partition(".")[0], release)
        self.assertLessEqual(set(smoke.POSTGRES_RELEASE_IMAGES), fixtures_in_ci())
        self.assertEqual(smoke.fixture_named("postgres").image, image, "the newest one gets every live test")

    def test_a_collector_polls_each_release_on_a_server_of_its_own_with_the_statement_counters_installed(self):
        scripted_rows = "crates/culprit-provider-roster/src/bindings/postgres/telemetry/native_tests/scripted_rows.rs"
        [listed] = re.findall(r"SCRIPTED_RELEASES: \[u32; \d+\] = \[([\d, ]+)\]", (smoke.ROOT / scripted_rows).read_text(encoding="utf-8"))
        played = [f"postgres-{release}" for release in listed.split(", ")]
        self.assertEqual(list(smoke.POSTGRES_SCRIPTED_RELEASES), played)
        for name, image in smoke.POSTGRES_RELEASE_IMAGES.items():
            steps = []

            def record(step):
                return lambda database, *arguments, **options: steps.append(
                    (step, database.fixture.name, database.fixture.image, arguments, options))

            scripted = [(smoke.PROVIDER_ROSTER, smoke.POSTGRES_SCRIPTED_TEST)] if name in played else []
            log = [] if name == "postgres-14" else [("culprit-postgres-provider", "server_log::native_tests::")]
            with self.subTest(release=name), patch.object(sys, "argv", ["smoke-providers.py", name]), \
                 patch.object(smoke.signal, "signal"), patch.object(smoke.Database, "start", record("start")), \
                 patch.object(smoke.Database, "sql", record("sql")), patch.object(smoke.Database, "test", record("test")), \
                 patch.object(smoke.Database, "close", record("close")), redirect_stdout(io.StringIO()) as output:
                smoke.main()
                self.assertEqual(steps, [
                    ("start", name, image, (), {}),
                    ("sql", name, image, ("CREATE EXTENSION pg_stat_statements;",), {}),
                    *(("test", name, image, test, {}) for test in [("culprit-workspace", smoke.POSTGRES_RELEASE_TEST), *scripted, *log]),
                    ("close", name, image, (), {}),
                ])
                self.assertIn("Verified 1 disposable", output.getvalue())

    def test_each_release_writes_the_log_that_its_tests_read(self):
        with patch.object(smoke, "Database") as database:
            for name, image in smoke.POSTGRES_RELEASE_IMAGES.items():
                smoke.SPECIAL_FIXTURES[name][2](None)
                fixture, = database.call_args.args
                with self.subTest(release=name):
                    self.assertEqual((fixture.name, fixture.image), (name, image))
                    self.assertIn("logging_collector=on", fixture.options)


class SqlServerReleases(unittest.TestCase):
    """A statement that only an older or a newer SQL Server refuses is seen before a customer has it."""

    def test_every_release_that_the_recordings_are_played_for_gets_every_read_in_ci(self):
        roster = Path(smoke.ROOT) / "crates/culprit-provider-roster/src/bindings/mssql"
        played = re.search(r"LIVE_RELEASES: \[i64; \d\] = \[([\d, ]+)\];", (roster / "telemetry_routes/recorded.rs").read_text(encoding="utf-8"))[1]
        # Microsoft has numbered them without a gap since SQL Server 2016, which was 13.
        years = dict(zip(range(13, 18), (2016, 2017, 2019, 2022, 2025)))
        started = {2022, *(int(name.removeprefix("mssql-")) for name in smoke.MSSQL_RELEASE_IMAGES)}
        self.assertEqual({years[int(major)] for major in played.split(", ")}, started)
        self.assertLessEqual({"mssql", *smoke.MSSQL_RELEASE_IMAGES}, fixtures_in_ci())
        tests = (roster / "native_captures/every_read.rs").read_text(encoding="utf-8")
        self.assertEqual(tests.count("#[ignore"), 3)

    def test_each_release_runs_only_these_tests_with_the_tools_that_its_image_has(self):
        for name, image in smoke.MSSQL_RELEASE_IMAGES.items():
            database, = [smoke.Database(smoke.fixture_named("mssql", name=name, image=image))]
            with self.subTest(release=name), patch.object(smoke, "seeded") as seeded:
                smoke.SPECIAL_FIXTURES[name][2](None)
                server, tests = seeded.call_args.args
                self.assertEqual((server.fixture.name, server.fixture.image), (name, image))
                self.assertEqual(tests, [(smoke.WORKSPACE, smoke.MSSQL_INCIDENT_TEST),
                                         *((smoke.PROVIDER_ROSTER, "native_captures::" + module)
                                           for module in ("every_read::", "without_tempdb::", "shortages::")),
                                         ("culprit-mssql-provider", smoke.MSSQL_PLAN_COMMAND_TEST),
                                         ("culprit-mssql-provider", smoke.MSSQL_EVENT_FILES_TEST),
                                         (smoke.PROVIDER_ROSTER, smoke.MSSQL_CATALOG_TESTS),
                                         ("culprit-mssql-provider", smoke.MSSQL_DATABASE_ID_TEST),
                                         ("culprit-mssql-provider", smoke.MSSQL_INDEX_ASKERS_TEST),
                                         (smoke.PROVIDER_ROSTER, smoke.MSSQL_DATABASE_COUNTER_TESTS[0]),
                                         (smoke.PROVIDER_ROSTER, smoke.MSSQL_QUERY_HISTORY_TEST),
                                         (smoke.PROVIDER_ROSTER, "native_captures::table_memory::")])
                database.commands = Mock()
                database.sql("SELECT 1;")
                tools = "/opt/mssql-tools/bin/sqlcmd" if name == "mssql-2017" else "/opt/mssql-tools18/bin/sqlcmd"
                self.assertIn(tools, database.commands.run.call_args.args[0])


class MysqlReleases(unittest.TestCase):
    root = Path(smoke.ROOT)

    def test_every_release_that_the_statements_are_written_for_has_a_server_in_ci(self):
        profile = (self.root / "crates/engines/mysql/knowledge/src/reads/capture/profile.rs").read_text(encoding="utf-8")
        known = [f"{product.lower()}:{release}" for product in ("MYSQL", "MARIADB")
                 for release in re.findall(r'release\("([\d.]+)"', re.search(rf"\nconst {product}: &\[Release\] = &\[(.*?)\];", profile, re.DOTALL)[1])]
        self.assertLessEqual({"mysql:8.0", "mysql:9.7", "mariadb:12.3"}, {*known})
        images = {fixture.image for fixture in smoke.FIXTURES if fixture.name in fixtures_in_ci()}
        # It gets the statements that 10.11 and 11.8 get, and both have a server.
        self.assertEqual({*known} - images, {"mariadb:11.4"})

    def test_the_newest_releases_get_every_read_once_and_every_test_of_the_provider(self):
        older = next(fixture for fixture in smoke.FIXTURES if fixture.name == "mysql")
        for name in smoke.NEWEST_MYSQL_FIXTURES:
            self.assertEqual(tests_of(name), [(smoke.PROVIDER_ROSTER, smoke.MYSQL_OPERATIONAL_TESTS), *smoke.parts(older)["provider"]])

    def test_mysql_8_0_runs_every_test_of_8_4(self):
        self.assertGreater(len(tests_of("mysql")), 8)
        self.assertEqual(tests_of("mysql-8.0"), tests_of("mysql"))


class ReplicationOwnership(unittest.TestCase):
    def test_network_defaults_keep_docker_automatic_allocation_and_nonce_cleanup(self):
        commands = Mock()
        owner = "a" * 24
        commands.run.side_effect = [(0, ""), (0, owner + "\n"), (0, "")]
        with OwnedNetwork(commands, owner, smoke.OWNER_LABEL) as network:
            self.assertIsNone(network.subnet)
        self.assertEqual(commands.run.call_args_list[0].args[0], [
            "docker", "network", "create", "--label", f"{smoke.OWNER_LABEL}={owner}", network.name,
        ])
        self.assertEqual(commands.run.call_args_list[-1].args[0], ["docker", "network", "rm", network.name])

    def test_explicit_private_subnet_preserves_nonce_and_owned_cleanup(self):
        for subnet in ("10.249.0.0/28", "172.31.240.0/28", "192.168.240.0/28"):
            with self.subTest(subnet=subnet):
                commands = Mock()
                owner = "b" * 24
                commands.run.side_effect = [(0, ""), (0, owner + "\n"), (0, "")]
                with OwnedNetwork(commands, owner, smoke.OWNER_LABEL, subnet=subnet) as network:
                    self.assertEqual(network.subnet, subnet)
                self.assertEqual(commands.run.call_args_list[0].args[0], [
                    "docker", "network", "create", "--label", f"{smoke.OWNER_LABEL}={owner}",
                    "--subnet", subnet, network.name,
                ])
                self.assertEqual(commands.run.call_args_list[-1].args[0], ["docker", "network", "rm", network.name])
                commands.run.return_value = (0, "foreign-owner\n")
                commands.run.side_effect = None
                with self.assertRaisesRegex(RuntimeError, "ownership label"):
                    network.close()
                self.assertEqual(commands.run.call_args_list[-1].args[0][:3], ["docker", "network", "inspect"])

    def test_invalid_explicit_subnet_is_rejected_before_docker_work(self):
        for subnet in ("", "192.168.240.0", "192.168.240.1/28", "0.0.0.0/0", "8.8.8.0/28",
                       "127.0.0.0/28", "169.254.0.0/28", "100.64.0.0/28", "198.18.0.0/28",
                       "192.167.240.0/28", "172.32.240.0/28", "fc00::/64", 123):
            with self.subTest(subnet=subnet):
                commands = Mock()
                with self.assertRaisesRegex(ValueError, "aligned RFC1918 IPv4 CIDR"):
                    OwnedNetwork(commands, "c" * 24, smoke.OWNER_LABEL, subnet=subnet)
                commands.run.assert_not_called()

    def test_cancelled_ag_failure_diagnostics_still_release_members_and_network(self):
        fixture = next(fixture for fixture in smoke.FIXTURES if fixture.engine == "mssql")
        primary = smoke.Database(smoke.replace(fixture, name="mssql-ag-primary"))
        secondary = smoke.Database(smoke.replace(fixture, name="mssql-ag-secondary"))
        events = []

        def command(args, **_):
            if args[:3] == ["docker", "network", "rm"]:
                events.append("network")
            return (0, primary.owner)

        primary.commands = Mock()
        primary.commands.run.side_effect = command
        for name, database in (("primary", primary), ("secondary", secondary)):
            database.start = Mock()
            database.close = Mock(side_effect=lambda name=name: events.append(name))
        topology = smoke.SqlServerReplication(primary, secondary, smoke.OWNER_LABEL)
        topology.require_cached_images = Mock()
        topology.verify_instance_name = Mock()
        topology.prepare_database = Mock(side_effect=RuntimeError("setup failed"))
        topology.report_failure = Mock(side_effect=KeyboardInterrupt)
        with self.assertRaises(KeyboardInterrupt):
            with topology:
                self.fail("failed setup must not expose a ready topology")
        self.assertEqual(events, ["secondary", "primary", "network"])

    def test_interrupted_network_creation_cleans_only_the_attested_network(self):
        commands = Mock()
        owner = "a" * 24
        commands.run.side_effect = [KeyboardInterrupt, (0, owner + "\n"), (0, "")]
        network = OwnedNetwork(commands, owner, smoke.OWNER_LABEL)
        with self.assertRaises(KeyboardInterrupt):
            with network:
                self.fail("interrupted creation cannot enter the context")
        self.assertEqual(commands.run.call_args_list[-1].args[0], ["docker", "network", "rm", network.name])

    def test_a_foreign_network_is_never_removed(self):
        commands = Mock()
        commands.run.return_value = (0, "another-owner\n")
        network = OwnedNetwork(commands, "a" * 24, smoke.OWNER_LABEL)
        with self.assertRaisesRegex(RuntimeError, "ownership label"):
            network.close()
        self.assertEqual(commands.run.call_count, 1)

    def test_cancelled_standby_start_releases_standby_primary_then_network(self):
        fixture = smoke.Fixture("pair", "postgres:18.6", "postgres", 5432, "culprit_replication", "postgres")
        primary, standby = smoke.Database(fixture), smoke.Database(fixture)
        events = []

        def command(args, **_):
            if args[:3] == ["docker", "network", "rm"]:
                events.append("network")
            return (0, primary.owner)

        primary.commands = Mock()
        primary.commands.run.side_effect = command
        primary.sql = Mock()
        primary.start = Mock()
        primary.close = Mock(side_effect=lambda: events.append("primary"))
        primary.owns_container = Mock(return_value=True)
        standby.start = Mock(side_effect=KeyboardInterrupt)
        standby.close = Mock(side_effect=lambda: events.append("standby"))
        topology = smoke.PostgresReplication(primary, standby, smoke.OWNER_LABEL)
        with self.assertRaises(KeyboardInterrupt):
            with topology:
                self.fail("a failed standby cannot expose a ready topology")
        self.assertEqual(events, ["standby", "primary", "network"])


class ReadableSecondaryOwnership(unittest.TestCase):
    def pair(self):
        fixture = smoke.Fixture("recovery", "postgres:18.6", "postgres", 5432, "culprit_replication", "postgres")
        return smoke.Database(fixture), smoke.Database(fixture)

    def test_selected_recovery_configuration_reuses_the_pair_without_changing_default_replication(self):
        primary, standby = self.pair()
        default = smoke.PostgresReplication(primary, standby, smoke.OWNER_LABEL)
        self.assertFalse([option for option in standby.launch_configuration[1] if "max_standby_streaming_delay" in option])
        primary, standby = self.pair()
        selected = smoke.PostgresReadableRecovery(primary, standby, smoke.OWNER_LABEL)
        self.assertIsInstance(selected, smoke.PostgresReplication)
        self.assertEqual(selected.nonce, primary.owner)
        self.assertEqual(selected.network.owner, primary.owner)
        self.assertEqual(standby.password, primary.password)
        command = standby.launch_configuration[1]
        self.assertIn('"$@"', command[1])
        for option in ("max_connections=128", "max_locks_per_transaction=256", "max_prepared_transactions=16",
                       "max_standby_streaming_delay=30s", "max_standby_archive_delay=30s"):
            self.assertIn(option, command)
        self.assertEqual(default.slot[:13], selected.slot[:13])

    def test_each_recovery_test_gets_a_pair_of_its_own_and_learns_how_long_that_standby_waits(self):
        recovery = "source_host::tests::monitoring::native_tests::readable_secondary::"
        for name, release, delay, test in (
                ("postgres-readable-secondary", "18", "30", (smoke.WORKSPACE, recovery)),
                ("postgres-15-readable-secondary", "15", "30", (smoke.WORKSPACE, recovery + "real_physical_standby_endpoint_")),
                ("postgres-19-readable-secondary", "19", "30", (smoke.WORKSPACE, recovery + "real_physical_standby_endpoint_")),
                ("postgres-standby-errors", "19", "5", (smoke.PROVIDER_ROSTER, "telemetry::native_tests::standby_errors::"))):
            pairs = []
            with self.subTest(fixture=name), patch.object(smoke.PostgresReadableRecovery, "__enter__", lambda pair: pairs.append(pair) or pair), \
                    patch.object(smoke.Database, "test") as run:
                [group] = smoke.groups(name, None)
                group.run()
                [pair] = pairs
                run.assert_called_once()
                self.assertEqual(run.call_args.args, test)
                environment = run.call_args.kwargs["environment"]
                self.assertEqual(environment["CULPRIT_PG_REPLICATION_NONCE"], pair.primary.owner)
                self.assertEqual(environment["CULPRIT_PG_RECOVERY_FIXTURE"], "owned-physical-standby")
                self.assertEqual(environment["CULPRIT_PG_RECOVERY_DELAY_SECONDS"], delay)
                self.assertEqual(environment["CULPRIT_PG_RECOVERY_RELEASE"], release)
                self.assertIn(f"max_standby_streaming_delay={delay}s", pair.standby.launch_configuration[1])

    def test_failed_recovery_standby_setup_keeps_existing_exact_reverse_cleanup(self):
        primary, standby = self.pair()
        events = []
        primary.commands = Mock()
        primary.commands.run.side_effect = lambda args, **_: (events.append("network") or (0, "")) if args[:3] == ["docker", "network", "rm"] else (0, primary.owner)
        primary.start = Mock()
        primary.close = Mock(side_effect=lambda: events.append("primary"))
        primary.owns_container = Mock(return_value=True)
        primary.sql = Mock()
        standby.start = Mock(side_effect=KeyboardInterrupt)
        standby.close = Mock(side_effect=lambda: events.append("standby"))
        with self.assertRaises(KeyboardInterrupt):
            with smoke.PostgresReadableRecovery(primary, standby, smoke.OWNER_LABEL):
                self.fail("an incomplete pair cannot admit a test")
        self.assertEqual(events, ["standby", "primary", "network"])


class TimescaleJobsOwnership(unittest.TestCase):
    def database(self):
        fixture = next(fixture for fixture in smoke.FIXTURES if fixture.name == "timescale")
        database = smoke.Database(fixture)
        database.commands = Mock()
        database.commands.run.return_value = (0, database.owner + "\n")
        database.sql = Mock(return_value=(0, ""))
        return database

    def test_only_dedicated_timescale_and_plain_postgres_start_with_the_exact_owned_nonce(self):
        for fixture in smoke.FIXTURES:
            database = smoke.Database(fixture)
            environment, command = database.configuration()
            markers = [argument for argument in command if argument.startswith("cluster_name=")]
            expected = [f"cluster_name=culprit_owned_{database.owner}"] if fixture.name in ("timescale", "postgres") else []
            with self.subTest(fixture=fixture.name):
                self.assertEqual(markers, expected)
                if fixture.engine == "postgres":
                    self.assertEqual(environment["POSTGRES_DB"], fixture.database)
                    self.assertIn("track_io_timing=on", command)
                    self.assertIn("max_connections=100", command)
                if fixture.name == "timescale":
                    self.assertIn("shared_preload_libraries=timescaledb,pg_stat_statements", command)

    def test_owned_setup_runs_the_exact_fixture_script_without_new_variables_or_credentials(self):
        database = self.database()
        script = "-- exact bounded native job fixture setup\n"
        with patch.object(smoke.Path, "read_text", autospec=True, return_value=script) as read:
            database.prepare_timescale_jobs()
        self.assertEqual(read.call_args.args[0], smoke.ROOT / "dev" / "timescale" / "jobs.sql")
        database.sql.assert_called_once_with(script)
        self.assertEqual(database.commands.run.call_count, 1)
        inspection = database.commands.run.call_args.args[0]
        self.assertEqual(inspection[:2], ["docker", "inspect"])
        self.assertEqual(inspection[-1], database.name)
        self.assertIn(smoke.OWNER_LABEL, inspection[3])

    def test_missing_or_foreign_container_refuses_setup_before_reading_or_running_sql(self):
        for result in [(1, "missing"), (0, "another-owner\n")]:
            database = self.database()
            database.commands.run.return_value = result
            with self.subTest(result=result), patch.object(smoke.Path, "read_text") as read:
                with self.assertRaises(RuntimeError):
                    database.prepare_timescale_jobs()
                read.assert_not_called()
                database.sql.assert_not_called()
                self.assertEqual(database.commands.run.call_count, 1)

    def test_an_invalid_nonce_or_other_fixture_cannot_reach_job_setup(self):
        invalid_nonce = self.database()
        invalid_nonce.owner = "not-a-native-owner;SELECT 1"
        other_fixture = smoke.Database(smoke.FIXTURES[0])
        other_fixture.commands = Mock()
        other_fixture.sql = Mock()
        for database in (invalid_nonce, other_fixture):
            with self.subTest(fixture=database.fixture.name), patch.object(smoke.Path, "read_text") as read:
                with self.assertRaises(RuntimeError):
                    database.prepare_timescale_jobs()
                read.assert_not_called()
                database.sql.assert_not_called()
                database.commands.run.assert_not_called()

    def test_timescale_seed_creates_the_limited_role_before_owned_job_setup(self):
        database = self.database()
        scripts = {"seed.sql": "-- base Timescale seed", "workload.sql": "-- base Timescale workload",
                   "jobs.sql": "-- bounded owned jobs"}
        with patch.object(smoke.Path, "read_text", autospec=True,
                          side_effect=lambda path: scripts[path.name]):
            database.seed()
        statements = [call.args[0] for call in database.sql.call_args_list]
        reader = next(index for index, statement in enumerate(statements) if "CREATE ROLE smoke_reader" in statement)
        jobs = statements.index(scripts["jobs.sql"])
        self.assertGreater(jobs, reader)
        self.assertEqual(statements.count(scripts["jobs.sql"]), 1)
        self.assertEqual(statements[:2], [scripts["seed.sql"], scripts["workload.sql"]])

    def test_cancelled_job_setup_removes_only_the_same_owned_container_and_volumes(self):
        database = self.database()
        database.start = Mock()
        database.sql.side_effect = KeyboardInterrupt
        with patch.object(smoke.Path, "read_text", return_value="-- owned jobs"), redirect_stdout(io.StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                with database:
                    database.prepare_timescale_jobs()
        database.sql.assert_called_once()
        removal = database.commands.run.call_args_list[-1].args[0]
        self.assertEqual(removal, ["docker", "rm", "--force", "--volumes", database.name])
        inspections = [call for call in database.commands.run.call_args_list if call.args[0][:2] == ["docker", "inspect"]]
        self.assertEqual(len(inspections), 2)


class MssqlFixtureIdentity(unittest.TestCase):
    def ordinary_fixture(self):
        return next(fixture for fixture in smoke.FIXTURES if fixture.name == "mssql")

    def test_common_and_agent_use_a_supported_machine_with_full_native_database_and_docker_nonces(self):
        original = self.ordinary_fixture()
        owner = "a" * 24
        for fixture_type in (smoke.Database, smoke.AgentDatabase, smoke.EmptyCatalogDatabase, smoke.ScalarGrantDatabase, smoke.FullTextDatabase):
            with self.subTest(fixture_type=fixture_type.__name__):
                with patch.object(smoke.secrets, "token_hex", side_effect=[owner, "b" * 32, "c" * 32]):
                    database = fixture_type(original)
                self.assertEqual(database.hostname, "m" + owner[:14])
                self.assertEqual(len(database.hostname), 15)
                self.assertEqual(database.fixture.database, "culprit_smoke_" + owner)
                self.assertEqual(database.fixture.memory, "4g")
                self.assertTrue(database.name.endswith(owner))
                self.assertEqual(database.owner, owner)
                self.assertEqual(database.test_environment()["CULPRIT_SMOKE_DATABASE"], database.fixture.database)
                self.assertEqual(database.test_environment()["CULPRIT_SMOKE_OWNER"], owner)
                self.assertEqual(original.database, "culprit_smoke", "the immutable fixture recipe is not rewritten")

    def test_other_provider_fixture_names_and_native_databases_are_unchanged(self):
        for fixture in smoke.FIXTURES:
            if fixture.engine == "mssql":
                continue
            database = smoke.Database(fixture)
            self.assertEqual(database.fixture, fixture)
            self.assertEqual(database.hostname, f"culprit-smoke-{fixture.engine}-{database.owner}")

    def test_native_machine_limit_keeps_the_full_owner_label_and_exact_cleanup_target(self):
        database = smoke.Database(self.ordinary_fixture())
        database.commands = Mock()
        database.commands.run.side_effect = lambda args, **_: (0, database.owner if args[:2] == ["docker", "inspect"] else "")
        database.wait_until_ready = Mock()
        database.clock_speed = Mock(return_value=1.0)
        with redirect_stdout(io.StringIO()):
            with database:
                self.assertEqual(database.commands.run.call_count, 3)
        commands = [call.args[0] for call in database.commands.run.call_args_list]
        create = next(command for command in commands if command[:2] == ["docker", "create"])
        self.assertEqual(create[create.index("--hostname") + 1], database.hostname)
        self.assertEqual(create[create.index("--label") + 1], f"{smoke.OWNER_LABEL}={database.owner}")
        self.assertEqual(create[create.index("--name") + 1], database.name)
        self.assertEqual(commands[-1], ["docker", "rm", "--force", "--volumes", database.name])

    def test_missing_or_foreign_mssql_ownership_still_refuses_removal(self):
        for status, actual in ((1, "missing"), (0, "foreign-full-owner")):
            database = smoke.Database(self.ordinary_fixture())
            database.commands = Mock()
            database.commands.run.return_value = (status, actual)
            if status:
                database.close()
            else:
                with self.assertRaisesRegex(RuntimeError, "ownership label"):
                    database.close()
            self.assertEqual(database.commands.run.call_count, 1)

    def test_ag_constructor_requires_its_exact_common_nonce_database_before_any_setup(self):
        database = smoke.Database(self.ordinary_fixture())
        original = database.fixture
        foreign_owner = ("a" if database.owner[0] != "a" else "b") + database.owner[1:]
        for wrong_name in ("culprit_smoke", "culprit_smoke_" + database.owner[:14], "culprit_smoke_" + foreign_owner):
            database.fixture = smoke.replace(original, database=wrong_name)
            with self.subTest(wrong_name=wrong_name), self.assertRaisesRegex(ValueError, "unstarted owned"):
                smoke.SqlServerReplication(database, smoke.Database(self.ordinary_fixture()), smoke.OWNER_LABEL)
        database.fixture = original

    def test_existing_ag_members_keep_their_own_short_machines_and_both_full_database_nonces(self):
        primary = smoke.Database(smoke.replace(self.ordinary_fixture(), name="mssql-ag-primary"))
        secondary = smoke.Database(smoke.replace(self.ordinary_fixture(), name="mssql-ag-secondary"))
        topology = smoke.SqlServerReplication(primary, secondary, smoke.OWNER_LABEL)
        self.assertEqual(primary.hostname, "p" + primary.owner[:14])
        self.assertEqual(secondary.hostname, "s" + secondary.owner[:14])
        expected = f"culprit_smoke_{primary.owner}_{secondary.owner}"
        self.assertEqual(topology.database_name, expected)
        self.assertEqual(primary.fixture.database, expected)
        self.assertEqual(secondary.fixture.database, expected)
        self.assertEqual(primary.fixture.image, smoke.SqlServerReplication.__module__ and
                         sys.modules["mssql_replication_fixture"].SQL_SERVER_AG_IMAGE)
        self.assertEqual(secondary.fixture.image, sys.modules["mssql_replication_fixture"].SQL_SERVER_AG_IMAGE)
        self.assertEqual(topology.name, "culprit_ag_" + primary.owner)


    def test_opt_in_sqlcmd_message_routing_preserves_the_same_owner_query_and_deadlines(self):
        database = smoke.Database(self.ordinary_fixture())
        database.commands = Mock()
        database.commands.run.return_value = (0, "one native row")
        for routed in (False, True):
            with self.subTest(routed=routed):
                database.sql("SELECT 1;", database="master", timeout=7, messages_to_stderr=routed)
                call = database.commands.run.call_args
                args = call.args[0]
                self.assertEqual("-r1" in args, routed)
                self.assertTrue(call.kwargs["separate_stderr"])
                self.assertEqual(call.kwargs["timeout"], 7)
                self.assertEqual(call.kwargs["input"], "SELECT 1;")
                self.assertEqual(call.kwargs["env"], {"SQLCMDPASSWORD": database.password})
                self.assertNotIn(database.password, args)
        unrelated = smoke.Database(next(fixture for fixture in smoke.FIXTURES if fixture.name == "postgres"))
        unrelated.commands = Mock()
        with self.assertRaisesRegex(ValueError, "owned SQL Server"):
            unrelated.sql("SELECT 1;", messages_to_stderr=True)
        unrelated.commands.run.assert_not_called()


class MssqlFailureDiagnostics(unittest.TestCase):
    def topology(self):
        fixture = next(fixture for fixture in smoke.FIXTURES if fixture.name == "mssql")
        members = [smoke.Database(smoke.replace(fixture, name=f"mssql-ag-{role}"))
                   for role in ("primary", "secondary")]
        for database in members:
            database.commands = Mock()
            database.commands.run.return_value = (0, database.owner)
            database.sql = Mock(return_value=(0, "public endpoint metadata\n"))
        return smoke.SqlServerReplication(*members, smoke.OWNER_LABEL)

    def test_ag_sql_routes_existing_nowait_markers_without_new_queries_or_timeout_changes(self):
        topology = self.topology()
        statement = "RAISERROR('owned join entered',0,1) WITH NOWAIT;"
        topology.sql(topology.secondary, statement, timeout=7)
        topology.secondary.sql.assert_called_once_with(
            statement, database="master", timeout=7, messages_to_stderr=True)

    def test_failure_reads_only_bounded_public_metadata_for_the_exact_owned_endpoint_and_group(self):
        topology = self.topology()
        with redirect_stdout(io.StringIO()):
            topology.report_failure()
        for _, database, _ in topology.members:
            database.sql.assert_called_once()
            statement = database.sql.call_args.args[0]
            self.assertEqual(database.sql.call_args.kwargs["database"], "master")
            self.assertGreater(database.sql.call_args.kwargs["timeout"], 0)
            self.assertLessEqual(database.sql.call_args.kwargs["timeout"], 5)
            for required in ["SET LOCK_TIMEOUT 1000", "TOP(1)", "TOP(2)", "TOP(4)", "connection_auth_desc",
                             "encryption_algorithm_desc", "c.thumbprint", "u.principal_id=c.principal_id",
                             "c.pvt_key_encryption_type_desc", "is_master_key_encrypted_by_server",
                             "l.sid=u.sid", "p.class_desc=N'ENDPOINT'", "p.permission_name=N'CONNECT'",
                             "culprit_ag_endpoint", "culprit_ag_peer_certificate", topology.name]:
                self.assertIn(required, statement)
            for forbidden in ["CERTPRIVATEKEY", "CERTENCODED", "PASSWORD", "ALTER ", "GRANT ", "CREATE "]:
                self.assertNotIn(forbidden, statement.upper())
            for call in database.commands.run.call_args_list:
                self.assertGreater(call.kwargs["timeout"], 0)
                self.assertLessEqual(call.kwargs["timeout"], 5)
            bridge = next(call.args[0] for call in database.commands.run.call_args_list
                          if ".NetworkSettings.Networks" in " ".join(call.args[0]))
            self.assertIn(topology.network.name, " ".join(bridge))
            self.assertIn(".IPAddress", " ".join(bridge))
            self.assertIn(".Aliases", " ".join(bridge))

    def test_missing_or_foreign_members_cannot_supply_native_or_network_diagnostics(self):
        for result in [(1, "missing"), (0, "foreign-owner")]:
            topology = self.topology()
            for _, database, _ in topology.members:
                database.commands.run.return_value = result
            with redirect_stdout(io.StringIO()):
                topology.report_failure()
            for _, database, _ in topology.members:
                database.sql.assert_not_called()
                database.commands.run.assert_called_once()
                args = database.commands.run.call_args.args[0]
                self.assertEqual(args[:2], ["docker", "inspect"])
                self.assertIn(".Config.Labels", args[3])

    def test_peer_probes_attest_both_members_and_keep_the_exact_hostname_out_of_shell_code(self):
        topology = self.topology()
        with redirect_stdout(io.StringIO()):
            topology.report_failure()
        for database, peer in [(topology.primary, topology.secondary), (topology.secondary, topology.primary)]:
            calls = [call for call in database.commands.run.call_args_list if call.args[0][:2] == ["docker", "exec"]]
            self.assertEqual(len(calls), 1)
            call = calls[0]
            args = call.args[0]
            self.assertEqual(args[:4], ["docker", "exec", database.name, "timeout"])
            self.assertLessEqual(float(args[4]), 3)
            self.assertLessEqual(call.kwargs["timeout"], 3)
            self.assertEqual(args[-2:], [peer.hostname, "5022"])
            script = args[7]
            self.assertNotIn(peer.hostname, script)
            self.assertIn('getent ahostsv4 "$1" | head -n 4', script)
            self.assertIn('/dev/tcp/"$1"/"$2"', script)
        topology.secondary.commands.run.reset_mock()
        topology.secondary.commands.run.return_value = (0, "foreign-owner")
        topology.primary.commands.run.reset_mock()
        with self.assertRaisesRegex(RuntimeError, "ownership label"):
            topology.report_peer(topology.primary, topology.secondary, 3)
        topology.primary.commands.run.assert_not_called()
        topology.secondary.hostname = "unrelated.example"
        with self.assertRaisesRegex(RuntimeError, "hostname changed"):
            topology.report_peer(topology.primary, topology.secondary, 3)
        topology.primary.commands.run.assert_not_called()

    def test_expired_budget_never_starts_an_operation_or_extends_an_ownership_wait(self):
        topology = self.topology()
        database = Mock()
        operation = Mock()
        with patch("mssql_replication_fixture.time.monotonic", return_value=10), redirect_stdout(io.StringIO()):
            self.assertFalse(topology.diagnostic_operation(database, 10, "expired", operation))
        database.owns_container.assert_not_called()
        operation.assert_not_called()
        database.owns_container.return_value = True
        with patch("mssql_replication_fixture.time.monotonic", side_effect=[0, 3]), redirect_stdout(io.StringIO()):
            self.assertFalse(topology.diagnostic_operation(database, 2, "ownership consumed budget", operation))
        database.owns_container.assert_called_once_with(timeout=2)
        operation.assert_not_called()

    def test_diagnostic_failure_preserves_the_original_setup_error_and_reverse_owned_cleanup(self):
        topology = self.topology()
        events = []
        for role, database, _ in topology.members:
            database.start = Mock()
            database.close = Mock(side_effect=lambda role=role: events.append(role))
            database.sql.side_effect = RuntimeError("must-not-print-secret-canary")

        def network_and_member(args, **_):
            if args[:3] == ["docker", "network", "rm"]:
                events.append("network")
            return (0, topology.primary.owner)

        topology.primary.commands.run.side_effect = network_and_member
        topology.require_cached_images = Mock()
        topology.verify_instance_name = Mock()
        topology.prepare_database = Mock(side_effect=ValueError("original setup failure"))
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaisesRegex(ValueError, "original setup failure"):
            with topology:
                self.fail("failed setup cannot become a ready AG")
        self.assertEqual(events, ["secondary", "primary", "network"])
        self.assertIn("Owned AG diagnostic unavailable: RuntimeError", output.getvalue())
        self.assertNotIn("must-not-print-secret-canary", output.getvalue())

    def test_successful_setup_captures_both_endpoints_after_peer_trust_and_before_group_creation_once(self):
        topology = self.topology()
        events = []
        for role, database, _ in topology.members:
            database.start = Mock()
            database.close = Mock()

            def metadata(*_, role=role, **__):
                events.append(f"metadata:{role}")
                return (0, "public endpoint metadata\n")

            database.sql.side_effect = metadata
        for method in ["require_cached_images", "verify_instance_name", "prepare_database", "create_endpoint",
                       "trust_peer", "create_group", "wait_until_ready", "report_failure"]:
            setattr(topology, method, Mock())
        topology.trust_peer.side_effect = lambda database, _: events.append(f"trust:{database.name}")
        topology.create_group.side_effect = lambda: events.append("create group")
        with redirect_stdout(io.StringIO()), topology:
            topology.report_failure.assert_not_called()
        self.assertEqual(events, [f"trust:{topology.primary.name}", f"trust:{topology.secondary.name}",
                                  "metadata:primary", "metadata:secondary", "create group"])
        for _, database, _ in topology.members:
            database.sql.assert_called_once()

    def test_precreation_diagnostics_reuse_ownership_refusal_and_leave_the_original_join_error_intact(self):
        topology = self.topology()
        for _, database, _ in topology.members:
            database.commands.run.return_value = (1, "missing")
        with redirect_stdout(io.StringIO()):
            topology.report_diagnostics("before AG creation", include_server_messages=False)
        for _, database, _ in topology.members:
            database.sql.assert_not_called()
            database.commands.run.assert_called_once()
        topology = self.topology()
        for _, database, _ in topology.members:
            database.start = Mock()
            database.close = Mock()
            database.sql.side_effect = TimeoutError("diagnostic metadata unavailable")
        for method in ["require_cached_images", "verify_instance_name", "prepare_database", "create_endpoint",
                       "trust_peer", "wait_until_ready"]:
            setattr(topology, method, Mock())
        topology.create_group = Mock(side_effect=ValueError("original join failed"))
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "original join failed"):
            with topology:
                self.fail("diagnostics cannot make a failed join ready")
        topology.create_group.assert_called_once()
        for _, database, _ in topology.members:
            self.assertEqual(database.sql.call_count, 2, "one precreation sample and independent failure diagnostics")
            database.close.assert_called_once()

    def test_join_phase_markers_share_the_original_batch_and_preserve_ddl_order_and_deadline(self):
        topology = self.topology()
        topology.native_names = {role: database.hostname for role, database, _ in topology.members}
        topology.sql = Mock(return_value=(0, ""))
        with redirect_stdout(io.StringIO()):
            topology.create_group()
        calls = topology.sql.call_args_list
        self.assertEqual([call.args[0] for call in calls], [topology.primary, topology.secondary, topology.primary])
        self.assertTrue(all(not call.kwargs for call in calls), "the existing default deadline and database stay intact")
        self.assertIn("CREATE AVAILABILITY GROUP", calls[0].args[1])
        self.assertIn("ADD DATABASE", calls[2].args[1])
        statements = [statement.strip() for statement in calls[1].args[1].split(";") if statement.strip()]
        self.assertEqual(statements, [
            "RAISERROR(N'culprit_fixture_ag_join:entered',0,1) WITH NOWAIT",
            f"ALTER AVAILABILITY GROUP [{topology.name}] JOIN WITH (CLUSTER_TYPE=NONE)",
            "RAISERROR(N'culprit_fixture_ag_join:joined',0,1) WITH NOWAIT",
            "DECLARE @until datetime2=DATEADD(second,15,SYSUTCDATETIME())",
            f"WHILE 1=1 BEGIN BEGIN TRY ALTER AVAILABILITY GROUP [{topology.name}] GRANT CREATE ANY DATABASE",
            "BREAK",
            # Only a group that hasn't started yet is asked again, and not for longer than the deadline of the batch.
            "END TRY BEGIN CATCH IF ERROR_NUMBER()<>41180 OR SYSUTCDATETIME()>=@until THROW",
            "WAITFOR DELAY '00:00:00.2'",
            "END CATCH END",
            "RAISERROR(N'culprit_fixture_ag_join:granted',0,1) WITH NOWAIT",
        ])

    def test_the_host_join_stage_label_never_fabricates_a_returned_native_phase(self):
        topology = self.topology()
        topology.native_names = {role: database.hostname for role, database, _ in topology.members}
        topology.sql = Mock(side_effect=[(0, ""), TimeoutError("original native command deadline")])
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaisesRegex(TimeoutError, "original native command deadline"):
            topology.create_group()
        self.assertEqual(topology.sql.call_count, 2)
        self.assertIn("Joining owned AG on the secondary", output.getvalue())
        self.assertNotIn("culprit_fixture_ag_join:", output.getvalue())


class MssqlNativePrerequisites(unittest.TestCase):
    def fixture(self, fixture_type, name):
        recipe = next(fixture for fixture in smoke.FIXTURES if fixture.name == "mssql")
        return fixture_type(smoke.replace(recipe, name=name))

    def test_every_mssql_fixture_awaits_online_databases_and_post_boot_stabilization(self):
        for fixture_type in (smoke.Database, smoke.EmptyCatalogDatabase, smoke.ScalarGrantDatabase,
                             smoke.FullTextDatabase, smoke.AgentDatabase):
            with self.subTest(fixture_type=fixture_type.__name__):
                database = self.fixture(fixture_type, f"mssql-{fixture_type.__name__.lower()}")
                readiness = database.readiness_query()
                self.assertIn("sys.databases WHERE state <> 0", readiness)
                self.assertIn("sqlserver_start_time", readiness)
                self.assertIn("15000", readiness)
        for fixture in smoke.FIXTURES:
            if fixture.engine == "mssql":
                continue
            self.assertEqual(smoke.Database(fixture).readiness_query(), "SELECT 1;")

    def test_every_start_of_a_sql_server_ends_with_a_right_clock_and_the_port_of_the_last_start(self):
        for begin in ("start", "restart"):
            with self.subTest(begin=begin):
                database = self.fixture(smoke.Database, "mssql")
                ports, speeds, ran = iter(["50001", "50001", "50002", "50002"]), iter(["2.011", "2.012", "1.000"]), []

                def docker(args, **_):
                    ran.append(args[1])
                    if args[1] == "port":
                        return 0, f"127.0.0.1:{next(ports)}\n"
                    return 0, f"{database.owner}\trunning\t0\n" if "State.Status" in " ".join(args) else database.owner

                def sql(text, **_):
                    ran.append("speed" if text == smoke.mssql_clock.SPEED else "ready" if text == database.readiness_query() else "answers")
                    return 0, f"clock speed {next(speeds)}\n" if ran[-1] == "speed" else ""

                database.commands, database.sql = Mock(), sql
                database.commands.run.side_effect = docker
                with redirect_stdout(io.StringIO()) as said:
                    getattr(database, begin)()
                self.assertEqual([step for step in ran if step not in ("inspect", "image", "create", "port")],
                                 [begin, "answers", "speed", "answers", "speed", "restart", "answers", "speed", "ready"])
                self.assertIn("runs right after 2 starts, at 2.011, then 1.000 times the right speed", said.getvalue())
                self.assertIn(f"ready at 127.0.0.1:{database.port}", said.getvalue())
                self.assertEqual((ran.count("port"), database.port), (4, "50002"), "a server gets another port when it starts again")

    def test_no_test_can_restart_a_sql_server_without_a_measurement_of_its_new_clock(self):
        database = self.fixture(smoke.Database, "mssql")
        database.commands = Mock()
        with self.assertRaisesRegex(RuntimeError, "nobody would measure its new clock"):
            database.begin_restart()
        database.commands.run.assert_not_called()
        chosen = [selection for _, _, tests in smoke.servers(database.fixture, None) for _, selection in tests]
        self.assertFalse([selection for selection in chosen if smoke.RESTART_TEST in selection])

    def test_empty_catalog_reuses_database_preparation_without_a_seed_table_reader_or_workload(self):
        empty = self.fixture(smoke.EmptyCatalogDatabase, "mssql-empty-catalog")
        empty.sql = Mock()
        empty.create_reader = Mock()
        empty.seed()
        self.assertEqual(empty.sql.call_count, 2)
        self.assertEqual(empty.sql.call_args_list[0].args[0], f"CREATE DATABASE {empty.fixture.database};")
        self.assertEqual(empty.sql.call_args_list[0].kwargs["database"], "master")
        self.assertEqual(empty.sql.call_args_list[1].args[0],
                         f"ALTER DATABASE {empty.fixture.database} SET QUERY_STORE=ON (OPERATION_MODE=READ_WRITE, QUERY_CAPTURE_MODE=ALL);")
        empty.create_reader.assert_not_called()
        history = self.fixture(smoke.QueryHistoryDatabase, "mssql-query-history")
        history.sql = Mock()
        history.seed()
        reader = history.sql.call_args_list[2].args[0]
        self.assertIn("CREATE USER smoke_reader FOR LOGIN smoke_reader;", reader)
        self.assertNotIn("GRANT", reader)
        self.assertEqual(history.sql.call_count, 3)
        ordinary = self.fixture(smoke.Database, "mssql")
        ordinary.sql = Mock()
        ordinary.seed()
        self.assertTrue(any("CREATE TABLE dbo.smoke_rows" in call.args[0] for call in ordinary.sql.call_args_list))
        self.assertTrue(any("GRANT SELECT ON dbo.smoke_rows TO smoke_reader;" in call.args[0] for call in ordinary.sql.call_args_list))

    def test_selected_database_counters_get_a_fresh_owned_native_namespace_and_exact_case(self):
        fixture_type, selectors = smoke.MSSQL_DEDICATED_CASES["mssql-database-counters"]
        cases = (*smoke.MSSQL_DATABASE_COUNTER_TESTS, smoke.MSSQL_MONITORING_LOGIN_TEST)
        self.assertIs(fixture_type, smoke.Database)
        self.assertEqual(selectors, tuple((smoke.PROVIDER_ROSTER, case) for case in cases))
        self.assertEqual(smoke.selected_mssql_cases(None, selectors), [(smoke.PROVIDER_ROSTER, case) for case in cases])
        database = self.fixture(fixture_type, "mssql-database-counters")
        database.sql = Mock()
        database.seed()
        self.assertTrue(any("CREATE TABLE dbo.smoke_rows" in call.args[0]
                            for call in database.sql.call_args_list))
        database.test_environment = Mock(return_value={})
        with patch.object(smoke, "run_tests") as run:
            database.test(smoke.PROVIDER_ROSTER, smoke.MSSQL_NATIVE_CAPTURES)
        self.assertLessEqual(set(cases), set(run.call_args.kwargs["skip"]))

    def test_full_text_install_is_owned_version_matched_and_verified_after_the_existing_restart(self):
        ordinary = self.fixture(smoke.Database, "mssql")
        database = self.fixture(smoke.FullTextDatabase, "mssql-fulltext")
        self.assertEqual(database.fixture.image, smoke.MSSQL_FULL_TEXT_IMAGE)
        self.assertEqual(database.fixture.image, "mcr.microsoft.com/mssql/server:2022-CU27-ubuntu-22.04")
        self.assertEqual(ordinary.fixture.image, "mcr.microsoft.com/mssql/server:2022-latest")
        for other_type in (smoke.EmptyCatalogDatabase, smoke.ScalarGrantDatabase, smoke.AgentDatabase, smoke.HadrDatabase):
            self.assertEqual(self.fixture(other_type, "mssql-other").fixture.image, "mcr.microsoft.com/mssql/server:2022-latest")
        database.owns_container = Mock(return_value=True)
        database.commands = Mock()
        database.restart = Mock()
        database.sql = Mock(side_effect=[(0, "16.0.4295.3\n"), (0, "1\n")])
        with patch.object(smoke.Database, "start") as start:
            database.start()
        start.assert_called_once_with()
        command = database.commands.run.call_args.args[0]
        self.assertEqual(command[:8], ["docker", "exec", "--user", "0", "-i", database.name, "sh", "-ec"])
        self.assertEqual(command[-2:], ["fts-install", "16.0.4295.3"])
        self.assertIn('"mssql-server-fts=${server_version}-*"', command[8])
        self.assertIn("Dir::Etc::sourcelist=/etc/apt/sources.list.d/mssql-server-2022.list", command[8])
        self.assertIn("Dir::Etc::sourceparts=-", command[8])
        self.assertEqual(command[8].count("sha256sum /opt/mssql/bin/sqlservr"), 2)
        self.assertIn("dpkg-deb -x", command[8])
        self.assertIn("sqlservr.fts.sfp", command[8])
        self.assertEqual(database.commands.run.call_args.kwargs["timeout"], smoke.FULL_TEXT_INSTALL_BUDGET)
        database.restart.assert_called_once_with()
        self.assertEqual(database.sql.call_count, 2)
        self.assertIn("ProductVersion", database.sql.call_args_list[0].args[0])
        self.assertIn("ProductVersion", database.sql.call_args.args[0])
        self.assertIn("IsFullTextInstalled", database.sql.call_args.args[0])
        self.assertEqual(database.sql.call_args.kwargs, {"database": "master", "timeout": 5})

    def test_foreign_full_text_fixture_refuses_package_install_restart_and_native_queries(self):
        database = self.fixture(smoke.FullTextDatabase, "mssql-fulltext")
        database.owns_container = Mock(return_value=False)
        database.commands = Mock()
        database.restart = Mock()
        database.sql = Mock()
        with patch.object(smoke.Database, "start"), self.assertRaisesRegex(RuntimeError, "exact owned"):
            database.start()
        database.commands.run.assert_not_called()
        database.restart.assert_not_called()
        database.sql.assert_not_called()

    def test_dedicated_filters_preserve_every_case_and_refuse_wrong_broad_or_duplicate_requests(self):
        for _, selectors in smoke.MSSQL_DEDICATED_CASES.values():
            expected = list(selectors)
            self.assertEqual(smoke.selected_mssql_cases(None, selectors), expected)
            for selected in expected:
                self.assertEqual(smoke.selected_mssql_cases([selected], selectors), [selected])
            for wrong in [[("culprit-mssql-provider", "native_tests::")], [("culprit-postgres-provider", selectors[0][1])],
                          [expected[0], expected[0]]]:
                with self.assertRaisesRegex(ValueError, "exact native library cases"):
                    smoke.selected_mssql_cases(wrong, selectors)

    def test_wrong_dedicated_filter_refuses_before_any_container_is_started(self):
        with patch.object(sys, "argv", ["smoke-providers.py", "mssql-empty-catalog", "--test", "culprit-mssql-provider", "native_tests::"]), \
             patch.object(smoke.signal, "signal"), patch.object(smoke.Database, "start") as start:
            with self.assertRaisesRegex(ValueError, "exact native library cases"):
                smoke.main()
        start.assert_not_called()

    def test_ordinary_selection_excludes_only_prerequisite_cases_and_keeps_real_sql2022_controls(self):
        database = self.fixture(smoke.Database, "mssql")
        database.test_environment = Mock(return_value={})
        with patch.object(smoke, "run_tests") as tests:
            database.test("culprit-mssql-provider", "native_tests::")
        skips = tests.call_args.kwargs["skip"]
        for name in [smoke.MSSQL_EMPTY_CATALOG_TEST,
                     smoke.MSSQL_SQL2016_TEST]:
            self.assertTrue(any(skip in name for skip in skips))
        for name in [
            "tables::native_tests::owned_full_text_catalog_keeps_no_index_and_denied_null_fields_without_losing_ordinary_tables",
            "tables::native_tests::temporal::owned_system_versioned_table_retains_native_history_finite_and_infinite_configuration_without_cleanup_claims",
            "activity::tempdb::native_tests::native_task_allocations_keep_checked_current_context_without_allocator_or_session_total_inference",
        ]:
            self.assertFalse(any(skip in name for skip in skips))

    def test_ag_default_workload_runs_both_cases_on_existing_roles_and_every_read_on_the_copy_and_explicit_selection_stays_exact(self):
        primary = self.fixture(smoke.Database, "mssql-ag-primary")
        secondary = self.fixture(smoke.Database, "mssql-ag-secondary")
        topology = smoke.SqlServerReplication(primary, secondary, smoke.OWNER_LABEL)
        topology.wait_until_ready = Mock()
        topology.receipt_directories = Mock(return_value={"primary": Path("/private/primary"), "secondary": Path("/private/secondary")})
        for _, database, _ in topology.members:
            database.test = Mock()
        topology.verify()
        for role, database, rows in topology.members:
            self.assertEqual(database.test.call_count, 4 if role == "secondary" else 2)
            self.assertEqual(database.test.call_args_list[0].args, (smoke.PROVIDER_ROSTER, smoke.AG_REPLICATION_TEST))
            self.assertEqual(database.test.call_args_list[1].args, (smoke.PROVIDER_ROSTER, smoke.AG_WORKLOAD_TEST))
            environment = database.test.call_args_list[1].kwargs["environment"]
            self.assertEqual(environment["CULPRIT_MSSQL_REPLICATION_EXPECT_ROLE"], role)
            self.assertEqual(environment["CULPRIT_MSSQL_REPLICATION_EXPECT_ROWS"], str(rows))
            self.assertEqual(environment["CULPRIT_MSSQL_REPLICATION_EXPECT_GROUP"], topology.name)
        every_read = secondary.test.call_args_list[2]
        self.assertEqual(every_read.args, (smoke.PROVIDER_ROSTER, smoke.AG_EVERY_READ_TEST))
        self.assertEqual(every_read.kwargs["environment"], {"CULPRIT_MSSQL_REPLICATION_EXPECT_ROLE": "secondary",
                                                            "CULPRIT_MSSQL_REPLICATION_EXPECT_GROUP": topology.name})
        failover = secondary.test.call_args
        self.assertEqual(failover.args, ("culprit-workspace", smoke.AG_SECONDARY_TEST))
        self.assertEqual(failover.kwargs["environment"]["CULPRIT_MSSQL_AG_PRIMARY_OWNER"], primary.owner)
        topology.verify([(smoke.PROVIDER_ROSTER, smoke.AG_WORKLOAD_TEST)])
        self.assertEqual([database.test.call_count for _, database, _ in topology.members], [3, 5])


class NativeSelection(unittest.TestCase):
    def test_agent_launch_is_explicit_and_its_tests_are_excluded_from_plain_mssql(self):
        fixture = next(fixture for fixture in smoke.FIXTURES if fixture.name == "mssql")
        plain = smoke.Database(fixture)
        agent = smoke.AgentDatabase(smoke.replace(fixture, name="mssql-agent"))
        self.assertNotIn("MSSQL_AGENT_ENABLED", plain.configuration()[0])
        self.assertEqual(agent.configuration()[0]["MSSQL_AGENT_ENABLED"], "true")
        self.assertEqual(agent.configuration()[0]["MSSQL_SA_PASSWORD"], agent.password)
        plain.test_environment = Mock(return_value={})
        dedicated = [smoke.MSSQL_EMPTY_CATALOG_TEST, smoke.MSSQL_SQL2016_TEST, smoke.MSSQL_STOP_MEASUREMENT]
        for selection in ("native_tests::", "jobs::native_tests::"):
            with self.subTest(selection=selection), patch.object(smoke, "run_tests") as run_tests:
                plain.test("culprit-mssql-provider", selection)
                self.assertEqual(run_tests.call_args.kwargs["skip"], dedicated)
        with patch.object(smoke, "run_tests") as run_tests:
            plain.test(smoke.PROVIDER_ROSTER, smoke.MSSQL_NATIVE_CAPTURES)
            self.assertIn(smoke.MSSQL_MARS_CENSUS, run_tests.call_args.kwargs["skip"])
            plain.test(smoke.PROVIDER_ROSTER, smoke.MSSQL_MARS_CENSUS)
            self.assertNotIn(smoke.MSSQL_MARS_CENSUS, run_tests.call_args.kwargs["skip"])

    def test_refused_connection_control_requires_its_explicit_owned_selection(self):
        database = smoke.Database(next(fixture for fixture in smoke.FIXTURES if fixture.name == "mssql"))
        database.test_environment = Mock(return_value={})
        module = smoke.MSSQL_REFUSED_CONNECTION
        selected = smoke.MSSQL_REFUSED_CONNECTION_TEST
        for selection in ("", module, selected):
            with self.subTest(selection=selection), patch.object(smoke, "run_tests") as run_tests:
                database.test(smoke.PROVIDER_ROSTER, selection)
                self.assertEqual(module in run_tests.call_args.kwargs["skip"], selection == "")

    def test_mssql_default_verification_runs_the_native_tests_of_the_provider_once(self):
        self.assertEqual(tests_of("mssql").count(("culprit-mssql-provider", "native_tests::")), 1)

    def test_mssql_broad_selection_runs_writer_sql_without_claiming_strict_writer_qualification(self):
        database = smoke.Database(next(fixture for fixture in smoke.FIXTURES if fixture.name == "mssql"))
        database.test_environment = Mock(return_value={})
        strict = smoke.MSSQL_STRICT_WRITER
        with patch.object(smoke, "run_tests") as run_tests:
            database.test(smoke.PROVIDER_ROSTER, smoke.MSSQL_NATIVE_CAPTURES)
            self.assertIn(strict, run_tests.call_args.kwargs["skip"])
            database.test(smoke.PROVIDER_ROSTER, strict)
            self.assertNotIn(strict, run_tests.call_args.kwargs["skip"])
            database.test("culprit-mssql-provider", "activity::page_targets::writers::sql::native_tests::")
            self.assertNotIn(strict, run_tests.call_args.kwargs["skip"])

    def test_scalar_grant_archive_requires_its_dedicated_fixture(self):
        fixture_type, allowed_cases = smoke.MSSQL_DEDICATED_CASES["mssql-scalar-grant"]
        self.assertIs(fixture_type, smoke.ScalarGrantDatabase)
        selected = smoke.selected_mssql_cases(None, allowed_cases)
        self.assertEqual(selected, [(smoke.PROVIDER_ROSTER, smoke.MSSQL_SCALAR_GRANT_TEST)])
        recipe = next(fixture for fixture in smoke.FIXTURES if fixture.name == "mssql")
        database = fixture_type(smoke.replace(recipe, name="mssql-scalar-grant"))
        database.test_environment = Mock(return_value={})
        with patch.object(smoke, "run_tests") as run:
            database.verify(selected)
            self.assertEqual(run.call_args.args[1:3], (smoke.PROVIDER_ROSTER, smoke.MSSQL_SCALAR_GRANT_TEST))
            self.assertNotIn(smoke.MSSQL_SCALAR_GRANT_TEST, run.call_args.kwargs["skip"])
            run.reset_mock()
            database.test(smoke.PROVIDER_ROSTER, smoke.MSSQL_RELATIONAL_INPUT_TESTS)
            self.assertIn(smoke.MSSQL_SCALAR_GRANT_TEST, run.call_args.kwargs["skip"])

    def test_sql_worker_file_limit_is_inherited_and_restored_even_on_fixture_failure(self):
        for hard, expected in [(smoke.resource.RLIM_INFINITY, 1024), (600, 600)]:
            with self.subTest(hard=hard), patch.object(smoke.resource, "getrlimit", return_value=(256, hard)), \
                    patch.object(smoke.resource, "setrlimit") as limits:
                with self.assertRaises(RuntimeError), smoke.worker_fixture_file_limit():
                    limits.assert_called_once_with(smoke.resource.RLIMIT_NOFILE, (expected, hard))
                    raise RuntimeError("fixture failed")
                self.assertEqual(limits.call_args.args, (smoke.resource.RLIMIT_NOFILE, (256, hard)))

    def test_broad_mysql_provider_selection_stays_on_native_driver_tests(self):
        database = smoke.Database(next(fixture for fixture in smoke.FIXTURES if fixture.name == "mysql"))
        database.test_environment = Mock(return_value={})
        for selection in ("telemetry::native_tests::", "native_tests::"):
            with self.subTest(selection=selection), patch.object(smoke, "run_tests") as run_tests:
                database.test("culprit-mysql-provider", selection)
            self.assertEqual(run_tests.call_args.kwargs["skip"], [smoke.RESTART_TEST])

    def test_postgres_selections_admit_only_requested_optional_modules(self):
        prefix = "telemetry::"
        native = prefix + "native_tests::"
        optional = {native + name + "::" for name in (
            "replication", "jobs", "maintenance_waits", "metadata_queue", "short_blocker", "subscription", "cleanup", "standby_errors",
            "scripted_rows",
        )} | {prefix + "transaction_metadata::native_tests::"}
        cases = [(native, None), ("native_tests::", None), ("", None)]
        cases += [(name, name) for name in optional]
        cases += [(native + "jobs::limits::", native + "jobs::"), (native + "jobs::compatibility::", native + "jobs::")]
        for name in ("postgres", "timescale"):
            database = smoke.Database(next(fixture for fixture in smoke.FIXTURES if fixture.name == name))
            database.test_environment = Mock(return_value={})
            for selection, admitted in cases:
                with self.subTest(fixture=name, selection=selection), patch.object(smoke, "run_tests") as run_tests:
                    database.test(smoke.PROVIDER_ROSTER, selection)
                    self.assertCountEqual(run_tests.call_args.kwargs["skip"], optional - {admitted})

    def test_default_verification_keeps_installed_and_absent_job_cases_on_their_own_fixtures(self):
        for fixture in smoke.FIXTURES:
            selections = [selection for _, selection in tests_of(fixture.name) if "jobs::" in selection]
            expected = {
                "timescale": ["telemetry::native_tests::jobs::compatibility::", "telemetry::native_tests::jobs::limits::"],
                "postgres": ["telemetry::native_tests::jobs::absent::"],
            }.get(fixture.name, [])
            with self.subTest(fixture=fixture.name):
                self.assertEqual(selections, expected)

    def test_mssql_query_history_runs_on_dedicated_empty_catalog_fixture_and_leaves_shared_smoke_workload_intact(self):
        database = smoke.Database(next(fixture for fixture in smoke.FIXTURES if fixture.name == "mssql"))
        history = smoke.MSSQL_QUERY_HISTORY_TEST
        self.assertNotIn("native_tests::", history)
        self.assertEqual(smoke.MSSQL_DEDICATED_CASES["mssql-query-history"], (smoke.QueryHistoryDatabase, ((smoke.PROVIDER_ROSTER, history),)))
        self.assertNotIn((smoke.PROVIDER_ROSTER, history), tests_of("mssql"))
        database.test_environment = Mock(return_value={})
        with patch.object(smoke, "run_tests") as tests:
            smoke.Database.test(database, smoke.PROVIDER_ROSTER, smoke.MSSQL_NATIVE_CAPTURES)
        self.assertIn(history, tests.call_args.kwargs["skip"])

    def test_agent_metadata_success_cannot_hide_a_failed_history_selection(self):
        database = smoke.AgentDatabase(smoke.replace(
            next(fixture for fixture in smoke.FIXTURES if fixture.name == "mssql"), name="mssql-agent"))
        metadata = smoke.MSSQL_AGENT_TESTS + "owned_agent_metadata_source_roundtrips_without_creating_or_executing_jobs"
        history = smoke.MSSQL_AGENT_TESTS + "owned_agent_history_keeps_real_failure_success_and_current_definition_separate_on_the_same_reader"
        database.test = Mock(side_effect=[None, RuntimeError("controlled incomplete Agent execution")])
        with self.assertRaisesRegex(RuntimeError, "incomplete Agent execution"):
            database.verify([(smoke.PROVIDER_ROSTER, metadata), (smoke.PROVIDER_ROSTER, history)])
        self.assertEqual([call.args[1] for call in database.test.call_args_list], [metadata, history])


class ChildProcesses(unittest.TestCase):
    def ready_process(self, ready):
        launch = smoke.subprocess.Popen

        def start(*args, **kwargs):
            process = launch(*args, **kwargs)
            deadline = time.monotonic() + 30
            while not ready.exists():
                if process.poll() is not None or time.monotonic() >= deadline:
                    smoke.Commands.stop(process)
                    for stream in (process.stdin, process.stdout, process.stderr):
                        if stream is not None:
                            stream.close()
                    self.fail("the child fixture did not start")
                time.sleep(0.02)
            return process

        return start

    def test_sql_diagnostics_remain_visible_without_corrupting_native_rows(self):
        diagnostics = io.StringIO()
        with redirect_stderr(diagnostics):
            status, output = smoke.Commands([]).run(
                [sys.executable, "-c", "import sys; print('11.8.9-MariaDB'); print('client warning', file=sys.stderr)"],
                separate_stderr=True)
        self.assertEqual(status, 0)
        self.assertEqual(output, "11.8.9-MariaDB\n")
        self.assertIn("client warning", diagnostics.getvalue())

    def test_separate_failure_diagnostics_are_preserved_and_redacted(self):
        password = "simulated-test-password"
        with redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
            status, output = smoke.Commands([password]).run(
                [sys.executable, "-c", f"import sys; print({password!r}, file=sys.stderr); raise SystemExit(7)"],
                separate_stderr=True)
        diagnostics = io.StringIO()
        with redirect_stdout(diagnostics):
            status, output = smoke.Commands([password]).run(
                [sys.executable, "-c", f"import sys; print({password!r}, file=sys.stderr); raise SystemExit(7)"],
                separate_stderr=True, check=False)
        self.assertEqual(status, 7)
        self.assertEqual(output, "[redacted]\n")
        self.assertNotIn(password, diagnostics.getvalue())

    def test_failures_never_print_disposable_passwords(self):
        password = "simulated-test-password"
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(RuntimeError):
            smoke.Commands([password]).run([sys.executable, "-c", f"print({password!r}); raise SystemExit(7)"])
        self.assertNotIn(password, output.getvalue())
        self.assertIn("[redacted]", output.getvalue())

    def test_timeout_retains_latest_cumulative_streams_and_redacts_heartbeat_names_before_cleanup(self):
        password = "known_secret"
        process = Mock(returncode=0, stdin=io.StringIO(), stdout=io.StringIO(), stderr=io.StringIO())
        process.communicate.side_effect = [
            smoke.subprocess.TimeoutExpired("fixture", 2, output=f"test suite::{password} ...\nentered\n".encode(), stderr=b"warning\n"),
            smoke.subprocess.TimeoutExpired("fixture", 1, output=f"test suite::{password} ...\nentered\njoined {password}\n", stderr=f"warning {password}\n"),
        ]
        output, diagnostics = io.StringIO(), io.StringIO()
        with patch.object(smoke.subprocess, "Popen", return_value=process), \
                patch.object(smoke.Commands, "stop") as stop, \
                patch.object(smoke.time, "monotonic", side_effect=[0, 0, 1, 1, 2, 2]), \
                redirect_stdout(output), redirect_stderr(diagnostics), self.assertRaises(TimeoutError) as raised:
            smoke.Commands([password]).run(["fixture"], input="one original input", timeout=2, check=False)
        self.assertEqual(str(raised.exception), "fixture exceeded its 2s budget")
        self.assertEqual(raised.exception.stdout, "test suite::[redacted] ...\nentered\njoined [redacted]\n")
        self.assertEqual(raised.exception.stderr, "warning [redacted]\n")
        self.assertEqual(output.getvalue().count("entered"), 1, "cumulative snapshots are not appended twice")
        self.assertNotIn(password, output.getvalue() + diagnostics.getvalue() + repr(raised.exception))
        self.assertEqual(diagnostics.getvalue(), "warning [redacted]\n")
        self.assertEqual([call.args[0] for call in process.communicate.call_args_list], ["one original input", None])
        self.assertEqual([call.kwargs["timeout"] for call in process.communicate.call_args_list], [2, 1])
        stop.assert_called_once_with(process)
        self.assertTrue(all(stream.closed for stream in (process.stdin, process.stdout, process.stderr)))

    def test_timeout_output_is_utf8_bounded_after_redaction_including_a_secret_across_the_cut(self):
        password = "known-timeout-password-canary"
        for data in [
            "x" * (smoke.TIMEOUT_OUTPUT_BYTES - 4) + password + " trailing",
            "前" * smoke.TIMEOUT_OUTPUT_BYTES + password,
        ]:
            process = Mock(returncode=-15, stdin=io.StringIO(), stdout=io.StringIO(), stderr=io.StringIO())
            process.communicate.side_effect = smoke.subprocess.TimeoutExpired("fixture", 1, output=data.encode(), stderr=data)
            output, diagnostics = io.StringIO(), io.StringIO()
            with patch.object(smoke.subprocess, "Popen", return_value=process), patch.object(smoke.Commands, "stop"), \
                    patch.object(smoke.time, "monotonic", side_effect=[0, 0, 1, 1]), \
                    redirect_stdout(output), redirect_stderr(diagnostics), self.assertRaises(TimeoutError) as raised:
                smoke.Commands([password]).run(["fixture"], timeout=1)
            for stream in [raised.exception.stdout, raised.exception.stderr]:
                self.assertLessEqual(len(stream.encode("utf-8")), smoke.TIMEOUT_OUTPUT_BYTES)
                self.assertTrue(stream.endswith(smoke.TIMEOUT_OUTPUT_TRUNCATED))
                self.assertNotIn(password[:8], stream)
                self.assertNotIn("\ufffd", stream)
            self.assertNotIn(password, output.getvalue() + diagnostics.getvalue())

    def test_a_deadline_before_communication_reports_no_invented_native_output(self):
        process = Mock(returncode=0, stdin=io.StringIO(), stdout=io.StringIO(), stderr=io.StringIO())
        output, diagnostics = io.StringIO(), io.StringIO()
        with patch.object(smoke.subprocess, "Popen", return_value=process), patch.object(smoke.Commands, "stop") as stop, \
                patch.object(smoke.time, "monotonic", return_value=0), redirect_stdout(output), redirect_stderr(diagnostics), \
                self.assertRaises(TimeoutError) as raised:
            smoke.Commands([]).run(["fixture"], timeout=0)
        self.assertEqual(raised.exception.stdout, "")
        self.assertEqual(raised.exception.stderr, "")
        self.assertEqual(output.getvalue() + diagnostics.getvalue(), "")
        process.communicate.assert_not_called()
        stop.assert_called_once_with(process)

    @unittest.skipUnless(os.name == "posix", "the Docker runner uses POSIX process groups")
    def test_real_timeout_keeps_sanitized_stdout_and_stderr_after_native_progress(self):
        with tempfile.TemporaryDirectory() as directory:
            ready = Path(directory) / "ready"
            password = "real-timeout-password-canary"
            program = "import os,sys,time; from pathlib import Path; print('entered '+os.environ['FIXTURE_SECRET'],flush=True); print('native warning '+os.environ['FIXTURE_SECRET'],file=sys.stderr,flush=True); Path(sys.argv[1]).touch(); time.sleep(60)"
            output, diagnostics = io.StringIO(), io.StringIO()
            with patch.object(smoke.subprocess, "Popen", side_effect=self.ready_process(ready)), \
                    redirect_stdout(output), redirect_stderr(diagnostics), self.assertRaises(TimeoutError) as raised:
                smoke.Commands([password]).run([sys.executable, "-c", program, str(ready)],
                                              env={"FIXTURE_SECRET": password}, separate_stderr=True, timeout=0.1)
            self.assertEqual(raised.exception.stdout, "entered [redacted]\n")
            self.assertEqual(raised.exception.stderr, "native warning [redacted]\n")
            self.assertEqual(output.getvalue(), raised.exception.stdout)
            self.assertEqual(diagnostics.getvalue(), raised.exception.stderr)
            self.assertNotIn(password, output.getvalue() + diagnostics.getvalue() + str(raised.exception))

    @unittest.skipUnless(os.name == "posix", "the Docker runner uses POSIX process groups")
    def test_deadline_terminates_and_reaps_its_process_and_delayed_child_before_raising(self):
        with tempfile.TemporaryDirectory() as directory:
            pids = Path(directory) / "pids"
            program = """
import os, signal, subprocess, sys, time
from pathlib import Path
child_program = "import signal,sys,time; from pathlib import Path; signal.signal(signal.SIGTERM, lambda *_: (time.sleep(.1),Path(sys.argv[1]).touch(),sys.exit(0))); Path(sys.argv[2]).touch(); time.sleep(60)"
child = subprocess.Popen([sys.executable, '-c', child_program, sys.argv[1]+'.settled', sys.argv[1]+'.child-ready'])
def stopped(*_):
    child.wait(timeout=2)
    raise SystemExit(0)
signal.signal(signal.SIGTERM, stopped)
while not Path(sys.argv[1]+'.child-ready').exists():
    time.sleep(.01)
print('before delayed child settlement',flush=True)
with open(sys.argv[1], 'w') as output:
    output.write(f'{os.getpid()} {child.pid}')
time.sleep(60)
"""
            # The assertion exercises cancellation after child ownership is established, independently of OS startup.
            with patch.object(smoke.subprocess, "Popen", side_effect=self.ready_process(pids)):
                with redirect_stdout(io.StringIO()), self.assertRaises(TimeoutError) as raised:
                    smoke.Commands([]).run([sys.executable, "-c", program, str(pids)], timeout=0.1)
            self.assertTrue(Path(str(pids) + ".settled").exists(), "timeout reporting waits for the late child")
            self.assertEqual(raised.exception.stdout, "before delayed child settlement\n")
            for pid in map(int, pids.read_text().split()):
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)


    @unittest.skipUnless(os.name == "posix", "the Docker runner uses POSIX process groups")
    def test_an_interrupt_while_a_command_starts_still_stops_it(self):
        launched = []
        def interrupted_start(*args, launch=smoke.subprocess.Popen, **kwargs):
            launched.append(launch(*args, **kwargs))
            smoke.signal.raise_signal(smoke.signal.SIGTERM)
            return launched[0]
        before = smoke.signal.signal(smoke.signal.SIGTERM, smoke.interrupted)
        self.addCleanup(smoke.signal.signal, smoke.signal.SIGTERM, before)
        with patch.object(smoke.subprocess, "Popen", interrupted_start), self.assertRaises(KeyboardInterrupt):
            smoke.Commands([]).run([sys.executable, "-c", "import time; time.sleep(60)"])
        self.addCleanup(smoke.Commands.stop, launched[0])
        self.assertIsNotNone(launched[0].returncode, "the command still runs")

    @unittest.skipUnless(os.name == "posix", "the existing supervisor uses POSIX process groups")
    def test_outer_termination_reaps_active_work_before_exact_owned_agent_cleanup(self):
        for foreign in (False, True):
            with self.subTest(foreign=foreign), tempfile.TemporaryDirectory() as directory:
                ready = Path(directory) / "ready"
                events = Path(directory) / "events"
                program = r"""
import importlib.util, os, signal, sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]).parent))
spec = importlib.util.spec_from_file_location('owned_agent_supervisor', sys.argv[1])
smoke = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = smoke
spec.loader.exec_module(smoke)
ready, events = Path(sys.argv[2]), Path(sys.argv[3])
foreign = sys.argv[4] == 'foreign'
def event(value):
    with events.open('a') as output:
        output.write(value + '\n')
fixture = smoke.replace(next(value for value in smoke.FIXTURES if value.name == 'mssql'), name='mssql-agent')
database = smoke.AgentDatabase(fixture)
database.start = lambda: None
class DockerCommands:
    def run(self, args, **kwargs):
        if args[:2] == ['docker', 'inspect']:
            event('inspect-exact-name' if args[-1] == database.name else 'wrong-name')
            return 0, 'foreign' if foreign else database.owner
        if args == ['docker', 'unpause', database.name]:
            event('unpause-exact-name')
            return 0, ''
        if args == ['docker', 'rm', '--force', '--volumes', database.name]:
            event('remove-exact-name-and-volumes')
            return 0, ''
        raise RuntimeError('unexpected Docker operation')
database.commands = DockerCommands()
signal.signal(signal.SIGTERM, smoke.interrupted)
worker = "import os, signal, sys, time; from pathlib import Path; signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)); Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(60)"
try:
    with database:
        try:
            smoke.Commands([]).run([sys.executable, '-c', worker, str(ready)])
        finally:
            event('active-worker-settled')
except KeyboardInterrupt:
    event('supervisor-interrupted-after-cleanup')
    raise SystemExit(124)
except RuntimeError:
    event('foreign-owner-refused')
    raise SystemExit(125)
"""
                supervisor = smoke.subprocess.Popen(
                    [sys.executable, "-c", program, str(Path(smoke.__file__).resolve()),
                     str(ready), str(events), "foreign" if foreign else "owned"],
                    stdout=smoke.subprocess.PIPE, stderr=smoke.subprocess.PIPE, text=True,
                    start_new_session=True)
                try:
                    deadline = time.monotonic() + 30
                    while not ready.exists():
                        if supervisor.poll() is not None or time.monotonic() >= deadline:
                            self.fail("the supervised active worker did not establish ownership")
                        time.sleep(0.02)
                    supervisor.send_signal(smoke.signal.SIGTERM)
                    output, diagnostics = supervisor.communicate(timeout=10)
                    self.assertEqual(supervisor.returncode, 125 if foreign else 124, diagnostics)
                    self.assertNotIn("Traceback", diagnostics)
                    expected = ["active-worker-settled", "inspect-exact-name"]
                    expected += (["foreign-owner-refused"] if foreign else [
                        "unpause-exact-name", "remove-exact-name-and-volumes", "supervisor-interrupted-after-cleanup"])
                    self.assertEqual(events.read_text().splitlines(), expected)
                    with self.assertRaises(ProcessLookupError):
                        os.kill(int(ready.read_text()), 0)
                    self.assertEqual(output.count("Removed owned mssql-agent"), 0 if foreign else 1)
                finally:
                    smoke.Commands.stop(supervisor)
                    for stream in (supervisor.stdout, supervisor.stderr):
                        stream.close()


class JoiningACluster(unittest.TestCase):
    """How the second and the third node of the YugabyteDB cluster start, with a `yugabyted` that only says what it is told."""

    def started(self, *ends):
        description = (Path(smoke.ROOT) / "dev/yugabyte/cluster.compose.yml").read_text()
        script = re.search(r"(?ms)^x-join: &join \|\n(.*?)^\n", description)[1].replace("$$", "$").replace("sleep 3", "sleep 0")
        self.assertEqual(description.count("- *join"), 2)
        with tempfile.TemporaryDirectory() as folder:
            node = Path(folder) / "bin/yugabyted"
            node.parent.mkdir()
            said = Path(folder) / "said"
            ends = "".join(f'{number}) echo "{words}"; exit {code};;\n' for number, (words, code) in enumerate(ends, 1))
            node.write_text(f'#!/bin/bash\necho "$@" >> attempts\ncase $(wc -l < attempts | tr -d " ") in\n{ends}esac\n')
            node.chmod(0o755)
            script = script.replace("/tmp/said", str(said))
            done = subprocess.run(["bash", "-c", script, "join", "--advertise_address=culprit-yb-cluster-3"], cwd=folder,
                                  capture_output=True, text=True, timeout=60)
            return done.returncode, (Path(folder) / "attempts").read_text().splitlines(), done.stdout

    def setUp(self):
        if subprocess.run(["tail", "--version"], capture_output=True).returncode:
            self.skipTest("the image has GNU tail, and this system doesn't")

    def test_a_node_asks_again_if_the_first_one_did_not_answer(self):
        silent = ("ERROR: Master node present at culprit-yb-cluster-1:7000 is not reachable.", 1)
        code, attempts, said = self.started(silent, silent, ("Node joined a running cluster", 0))
        self.assertEqual((code, len(attempts)), (0, 3))
        self.assertEqual(set(attempts), {"start --join=culprit-yb-cluster-1 --advertise_address=culprit-yb-cluster-3"})
        self.assertIn("Attempt 2 to join the cluster has failed.", said)
        code, attempts, _ = self.started(*[silent] * 6)
        self.assertEqual((code, len(attempts)), (1, 5))

    def test_every_other_end_of_a_node_is_the_end_of_its_container(self):
        for end in [("ERROR: Failed to start the node.", 1), ("", 137), ("", 0)]:
            code, attempts, _ = self.started(end)
            self.assertEqual((code, len(attempts)), (end[1], 1))


class ClusterOwnership(unittest.TestCase):
    def cluster(self):
        cluster = smoke.YugabyteCluster()
        self.addCleanup(cluster.directory.cleanup)
        cluster.config.write_text("{}")
        cluster.commands = Mock()
        return cluster

    def test_cleanup_refuses_foreign_container_before_compose_down(self):
        cluster = self.cluster()
        cluster.commands.run.side_effect = [(0, "foreign-container\n"), (0, "another-owner\n")]
        with self.assertRaisesRegex(RuntimeError, "ownership label"):
            cluster.close()
        self.assertEqual(cluster.commands.run.call_count, 2)

    def test_interrupted_start_resumes_and_removes_its_own_cluster(self):
        cluster = self.cluster()

        def command(args, **_):
            if args[:2] == ["docker", "ps"]:
                return (0, "owned-container\n")
            if args[:2] == ["docker", "inspect"]:
                return (0, cluster.owner + "\n")
            return (0, "")

        cluster.commands.run.side_effect = command
        with patch.object(cluster, "start", side_effect=KeyboardInterrupt), redirect_stdout(io.StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                with cluster:
                    self.fail("an interrupted start must not enter the fixture")
        calls = [call.args[0] for call in cluster.commands.run.call_args_list]
        self.assertIn(["docker", "unpause", "owned-container"], calls)
        self.assertEqual(calls[-1], cluster.compose("down", "--volumes", "--remove-orphans"))

    def test_a_cluster_that_fails_to_start_shows_what_its_servers_wrote(self):
        """Once `CREATE DATABASE` took two minutes on a cluster that was ready, and nothing in the job said why."""
        for error, asked in [(TimeoutError("120 s"), 3), (KeyboardInterrupt(), 0)]:
            cluster = self.cluster()
            # The nodes may be what doesn't answer. The error that counts is still the first one.
            cluster.commands.run.side_effect = lambda args, **_: (_ for _ in ()).throw(TimeoutError("10 s")) if "exec" in args else (0, "")
            with patch.object(cluster, "start", side_effect=error), redirect_stdout(io.StringIO()):
                with self.assertRaises(type(error)) as raised, cluster:
                    self.fail("a cluster that didn't start must not enter the fixture")
            self.assertIs(raised.exception, error)
            calls = [" ".join(call.args[0]) for call in cluster.commands.run.call_args_list]
            self.assertEqual(sum("pg_stat_activity" in call for call in calls), asked)
            self.assertEqual(sum("yb-*.INFO" in call for call in calls), asked)
            self.assertIn("down --volumes", calls[-1])


class FilesInMemory(unittest.TestCase):
    fixtures = [fixture for fixture in smoke.FIXTURES if smoke.memory_for_files(fixture)]

    def test_the_servers_that_sync_most_keep_their_files_in_memory(self):
        self.assertEqual([fixture.name for fixture in self.fixtures], [
            "postgres", "mysql", "mysql-8.0", "mariadb-10.6", "mariadb-10.11", "mariadb-11.8", "mariadb-12.3", "mysql-9.7", "yugabyte", "yugabyte-2025.2"])

    def test_only_the_test_of_a_restart_needs_the_files_of_its_server_on_disk(self):
        for fixture in self.fixtures:
            provider = f"culprit-{fixture.engine}-provider"
            restart, other = [provider, smoke.RESTART_TEST], [provider, "wire_tests::live_"]
            for tests, expected in [([other], [(True, [other])]), ([restart], [(False, [restart])]),
                                    ([restart, other], [(True, [other]), (False, [restart])])]:
                with self.subTest(fixture=fixture.name, tests=tests):
                    servers = smoke.servers(fixture, tests)
                    self.assertEqual([("--tmpfs" in server.container_options, tests) for _, server, tests in servers], expected)
            for part, server, tests in smoke.servers(fixture, None):
                self.assertEqual("--tmpfs" not in server.container_options, tuple(restart) in tests, part)

    def test_a_server_that_has_to_restart_keeps_its_files_on_disk(self):
        timescale = next(f for f in smoke.FIXTURES if f.name == "timescale")
        replication = smoke.Fixture("pg-repl-primary", "postgres:18.6", "postgres", 5432, "culprit_replication", "postgres")
        for fixture in (timescale, replication):
            self.assertFalse(smoke.Database(fixture).files_in_memory, fixture.name)
        for fixture in smoke.FIXTURES:
            for part, tests in smoke.parts(fixture).items():
                # The tests after it would look for the server at its old port.
                self.assertFalse([test for test in tests[:-1] if smoke.RESTART_TEST in test[1]], (fixture.name, part))

    def test_a_server_with_its_files_in_memory_is_never_restarted(self):
        for fixture in self.fixtures:
            in_memory, on_disk = smoke.Database(fixture), smoke.Database(fixture, files_on_disk=True)
            in_memory.commands = Mock()
            with self.assertRaisesRegex(RuntimeError, "in memory"):
                in_memory.restart()
            in_memory.commands.run.assert_not_called()
            on_disk.commands = Mock()
            on_disk.commands.run.return_value = (0, on_disk.owner)
            on_disk.restart_container()
            self.assertEqual(on_disk.commands.run.call_args.args[0], ["docker", "restart", on_disk.name])


class YugabyteReleases(unittest.TestCase):
    def test_every_release_that_the_statements_are_written_for_has_a_server_and_a_cluster_in_ci(self):
        servers = Path(smoke.ROOT) / "crates/engines/yugabyte/knowledge/src/reads/servers.rs"
        known = re.findall(r'Release \{ name: "([\d.]+)"', servers.read_text(encoding="utf-8"))
        self.assertEqual(sorted(known), sorted(smoke.YUGABYTE_RELEASES.values()))
        self.assertEqual(list(smoke.YUGABYTE_CLUSTERS.values()), list(smoke.YUGABYTE_RELEASES))
        self.assertLessEqual({*smoke.YUGABYTE_RELEASES, *smoke.YUGABYTE_CLUSTERS}, fixtures_in_ci())

    def test_a_server_of_another_release_ends_the_run(self):
        oldest = smoke.fixture_named("yugabyte-2025.2")
        smoke.require_yugabyte_release(oldest, " PostgreSQL 15.12-YB-2025.2.9.1-b0 on x86_64-pc-linux-gnu")
        with self.assertRaisesRegex(RuntimeError, "another release"):
            smoke.require_yugabyte_release(oldest, " PostgreSQL 15.12-YB-2026.1.2.0-b0 on x86_64-pc-linux-gnu")


class YugabyteSelections(unittest.TestCase):
    def setUp(self):
        self.database = smoke.Database(next(f for f in smoke.FIXTURES if f.name == "yugabyte"))
        self.cluster = smoke.YugabyteCluster()
        self.addCleanup(self.cluster.directory.cleanup)

    def test_the_oldest_release_gets_every_test_of_the_newest_one(self):
        self.assertEqual(tests_of("yugabyte-2025.2"), tests_of("yugabyte"))
        with patch.object(smoke, "run_tests"), patch.object(smoke.YugabyteCluster, "start"), \
                patch.object(smoke.YugabyteCluster, "verify") as verify, redirect_stdout(io.StringIO()):
            for name in smoke.YUGABYTE_CLUSTERS:
                group, = smoke.groups(name, None)
                group.run()
        self.assertEqual(len(set(map(str, verify.call_args_list))), 1)

    def selections(self, fixture, selected=None):
        with patch.object(smoke, "run_tests") as run:
            fixture.verify(selected)
        return [(call.args[1], call.args[2], tuple(call.kwargs["skip"])) for call in run.call_args_list]

    def test_the_cluster_runs_its_modules_and_no_other(self):
        # The second one changes the cluster for good.
        modules = [(smoke.PROVIDER_ROSTER, f"real_server::{module}::") for module in ("cluster_tests", "new_server_tests")]
        self.assertEqual([case[:2] for case in self.selections(self.cluster)], modules)
        self.assertFalse(set(modules) & set(tests_of("yugabyte")))

    def test_a_broad_filter_keeps_each_live_module_on_its_own_fixture(self):
        prefix = "real_server::"
        for fixture, modules in ((self.database, ["native_tests", "database_tests"]),
                                 (self.cluster, ["cluster_tests", "new_server_tests"])):
            with self.subTest(fixture=type(fixture).__name__):
                [selection] = self.selections(fixture, [(smoke.PROVIDER_ROSTER, prefix)])
                self.assertEqual(selection[:2], (smoke.PROVIDER_ROSTER, prefix))
                admitted = [name for name in ("native_tests", "database_tests", "cluster_tests", "new_server_tests")
                            if not any(skip in prefix + name + "::" for skip in selection[2])]
                self.assertEqual(admitted, modules)


class TestSelection(unittest.TestCase):
    def run_tests(self, crate, selection, *replies, **options):
        commands = Mock()
        commands.run.side_effect = replies or [(0, "test result: ok. 1 passed")]
        with compiled(smoke.WORKSPACE, smoke.PROVIDER_ROSTER, "culprit-mysql-provider"), redirect_stdout(io.StringIO()):
            smoke.run_tests(commands, crate, selection, {}, **options)
        return commands.run.call_args

    def test_one_build_has_the_programs_and_features_of_all_the_engines(self):
        words = smoke.build_arguments(["postgres", "mysql"])
        self.assertEqual([after for flag, after in zip(words, words[1:]) if flag == "-p"], [
            "culprit-workspace", "culprit-provider-roster", "culprit-postgres-provider", "culprit-mysql-provider"])
        self.assertIn("--lib --test all --features", " ".join(words))
        self.assertEqual(set(words[-1].split(",")), {
            *(f"culprit-workspace/{feature}" for feature in ("store-adx", "recovery-azure", "postgres-native-tests", "mysql-native-tests")),
            "culprit-postgres-provider/native-test-support"})

    def test_only_the_fixture_with_log_files_gets_the_large_program_that_reads_them(self):
        reader = ["-p", smoke.LOG_READER, "--lib", "--features", f"{smoke.LOG_READER}/analytical-delivery"]
        self.assertEqual(smoke.build_arguments(["postgres"], [smoke.LOG_READER]), reader)
        self.assertIn(smoke.LOG_READER, smoke.build_arguments(["postgres"], logs=True))

    def test_somebody_who_names_a_test_only_waits_for_its_crate(self):
        self.assertEqual(smoke.build_arguments(["mssql"], ["culprit-mssql-provider"] * 2), ["-p", "culprit-mssql-provider", "--lib"])
        self.assertEqual(smoke.build_arguments(["mysql"], ["culprit-workspace"])[:5],
                         ["-p", "culprit-workspace", "--lib", "--test", "all"])

    def test_a_live_test_starts_in_the_program_that_holds_it_and_in_the_folder_of_its_crate(self):
        for crate, selection, program in (
                (smoke.WORKSPACE, "live_providers::native_telemetry_", "culprit-workspace/all"),
                (smoke.WORKSPACE, "services::live_native_", "culprit-workspace/all"),
                (smoke.WORKSPACE, smoke.MSSQL_UNSETTLED_TEST, "culprit-workspace/lib"),
                ("culprit-mysql-provider", "read::native_tests::", "culprit-mysql-provider/lib")):
            with self.subTest(selection=selection):
                call = self.run_tests(crate, selection, skip=["slow::"])
                self.assertEqual(call.args[0], [program, selection, "--ignored", "--show-output", "--test-threads=1", "--skip", "slow::"])
                self.assertEqual(call.kwargs["cwd"], f"folder of {crate}")

    def test_a_filter_of_the_roster_selects_only_the_engine_of_the_fixture(self):
        for engine in smoke.ENGINES:
            for selection in ("native_tests::", f"bindings::{engine}::native_tests::"):
                call = self.run_tests(smoke.PROVIDER_ROSTER, selection, engine=engine)
                self.assertEqual(call.args[0][1], f"bindings::{engine}::native_tests::")
        with self.assertRaisesRegex(ValueError, "fixture's engine"):
            self.run_tests(smoke.PROVIDER_ROSTER, "native_tests::")

    def test_a_successful_command_with_zero_cases_is_not_validation(self):
        with self.assertRaisesRegex(RuntimeError, "did not execute any"):
            self.run_tests("culprit-mysql-provider", "missing-case", (0, "test result: ok. 0 passed; 0 failed; 4 filtered out"))

    def test_a_failed_filter_lets_the_others_run_and_fails_its_server_at_the_end(self):
        replies = iter([(101, "test result: FAILED. 3 passed; 1 failed"), (0, "test result: ok. 2 passed; 0 failed")])
        def server():
            for selection in ("first::", "second::"):
                self.run_tests("culprit-mysql-provider", selection, next(replies))
        with self.assertRaises(RuntimeError) as failure:
            smoke.failing_at_the_end(server)()
        self.assertEqual(str(failure.exception), "Failed:\n  culprit-mysql-provider first::")
        self.assertEqual(list(replies), [], "the second filter ran as well")
        smoke.failing_at_the_end(lambda: None)()  # The next server starts without the failures of this one.

    def test_the_build_comes_before_the_first_server_and_a_failed_server_fails_the_script(self):
        steps = Mock()
        steps.build.return_value, steps.pool.return_value = {}, ["mysql, provider"]
        with patch.object(smoke, "test_programs", steps.build), patch.object(smoke, "side_by_side", steps.pool), \
                patch.object(smoke.signal, "signal"), self.assertRaisesRegex(RuntimeError, "Failed: mysql, provider"), \
                patch("sys.argv", ["smoke-providers.py", "--parallel", "3", "mysql", "mariadb-row-owners"]):
            smoke.main()
        self.assertEqual([call[0] for call in steps.mock_calls], ["build", "pool"])
        steps.build.assert_called_once_with(smoke.build_arguments(["mysql"]))
        chosen, lanes = steps.pool.call_args.args
        self.assertEqual(lanes, 3)
        self.assertEqual([(group.name, group.memory) for group in chosen], [
            ("mysql, collector", 2), ("mysql, provider", 2), ("mariadb-row-owners", 1)])


class ServerImages(unittest.TestCase):
    """The images of a job come while it fetches its programs. Nobody would notice a wrong one, only the job would be slower."""

    def test_the_images_of_a_fixture_are_those_that_its_servers_start(self):
        class Started(Exception):
            pass

        for name in [*(fixture.name for fixture in smoke.FIXTURES), *smoke.SPECIAL_FIXTURES]:
            if name in ("clickhouse-source", "postgres-activity-cost") or name in smoke.YUGABYTE_CLUSTERS:
                continue  # They have a script and a compose file of their own, and one compiles first.
            started = set()

            def start(database):
                started.add(database.fixture.image)
                raise Started

            with self.subTest(fixture=name), patch.object(smoke.Database, "start", start), \
                    patch.object(smoke.Commands, "run", return_value=(1, "nothing to remove")), redirect_stdout(io.StringIO()):
                for group in smoke.groups(name, None):
                    with self.assertRaises(Started):
                        group.run()
                self.assertEqual(started, set(smoke.images(name)))
        image, = smoke.images("yugabyte-cluster")
        self.assertIn(image, (Path(smoke.ROOT) / "dev/yugabyte/cluster.compose.yml").read_text())

    def docker(self, present, ends):
        """Docker with these images. A pull ends once its image is in `ends`, which says how."""
        pulls = []

        def pull(arguments, **_):
            pulls.append(arguments[-1])
            process = Mock()
            process.poll = lambda: setattr(process, "returncode", ends.get(arguments[-1])) or process.returncode
            return process

        inspect = lambda arguments, **_: Mock(returncode=int(arguments[-1] not in present))
        docker = patch.multiple(smoke.subprocess, Popen=pull, run=inspect)
        docker.start()
        self.addCleanup(docker.stop)
        return pulls

    def test_each_missing_image_is_pulled_once_and_no_server_starts(self):
        pulls = self.docker({smoke.NEWEST_POSTGRES}, {"mysql:8.4": 0, "clickhouse/clickhouse-server:26.8": 1})
        with patch.object(smoke, "test_programs") as build, patch.object(smoke, "side_by_side") as servers, \
                redirect_stdout(io.StringIO()) as output, \
                patch("sys.argv", ["smoke-providers.py", "--pull", "--parallel", "3", "postgres", "mysql", "mysql-row-owners", "clickhouse-source"]):
            smoke.main()
        self.assertEqual(pulls, ["mysql:8.4", "clickhouse/clickhouse-server:26.8"])
        self.assertRegex(output.getvalue(), "mysql:8.4: here after .*\n.*:26.8: missing after")
        build.assert_not_called()
        servers.assert_not_called()

    def test_images_come_two_at_a_time_in_the_order_of_the_servers(self):
        ends = {}
        pulls = self.docker(set(), ends)
        arriving = smoke.Images(["mysql", "postgres", "mariadb-11.8", "mysql-row-owners"])
        with redirect_stdout(io.StringIO()):
            self.assertFalse(arriving.here(["mysql:8.4"]))
            self.assertEqual(pulls, ["mysql:8.4", smoke.NEWEST_POSTGRES])
            ends[smoke.NEWEST_POSTGRES] = 0
            self.assertTrue(arriving.here([smoke.NEWEST_POSTGRES]))
            self.assertFalse(arriving.here(["mysql:8.4"]))
            self.assertEqual(pulls, ["mysql:8.4", smoke.NEWEST_POSTGRES, "mariadb:11.8"])
            # Whoever starts its server now sees what is wrong.
            ends["mysql:8.4"] = 1
            self.assertTrue(arriving.here(["mysql:8.4"]))
            self.assertFalse(arriving.here([smoke.NEWEST_POSTGRES, "mariadb:11.8"]))


class CompiledPrograms(unittest.TestCase):
    def test_cargo_tells_each_program_and_the_folder_of_its_package(self):
        def artifact(package_id, kind, name, executable, test=True):
            return json.dumps({"reason": "compiler-artifact", "package_id": package_id, "manifest_path": "/repo/some/Cargo.toml",
                               "target": {"kind": [kind], "name": name}, "profile": {"test": test}, "executable": executable})
        lines = [artifact("path+file:///repo/culprit-workspace#0.7.4", "lib", "culprit_workspace", "/target/lib"),
                 artifact("path+file:///repo/culprit-workspace#0.7.4", "test", "all", "/target/all"),
                 artifact("path+file:///repo/mysql/provider#culprit-mysql-provider@0.7.4", "lib", "culprit_mysql_provider", "/target/mysql"),
                 artifact("path+file:///repo/culprit-model#0.7.4", "lib", "culprit_model", None),
                 artifact("path+file:///repo/culprit-macros#0.7.4", "proc-macro", "culprit_macros", "/target/macros"),
                 artifact("path+file:///repo/culprit-cli#0.7.4", "bin", "culprit", "/target/culprit", test=False),
                 json.dumps({"reason": "build-finished", "success": True})]
        with patch.object(telemetry_fixture.subprocess, "run", return_value=Mock(stdout="\n".join(lines))) as cargo:
            programs = telemetry_fixture.test_programs(["-p", "culprit-workspace"])
        self.assertEqual({key: program.path for key, program in programs.items()}, {
            ("culprit-workspace", "lib"): "/target/lib", ("culprit-workspace", "all"): "/target/all",
            ("culprit-mysql-provider", "lib"): "/target/mysql", ("culprit-macros", "lib"): "/target/macros"})
        self.assertEqual({str(program.folder) for program in programs.values()}, {"/repo/some"})
        self.assertEqual(cargo.call_args.args[0][:4], ["cargo", "test", "--locked", "--no-run"])


class SharedPrograms(unittest.TestCase):
    """One build for many jobs. A program without what a job asks for would pass with fewer tests."""
    BUILT = ["-p", "app", "-p", "store", "--lib", "--test", "all", "--features", "app/live,store/write"]

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name).resolve()

    def built(self, programs, arguments=None):
        """The folder that `pack` leaves behind. Each program is a script that writes down how it was started."""
        compiled = {}
        for package, target in programs:
            source = self.folder / f"compiled-{package}-{target}"
            source.write_text(f'#!/bin/sh\necho "{package} {target}: $@ in $(basename "$PWD")" >> {self.folder}/started\n'
                              f'test {package} != broken\n')
            source.chmod(0o755)
            home = self.folder / "repo" / package
            home.mkdir(parents=True, exist_ok=True)
            compiled[package, target] = telemetry_fixture.Program(str(source), home)
        with (patch.object(shared_tests, "ROOT", self.folder / "repo"), redirect_stdout(io.StringIO()),
              patch.object(shared_tests, "test_programs", return_value=compiled), patch.object(subprocess, "run")):
            shared_tests.build(self.folder / "shared", arguments or self.BUILT, copies=True)
        return patch.dict(os.environ, {telemetry_fixture.SHARED: str(self.folder / "shared")})

    def started(self, *arguments):
        with (patch.object(telemetry_fixture, "ROOT", self.folder / "repo"), patch.object(shared_tests, "ROOT", self.folder / "repo"),
              redirect_stdout(io.StringIO())):
            shared_tests.run(list(arguments))
        return (self.folder / "started").read_text().splitlines()

    def test_a_job_gets_the_copies_without_compiling(self):
        with self.built([("app", "lib"), ("app", "all"), ("store", "lib")]), patch.object(telemetry_fixture, "ROOT", Path("/here")):
            programs = telemetry_fixture.test_programs(["-p", "app", "--lib", "--features", "live"])
        self.assertEqual(programs["app", "lib"], (str(self.folder / "shared/app-lib"), Path("/here/app")))
        self.assertEqual(len(programs), 3)

    def test_what_the_shared_build_left_out_is_refused(self):
        with self.built([("app", "lib")]):
            for arguments, missing in ((["-p", "other", "--lib"], "packages: other"), (["-p", "app", "--bins"], "targets: bins"),
                                       (["-p", "app"], f"targets: {telemetry_fixture.EVERY_TARGET}"),
                                       (["-p", "app", "--lib", "--features", "live,tls"], "features: app/tls")):
                with self.assertRaisesRegex(RuntimeError, re.escape(missing)):
                    telemetry_fixture.test_programs(arguments)
        with self.assertRaisesRegex(ValueError, "--release"):
            telemetry_fixture.selection(["--release"])

    def test_a_build_of_every_package_but_some_lacks_only_those(self):
        with self.built([("app", "lib"), ("store", "lib")], ["--workspace", "--exclude", "slow", "--exclude", "large"]):
            self.assertEqual(len(telemetry_fixture.test_programs(["-p", "app", "--lib"])), 2)
            for arguments, missing in ((["-p", "slow"], "packages: slow"), (["--workspace", "--exclude", "large"], "packages: slow")):
                with self.assertRaisesRegex(RuntimeError, re.escape(missing)):
                    telemetry_fixture.test_programs(arguments)
            self.assertEqual(self.started("--workspace", "--exclude", "slow", "--exclude", "large", "--exclude", "store"), ["app lib:  in app"])
        with self.built([("app", "lib")]), self.assertRaisesRegex(RuntimeError, telemetry_fixture.EVERY_PACKAGE):
            telemetry_fixture.test_programs(["--workspace", "--lib"])

    def test_how_the_programs_are_compiled_is_not_what_they_hold(self):
        fast = ["--config", ".cargo/simulated-days.toml"]
        self.assertEqual(telemetry_fixture.selection([*fast, *self.BUILT]), telemetry_fixture.selection(self.BUILT))

    def test_the_chosen_programs_run_in_the_folders_of_their_packages(self):
        with self.built([("app", "lib"), ("app", "all"), ("store", "lib")]):
            self.assertEqual(self.started("-p", "app", "--lib", "--", "reads", "--ignored"), ["app lib: reads --ignored in app"])

    def test_a_program_that_was_not_copied_finds_the_library_of_rust(self):
        with self.built([("app", "lib")]) as _, patch.object(shared_tests, "rust_libraries") as asked:
            self.started("-p", "app", "--lib")
            asked.assert_not_called()
        folder = Path(shared_tests.rust_libraries().popitem()[1].split(os.pathsep)[0])
        self.assertTrue(list(folder.glob("*std-*")), folder)

    def test_the_others_still_run_after_one_has_failed(self):
        with self.built([("broken", "lib"), ("store", "lib")], ["-p", "broken", "-p", "store", "--lib"]):
            with self.assertRaisesRegex(RuntimeError, "Failed: broken lib$"):
                self.started("-p", "broken", "-p", "store", "--lib")
        self.assertIn("store lib:  in store", (self.folder / "started").read_text())

    def test_finished_programs_are_not_built_again(self):
        with patch.dict(os.environ, {telemetry_fixture.SHARED: "somewhere"}), self.assertRaisesRegex(RuntimeError, "nothing to compile"):
            shared_tests.build(self.folder, self.BUILT, copies=False)


@unittest.skipUnless(os.name == "posix", "a group is a forked process")
class SideBySide(unittest.TestCase):
    """The pool as a program of its own, because it answers signals and its groups are processes."""
    PROGRAM = """
import sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from side_by_side import Group, side_by_side, uninterrupted
events = Path(sys.argv[2])
def group(name, memory=1, seconds=0.0, fails=False, waits=None):
    def run():
        (events / f"{name}-started").touch()
        try:
            while waits and not (events / waits).exists():
                time.sleep(0.01)
            time.sleep(seconds)
            print("output of", name)
            if fails:
                raise RuntimeError(f"{name} is broken")
        finally:
            with uninterrupted():
                (events / f"{name}-cleans").touch()
                time.sleep(0.3)
                (events / f"{name}-removed").touch()
    return Group(name, memory, run)
"""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.events = Path(directory.name)

    def start(self, body):
        process = subprocess.Popen([sys.executable, "-B", "-c", self.PROGRAM + body, str(Path(smoke.__file__).parent), str(self.events)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        self.addCleanup(process.communicate)
        self.addCleanup(process.kill)
        return process

    def wait_for(self, name):
        deadline = time.monotonic() + 30
        while not (self.events / name).exists():
            self.assertLess(time.monotonic(), deadline, name)
            time.sleep(0.01)

    def test_a_broken_group_hides_no_other_and_each_output_stays_whole(self):
        # `a` waits until `b` has cleaned up, so they only end when they run at the same time.
        body = "print(side_by_side([group('a', waits='b-removed'), group('b', fails=True), group('c')], {}))"
        output, _ = self.start(body.format(2)).communicate(timeout=60)
        self.assertRegex(output, r"===== b: FAILED after \d+ seconds =====\noutput of b\n(?s:.*)RuntimeError: b is broken")
        for name in "ac":
            self.assertRegex(output, rf"===== {name}: passed after \d+ seconds =====\noutput of {name}\n")
        self.assertTrue(output.endswith("['b']\n"), output)
        output, _ = self.start("print(side_by_side([group('a', fails=True), group('b')], 1))").communicate(timeout=60)
        self.assertRegex(output, r"output of a\n(?s:.*)RuntimeError: a is broken\noutput of b\n\['a'\]\n$")

    def test_a_group_waits_for_the_memory_that_it_needs(self):
        body = """
def alone():
    assert not (events / 'small-started').exists() or (events / 'small-removed').exists()
print(side_by_side([group('small', 6, seconds=0.3), Group('large', 9, alone), Group('larger than all', 20, lambda: None)], 3, memory=14))"""
        output, _ = self.start(body).communicate(timeout=60)
        self.assertTrue(output.endswith("[]\n"), output)

    def test_a_group_that_is_not_ready_lets_the_others_go_first(self):
        body = """
def late():
    assert (events / 'early-removed').exists()
print(side_by_side([Group('late', 1, late, lambda: (events / 'early-removed').exists()), group('early')], 2))"""
        output, _ = self.start(body).communicate(timeout=60)
        self.assertRegex(output, r"early: passed (?s:.*)late: passed (?s:.*)\[\]\n$")

    def test_a_command_in_a_removal_leaves_a_signal_to_its_end(self):
        output, diagnostics = self.start("""
import signal
with uninterrupted():
    with uninterrupted():
        signal.raise_signal(signal.SIGINT)
    print("removed")
print("goes on")""").communicate(timeout=30)
        self.assertEqual(output, "removed\n")
        self.assertIn("KeyboardInterrupt", diagnostics)

    def test_signals_stop_every_group_once_and_nothing_new_starts(self):
        process = self.start("side_by_side([group('works', seconds=60), group('cleans'), group('next')], 2)")
        self.wait_for("works-started")
        self.wait_for("cleans-cleans")
        # `timeout` signals its child and then the whole group of processes.
        process.send_signal(smoke.signal.SIGTERM)
        os.killpg(process.pid, smoke.signal.SIGTERM)
        output, diagnostics = process.communicate(timeout=30)
        self.assertIn("KeyboardInterrupt", diagnostics)
        self.assertEqual(sorted(path.name for path in self.events.glob("*-removed")), ["cleans-removed", "works-removed"], output)
        self.assertFalse((self.events / "next-started").exists())


class GaleraSupervisor(unittest.TestCase):
    def database(self):
        database = smoke.Database(smoke.Fixture("mariadb-galera", "mariadb:11.8-ubi", "mysql", 3306, "culprit_smoke", "root"))
        database.start = Mock()
        database.close = Mock()
        database.owns_container = Mock(return_value=True)
        database.sql = Mock(return_value=(0, f"11.8.9-MariaDB\tculprit-smoke-mysql-{database.owner}\tiFL88RG7XPipmQ5HOnA9iLqJw6w=\n"))
        database.test = Mock()
        return database

    def test_genuine_component_selector_keeps_one_existing_owner_and_no_fixture_sql_mutation(self):
        from mariadb_galera_fixture import MariaDbGalera, GALERA_OPTIONS, NATIVE_SELECTION
        database = self.database()
        with MariaDbGalera(database) as fixture:
            fixture.verify()
        database.close.assert_called_once()
        self.assertEqual(tuple(database.options), GALERA_OPTIONS)
        self.assertIn("--wsrep-cluster-address=gcomm://", GALERA_OPTIONS)
        self.assertEqual(database.sql.call_count, 2)
        self.assertTrue(all(call.kwargs["timeout"] == 5 for call in database.sql.call_args_list))
        self.assertTrue(all(call.args[0].startswith("/* culprit */ SELECT VERSION(),@@hostname,") for call in database.sql.call_args_list))
        self.assertEqual(database.test.call_args.args, ("culprit-provider-roster", NATIVE_SELECTION))
        self.assertEqual(database.test.call_args.kwargs["environment"]["CULPRIT_MARIADB_GALERA_SINGLE_NODE"], "1")

    def test_foreign_container_fails_before_metadata_sql_and_closes_the_same_owner(self):
        from mariadb_galera_fixture import MariaDbGalera
        database = self.database()
        database.owns_container.return_value = False
        with self.assertRaises(RuntimeError):
            with MariaDbGalera(database):
                self.fail("foreign owner entered")
        database.sql.assert_not_called()
        database.close.assert_called_once()

    def test_failed_or_cancelled_native_case_closes_without_later_fixture_sql_or_retries(self):
        from mariadb_galera_fixture import MariaDbGalera
        for failure in [RuntimeError("native failure"), KeyboardInterrupt()]:
            with self.subTest(failure=type(failure).__name__):
                database = self.database()
                database.test.side_effect = failure
                with self.assertRaises(type(failure)):
                    with MariaDbGalera(database) as fixture:
                        fixture.verify()
                database.close.assert_called_once()
                self.assertEqual(database.sql.call_count, 2)
                database.test.assert_called_once()



class MySqlNativeAcceptance(unittest.TestCase):
    def database(self, source, policy):
        fixture = next(fixture for fixture in smoke.FIXTURES if fixture.name == source)
        return smoke.MySqlAcceptanceDatabase(fixture, policy)

    def test_every_policy_runs_its_own_tests_with_its_receipts(self):
        for name, (source, policy) in smoke.MYSQL_ACCEPTANCE_CASES.items():
            with self.subTest(case=name):
                database = self.database(source, policy)
                with patch.object(database, "receipt_environment", return_value={"receipt": "owned"}), \
                     patch.object(database, "test") as execute:
                    database.verify()
                execute.assert_called_once_with("culprit-workspace", policy.selection, environment={"receipt": "owned"})
        self.assertEqual(set(smoke.MYSQL_ACCEPTANCE_CASES), {
            "mysql-automatic-blocking", "mariadb-automatic-blocking", "mysql-metadata-context", "mariadb-metadata-context",
            "mysql-automatic-row-lock", "mariadb-automatic-row-lock",
            "mysql-row-owners", "mariadb-row-owners",
            "mysql-automatic-recovery", "mariadb-automatic-recovery",
            "mysql-settings", "mariadb-settings", "mysql-settings-healthy", "mariadb-settings-healthy",
        })

    def test_other_versions_and_cross_policy_or_unrelated_selectors_refuse_before_receipts_or_test(self):
        for policy in (smoke.MYSQL_AUTOMATIC_BLOCKING, smoke.MYSQL_AUTOMATIC_ROW_LOCK, smoke.MYSQL_ROW_OWNERS, smoke.MYSQL_AUTOMATIC_RECOVERY, smoke.MYSQL_METADATA_CONTEXT, smoke.MYSQL_SETTINGS, smoke.MYSQL_SETTINGS_HEALTHY):
            old = self.database("mysql-8.0", policy)
            with patch.object(old, "receipt_environment") as receipts, patch.object(old, "test") as execute:
                with self.assertRaisesRegex(RuntimeError, "exactly MySQL8.4"):
                    old.verify()
                receipts.assert_not_called()
                execute.assert_not_called()
            selected = self.database("mysql", policy)
            other = smoke.MYSQL_METADATA_CONTEXT if policy == smoke.MYSQL_AUTOMATIC_BLOCKING else smoke.MYSQL_AUTOMATIC_BLOCKING
            for tests in [[("culprit-workspace", "unrelated_test")], [("culprit-mysql-provider", policy.selection)],
                          [("culprit-workspace", policy.selection), ("culprit-workspace", other.selection)]]:
                with self.subTest(policy=policy.name, tests=tests), \
                     patch.object(selected, "receipt_environment") as receipts, patch.object(selected, "test") as execute:
                    with self.assertRaisesRegex(RuntimeError, "explicit library selector"):
                        selected.verify(tests)
                    receipts.assert_not_called()
                    execute.assert_not_called()

    def test_deep_prerequisites_are_explicit_startup_options_on_each_existing_fixture(self):
        for source in ("mysql", "mariadb-11.8"):
            deep = self.database(source, smoke.MYSQL_METADATA_CONTEXT)
            automatic = self.database(source, smoke.MYSQL_AUTOMATIC_BLOCKING)
            self.assertEqual(tuple(deep.options), smoke.MYSQL_METADATA_CONTEXT.startup_options)
            self.assertEqual(automatic.options, list(automatic.fixture.options))
            _, command = deep.configuration()
            self.assertIn("--performance-schema=ON", command)
            self.assertEqual(deep.fixture.options, ())
            self.assertEqual(len(deep.options), 4)
            self.assertTrue(all("loose-" not in option and "%" not in option for option in deep.options))

    def test_deep_seed_never_changes_instrumentation_and_automatic_seed_keeps_its_original_setup(self):
        for source in ("mysql", "mariadb-11.8"):
            for policy in (smoke.MYSQL_AUTOMATIC_BLOCKING, smoke.MYSQL_AUTOMATIC_ROW_LOCK, smoke.MYSQL_ROW_OWNERS, smoke.MYSQL_AUTOMATIC_RECOVERY, smoke.MYSQL_METADATA_CONTEXT, smoke.MYSQL_SETTINGS, smoke.MYSQL_SETTINGS_HEALTHY):
                database = self.database(source, policy)
                database.sql = Mock(return_value=(0, ""))
                database.seed()
                statements = [call.args[0] for call in database.sql.call_args_list]
                changes = [sql for sql in statements if "performance_schema.setup_" in sql]
                self.assertEqual(len(changes), int(policy.seed_current_statements))
                if changes:
                    self.assertEqual(changes, ["UPDATE performance_schema.setup_consumers SET ENABLED='YES' WHERE NAME IN "
                                               "('global_instrumentation','thread_instrumentation','statements_digest','events_statements_current');"])
                self.assertTrue(any("CREATE TABLE" in sql for sql in statements))
                self.assertTrue(any("smoke_reader" in sql for sql in statements))

    def test_each_absent_receipt_directory_is_fresh_private_retained_and_not_an_environment_mutation(self):
        original_mkdtemp = tempfile.mkdtemp
        with tempfile.TemporaryDirectory() as parent:
            def directory(**kwargs):
                return original_mkdtemp(dir=parent, **kwargs)
            roots = []
            for name, (source, policy) in smoke.MYSQL_ACCEPTANCE_CASES.items():
                database = self.database(source, policy)
                output = io.StringIO()
                with patch.dict(os.environ), patch.object(smoke.tempfile, "mkdtemp", side_effect=directory), \
                     patch.object(database, "test") as execute, redirect_stdout(output):
                    os.environ.pop(database.RECEIPT_ENV, None)
                    database.verify()
                    self.assertNotIn(database.RECEIPT_ENV, os.environ)
                root = Path(execute.call_args.kwargs["environment"][database.RECEIPT_ENV])
                roots.append(root)
                self.assertTrue(root.is_dir(), "receipts must survive the verifier returning")
                self.assertEqual(root.stat().st_mode & 0o777, 0o700)
                self.assertIn(str(root), output.getvalue())
                self.assertIn(source, root.name)
                receipt = root / f"{policy.name}-fixture.json"
                self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
                data = json.loads(receipt.read_text())
                self.assertEqual(data["startup_prerequisites"], list(policy.startup_options))
                self.assertEqual(data["native_acceptance"], "not-yet-run")
                self.assertNotIn(database.password, receipt.read_text())
                self.assertNotIn(database.password, output.getvalue())
            self.assertEqual(len(roots), len(set(roots)))

    def test_caller_supplied_receipt_directory_is_passed_unchanged_and_existing_receipt_is_not_overwritten(self):
        database = self.database("mysql", smoke.MYSQL_METADATA_CONTEXT)
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {database.RECEIPT_ENV: directory}), \
                 patch.object(smoke.tempfile, "mkdtemp") as allocate, patch.object(database, "test") as execute, \
                 redirect_stdout(io.StringIO()):
                database.verify()
                self.assertEqual(execute.call_args.kwargs["environment"], {database.RECEIPT_ENV: directory})
                allocate.assert_not_called()
                receipt = Path(directory) / "metadata-context-fixture.json"
                original = receipt.read_bytes()
                with self.assertRaises(FileExistsError):
                    database.verify()
                self.assertEqual(receipt.read_bytes(), original)
                execute.assert_called_once()

    def test_failed_or_cancelled_test_keeps_receipt_location_and_does_not_retry_or_issue_fixture_sql(self):
        for failure in (RuntimeError("native failure"), KeyboardInterrupt()):
            database = self.database("mariadb-11.8", smoke.MYSQL_METADATA_CONTEXT)
            with tempfile.TemporaryDirectory() as directory:
                output = io.StringIO()
                with patch.dict(os.environ, {database.RECEIPT_ENV: directory}), \
                     patch.object(database, "test", side_effect=failure) as execute, patch.object(database, "sql") as sql, \
                     redirect_stdout(output), self.assertRaises(type(failure)):
                    database.verify()
                execute.assert_called_once()
                sql.assert_not_called()
                self.assertIn(directory, output.getvalue())
                self.assertTrue((Path(directory) / "metadata-context-fixture.json").is_file())

    def test_empty_explicit_receipt_directory_refuses_without_starting_a_test(self):
        database = self.database("mysql", smoke.MYSQL_AUTOMATIC_BLOCKING)
        with patch.dict(os.environ, {database.RECEIPT_ENV: ""}), patch.object(database, "test") as execute:
            with self.assertRaisesRegex(RuntimeError, "must not be empty"):
                database.verify()
            execute.assert_not_called()

    def test_cli_routes_all_explicit_cases_through_one_seed_and_owned_context(self):
        for name, (source, policy) in smoke.MYSQL_ACCEPTANCE_CASES.items():
            with self.subTest(case=name), patch.object(sys, "argv", ["smoke-providers.py", name]), \
                 patch.object(smoke.signal, "signal"), patch.object(smoke, "MySqlAcceptanceDatabase") as owner, \
                 redirect_stdout(io.StringIO()):
                smoke.main()
            fixture = next(fixture for fixture in smoke.FIXTURES if fixture.name == source)
            owner.assert_called_once_with(fixture, policy)
            context = owner.return_value
            context.__enter__.assert_called_once()
            context.__enter__.return_value.seed.assert_called_once()
            context.__enter__.return_value.verify.assert_called_once_with(None)
            context.__exit__.assert_called_once()


class MySqlSettingsNativeAcceptance(unittest.TestCase):
    def database(self, source, policy):
        fixture = next(fixture for fixture in smoke.FIXTURES if fixture.name == source)
        return smoke.MySqlAcceptanceDatabase(fixture, policy)

    def test_both_native_products_keep_original_off_on_settings_startup_and_no_extra_native_seed(self):
        for source in ("mysql", "mariadb-11.8"):
            for policy, expected in ((smoke.MYSQL_SETTINGS, "OFF"), (smoke.MYSQL_SETTINGS_HEALTHY, "ON")):
                database = self.database(source, policy)
                database.sql = Mock(return_value=(0, ""))
                database.seed()
                self.assertFalse(any("UPDATE performance_schema" in call.args[0] for call in database.sql.call_args_list))
                self.assertEqual(database.options, list(policy.startup_options))
                database.commands = Mock()
                database.commands.run.return_value = (0, "")
                with patch.object(database, "wait_until_ready"), redirect_stdout(io.StringIO()):
                    database.start()
                create = next(call.args[0] for call in database.commands.run.call_args_list
                              if call.args[0][:2] == ["docker", "create"])
                self.assertIn(f"--slow-query-log={expected}", create)
                self.assertIn("--long-query-time=0.2", create)
                self.assertEqual(policy.expected_slow_query_log, expected)
                self.assertEqual(database.fixture.options, ())

    def test_exact_settings_expectation_is_injected_only_for_the_owned_settings_case(self):
        with tempfile.TemporaryDirectory() as directory:
            for index, policy in enumerate((smoke.MYSQL_SETTINGS, smoke.MYSQL_SETTINGS_HEALTHY, smoke.MYSQL_AUTOMATIC_BLOCKING)):
                root = Path(directory) / str(index)
                database = self.database("mysql", policy)
                with patch.dict(os.environ, {database.RECEIPT_ENV: str(root)}), redirect_stdout(io.StringIO()):
                    environment = database.receipt_environment()
                value = environment.get("CULPRIT_NATIVE_MYSQL_SETTINGS_EXPECTED_SLOW_QUERY_LOG")
                self.assertEqual(value, policy.expected_slow_query_log)
                receipt = json.loads((root / f"{policy.name}-fixture.json").read_text())
                self.assertEqual(receipt["native_acceptance"], "not-yet-run")
                self.assertEqual(receipt["startup_prerequisites"], list(policy.startup_options))


if __name__ == "__main__":
    unittest.main()
