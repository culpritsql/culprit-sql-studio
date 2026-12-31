import tempfile
import unittest
from pathlib import Path

import gated_tests

WORKFLOW = """
    strategy:
      matrix:
        include:
          - { server: postgres, os: linux }
          - server: mysql
            more: "mysql-settings mysql-metadata-context"
          - os: windows-latest
            platform_tests: "-p app"
    steps:
      - run: python3 -B dev/smoke-providers.py ${{ matrix.server }}
      # cargo test -p forgotten
      - run: python3 -B dev/smoke-providers.py ${{ matrix.more }}
      - run: |
          cargo test -p app \\
            --lib live::
      - run: "cargo test ${{ matrix.platform_tests }} -- --skip file::"
"""


def package(name, features=None, uses=()):
    return {"name": name, "features": {"default": [], **(features or {})},
            "dependencies": [{"name": other, "features": list(on)} for other, on in uses]}


def write(folder, files):
    for name, text in files.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text, encoding="utf-8")


class GatedTests(unittest.TestCase):
    def forgotten(self, source, command, features=None, others=(), excused=()):
        """The tests of a package `app` with this source that no `command` runs, and the excuses that don't hold."""
        packages = {each["name"]: each for each in (package("app", features), *others)}
        with tempfile.TemporaryDirectory() as directory:
            write(Path(directory), {"lib.rs": source})
            tests = [gated_tests.Test("app", "lib", *test) for test in gated_tests.tests_in(Path(directory) / "lib.rs")]
        missing, stale = gated_tests.forgotten(tests, gated_tests.steps(packages, [command]),
                                               {("app", name): "a reason" for name in excused})
        return [name for _, name in missing], [name for _, name in stale]

    def test_a_live_test_that_no_step_selects_is_reported(self):
        source = """mod live {
            #[test] #[ignore = "needs a server"] fn reads() {}
            #[test] #[ignore] fn waits() {}
        }"""
        self.assertEqual(self.forgotten(source, "cargo test -p app"), (["live::reads", "live::waits"], []))
        self.assertEqual(self.forgotten(source, "cargo test -p app --bins --test all --lib live:: -- --ignored"), ([], []))
        for selection in ("live:: -- --ignored --skip waits", "-- --ignored --exact live::reads"):
            self.assertEqual(self.forgotten(source, f"cargo test -p app {selection}"), (["live::waits"], []))
        for other in ("-p other", "-p app --test all", "--workspace --exclude app"):
            self.assertEqual(len(self.forgotten(source, f"cargo test {other} -- --ignored")[0]), 2, other)

    def test_an_excuse_needs_a_test_that_exists_and_does_not_run(self):
        source = "#[test] #[ignore] fn slow() {}\n#[test] fn quick() {}"
        self.assertEqual(self.forgotten(source, "cargo test -p app", excused=["slow"]), ([], []))
        self.assertEqual(self.forgotten(source, "cargo test -p app", excused=["slow", "quick", "gone"]),
                         ([], ["gone", "quick"]))

    def test_a_test_behind_a_feature_needs_a_step_that_turns_it_on(self):
        source = '#[cfg(all(test, any(feature = "tls", windows)))]\nmod tests { #[cfg(unix)] #[test] fn reads() {} }'
        gate = source.replace(", windows", "")
        self.assertEqual(self.forgotten(gate, "cargo test -p app", {"tls": []}), (["tests::reads"], []))
        self.assertEqual(self.forgotten(source, "cargo test -p app", {"tls": []}), ([], []), "it may run on Windows")
        for command in ("-p app --features tls", "-p app --features full", "-p app -p cli --features app/tls",
                        "--workspace"):
            others = [package("cli", {}, [("app", ["tls"])])] if command == "--workspace" else [package("cli")]
            self.assertEqual(self.forgotten(gate, f"cargo test {command}", {"tls": [], "full": ["tls"]}, others),
                             ([], []), command)
        without = '#[cfg(not(feature = "tls"))]\n#[test] fn refuses() {}'
        features = {"tls": [], "default": ["tls"]}
        self.assertEqual(self.forgotten(without, "cargo test -p app", features), (["refuses"], []))
        self.assertEqual(self.forgotten(without, "cargo test -p app --no-default-features", features), ([], []))

    def test_a_writer_of_contracts_needs_a_step_that_builds_them(self):
        source = "#[cfg(test)]\n#[ts_rs::writer]\n#[test] fn export_types() {}"
        contracts = [package("culprit-typescript", {"contracts": []})]
        for command, missing in {"-p app": ["export_types"], "-p app -p culprit-typescript": ["export_types"],
                                 "-p app -p culprit-typescript --features culprit-typescript/contracts": []}.items():
            self.assertEqual(self.forgotten(source, f"cargo test {command}", others=contracts), (missing, []), command)

    def test_shared_programs_run_what_cargo_would_run(self):
        source = "#[test] #[ignore] fn waits() {}"
        run = "python3 -B dev/shared_tests.py run"
        self.assertEqual(self.forgotten(source, f"{run} -p app --lib"), (["waits"], []))
        self.assertEqual(self.forgotten(source, f"{run} -p app --lib -- --ignored"), ([], []))
        self.assertEqual(self.forgotten(source, run.replace("run", "pack programs") + " -p app -- --ignored"), (["waits"], []))

    def test_modules_are_followed_as_rust_follows_them(self):
        files = {"lib.rs": 'mod plain;\n#[cfg(test)]\n#[path = "other/place.rs"]\nmod moved;\nmod inline { mod deep; }',
                 "plain.rs": "// #[test] fn comment() {}\nmod child;\nconst TEXT: &str = \"#[test] fn text() {}\";",
                 "plain/child/mod.rs": "#![cfg(unix)]\n#[tokio::test]\nasync fn a() {}",
                 "other/place.rs": "#[test] fn b() {}", "inline/deep.rs": "#[test] fn c() {}"}
        with tempfile.TemporaryDirectory() as directory:
            write(Path(directory), files)
            self.assertEqual(sorted(gated_tests.tests_in(Path(directory) / "lib.rs")),
                             [("inline::deep::c", (), False), ("moved::b", ("test",), False),
                              ("plain::child::a", ("unix",), False)])

    def test_the_short_run_on_windows_has_the_tests_of_each_module_that_asks_for_the_system(self):
        files = {"src/lib.rs": "#[cfg(unix)] fn owner() {}", "src/file.rs": "fn rights() { cfg!(windows); }",
                 "src/plain.rs": "#[cfg(test)] mod tests { #[cfg(unix)] #[test] fn links() {} }",
                 "src/file/tests.rs": "#![cfg(unix)]"}
        tests = [gated_tests.Test("app", "lib", name) for name in ("tests::own", "file::tests::saves", "plain::tests::links")]
        with tempfile.TemporaryDirectory() as directory:
            write(Path(directory), files)
            app = {**package("app"), "manifest_path": f"{directory}/Cargo.toml"}
            for selection, left_out in {"-p cli": ["", "file"], "-p app": [], "-p app -- --skip saves": ["", "file"],
                                        "-p app -- --skip links": [""]}.items():
                step = gated_tests.cargo_test({"app": app}, selection.split())
                self.assertEqual(sorted(name for _, name in gated_tests.untested_modules(app, tests, [step])), left_out, selection)

    def test_a_workflow_line_is_read_once_for_each_value_of_its_matrix(self):
        runner = "python3 -B dev/smoke-providers.py "
        lines = [line for line in gated_tests.workflow_lines(WORKFLOW) if "smoke" in line or "cargo" in line]
        self.assertEqual(lines, [runner + "postgres", runner + "mysql", runner + "mysql-settings mysql-metadata-context",
                                 "cargo test -p app --lib live::", "cargo test -p app -- --skip file::"])
        self.assertEqual(gated_tests.windows_lines(WORKFLOW), lines[-1:])

    def test_the_runner_says_what_a_fixture_runs_without_starting_anything(self):
        packages = {"culprit-workspace": {"features": {"mssql-native-tests": []}, "dependencies": []}}
        steps = gated_tests.runner_steps(packages, ["--parallel", "2", "mssql-replication", "mssql-hadr"])
        [failover] = [step for step in steps if "native_mssql_readable_secondary" in step.filters[0]]
        self.assertEqual((failover.packages, failover.targets, failover.ignored), (("culprit-workspace",), ("lib",), True))
        self.assertEqual(failover.features, {("culprit-workspace", "mssql-native-tests")})
        self.assertEqual({step.packages for step in steps}, {("culprit-workspace",), ("culprit-provider-roster",)})
        self.assertEqual(list(gated_tests.steps({}, ["python3 -B dev/smoke-providers.py --pull mysql > images.log &"])), [])

    def test_another_live_script_runs_the_tests_it_names_or_those_that_the_workflow_chooses(self):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "smoke.py"
            script.write_text('binary = test_binary("app", integration="all")\nTESTS = ("live::reads", "live::writes")\n'
                              'print("no: test")', encoding="utf-8")
            for arguments, names in (["--parallel"], ("live::reads", "live::writes")), (["writes"], ("live::writes",)):
                [step] = gated_tests.script_steps({"app": package("app")}, script, arguments)
                self.assertEqual((step.packages, step.targets, step.filters, step.exact), (("app",), ("all",), names, True))

    def test_each_test_of_a_program_is_in_one_part_also_one_that_a_macro_writes(self):
        part = "python3 -B dev/shared_tests.py run -p app --lib -- "
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            write(folder, {gated_tests.SHARED_LIST: '{"programs": [["app", "lib", "app-lib", ""]]}', "app-lib":
                           '#!/bin/sh\n[ "$4" ] || printf "a::one: test\\na::two: test\\n"\necho "a::live: test"\n'})
            (folder / "app-lib").chmod(0o700)
            for parts, wrong in ((["a:: --skip a::one", "a::one"], {}), (["a::one"], {"two": 0}), (["a::", "a::"], {"one": 2, "two": 2})):
                found = list(gated_tests.not_in_one_part(folder, [part + each for each in parts]))
                self.assertEqual([line.split(" parts")[0] for line in found], [f"app a::{name}: {count}" for name, count in wrong.items()])


if __name__ == "__main__":
    unittest.main()
