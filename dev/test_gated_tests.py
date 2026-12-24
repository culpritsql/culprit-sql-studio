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
    steps:
      - run: python3 -B dev/smoke-providers.py ${{ matrix.server }}
      # cargo test -p forgotten
      - run: python3 -B dev/smoke-providers.py ${{ matrix.more }}
      - run: |
          cargo test -p app \\
            --lib live::
"""


def package(name, features=None, uses=()):
    return {"name": name, "features": {"default": [], **(features or {})},
            "dependencies": [{"name": other, "features": list(on)} for other, on in uses]}


class GatedTests(unittest.TestCase):
    def forgotten(self, source, command, features=None, others=(), excused=()):
        """The tests of a package `app` with this source that no `command` runs, and the excuses that don't hold."""
        packages = {each["name"]: each for each in (package("app", features), *others)}
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "lib.rs"
            file.write_text(source, encoding="utf-8")
            tests = [gated_tests.Test("app", "lib", *test) for test in gated_tests.tests_in(file)]
        missing, stale = gated_tests.forgotten(tests, gated_tests.steps(packages, [command]),
                                               {("app", name): "a reason" for name in excused})
        return [name for _, name in missing], [name for _, name in stale]

    def test_a_live_test_that_no_step_selects_is_reported(self):
        source = """mod live {
            #[test] #[ignore = "needs a server"] fn reads() {}
            #[test] #[ignore] fn waits() {}
        }"""
        self.assertEqual(self.forgotten(source, "cargo test -p app"), (["live::reads", "live::waits"], []))
        self.assertEqual(self.forgotten(source, "cargo test -p app --lib live:: -- --ignored"), ([], []))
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

    def test_modules_are_followed_as_rust_follows_them(self):
        files = {"lib.rs": 'mod plain;\n#[cfg(test)]\n#[path = "other/place.rs"]\nmod moved;\nmod inline { mod deep; }',
                 "plain.rs": "// #[test] fn comment() {}\nmod child;\nconst TEXT: &str = \"#[test] fn text() {}\";",
                 "plain/child/mod.rs": "#![cfg(unix)]\n#[tokio::test]\nasync fn a() {}",
                 "other/place.rs": "#[test] fn b() {}", "inline/deep.rs": "#[test] fn c() {}"}
        with tempfile.TemporaryDirectory() as directory:
            for name, text in files.items():
                (Path(directory) / name).parent.mkdir(parents=True, exist_ok=True)
                (Path(directory) / name).write_text(text, encoding="utf-8")
            self.assertEqual(sorted(gated_tests.tests_in(Path(directory) / "lib.rs")),
                             [("inline::deep::c", (), False), ("moved::b", ("test",), False),
                              ("plain::child::a", ("unix",), False)])

    def test_a_workflow_line_is_read_once_for_each_value_of_its_matrix(self):
        runner = "python3 -B dev/smoke-providers.py "
        lines = [line for line in gated_tests.workflow_lines(WORKFLOW) if "smoke" in line or "cargo" in line]
        self.assertEqual(lines, [runner + "postgres", runner + "mysql", runner + "mysql-settings mysql-metadata-context",
                                 "cargo test -p app --lib live::"])

    def test_the_runner_says_what_a_fixture_runs_without_starting_anything(self):
        selected = ["--test", "culprit-mssql-provider", "one::test"]
        self.assertEqual(gated_tests.runner_commands(["mssql", *selected])[0][:5],
                         ["--locked", "-p", "culprit-mssql-provider", "--lib", "one::test"])
        commands = [" ".join(command) for command in gated_tests.runner_commands(["mssql-replication"])]
        self.assertTrue(any("native_mssql_readable_secondary" in command for command in commands))

    def test_another_live_script_runs_the_tests_it_names(self):
        source = """
binary = test_binary("app", integration="all", features=("tls",))
run_test(binary, "live::reads", {})
print("no: test")
"""
        self.assertEqual(list(gated_tests.script_commands(source)),
                         [["-p", "app", "--test", "all", "--features", "tls", "--", "--ignored", "--exact", "live::reads"]])

    def test_a_python_test_runs_when_a_workflow_or_a_test_that_runs_names_it(self):
        files = {"test_a": "from test_b import First\nfrom test_c import (\n    Third,\n)\nclass Own(unittest.TestCase):",
                 "test_b": "class First(unittest.TestCase):\nclass Second(unittest.TestCase):",
                 "test_c": "class Third(unittest.TestCase):", "test_d": "class Fourth(unittest.TestCase):",
                 "test_helper": "def launcher(): pass"}
        self.assertEqual(gated_tests.never_run_python(files, "python3 -m unittest discover -s dev -p test_a.py"),
                         [("test_b", "Second"), ("test_d", "Fourth")])


if __name__ == "__main__":
    unittest.main()
