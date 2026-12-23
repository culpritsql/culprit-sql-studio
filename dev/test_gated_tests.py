import unittest

import gated_tests


def package(name, features, uses=()):
    return {"name": name, "features": {"default": [], **features},
            "dependencies": [{"name": other, "features": list(on)} for other, on in uses]}


class GatedTests(unittest.TestCase):
    def closed(self, source, features, commands="cargo test --workspace", path="src/lib.rs", others=()):
        packages = [package("app", features), *others]
        return [(name, feature) for name, feature, _ in
                gated_tests.never_run(packages, [("app", path, source)], commands)]

    def test_a_feature_no_job_names_is_reported(self):
        for condition in ('all(test, feature = "tls")', 'all(test, any(feature = "tls", unix))'):
            self.assertEqual(self.closed(f"#[cfg({condition})]\nmod tests;", {"tls": []}), [("app", "tls")])
        gate = '#[cfg(feature = "tls")]\nmod raw;'
        self.assertEqual(self.closed(gate, {"tls": []}, path="tests/all.rs"), [("app", "tls")])
        self.assertEqual(self.closed(gate, {"tls": []}), [], "product code is no test")

    def test_a_command_a_default_or_a_dependency_turns_it_on(self):
        gate = '#[cfg(all(test, feature = "tls"))]\nmod tests;'
        self.assertEqual(self.closed(gate, {"tls": []}, "cargo test -p app --features tls"), [])
        self.assertEqual(self.closed(gate, {"tls": [], "native-tls": []}, "cargo test --features native-tls"),
                         [("app", "tls")])
        self.assertEqual(self.closed(gate, {"tls": [], "default": ["tls"]}), [])
        self.assertEqual(self.closed(gate, {"tls": []}, others=[package("cli", {}, [("app", ["tls"])])]), [])
        self.assertEqual(self.closed(gate, {"tls": []}, "--features full",
                                     others=[package("cli", {"full": ["app?/tls"]})]), [])

    def test_a_test_that_needs_the_feature_off_is_not_gated_by_it(self):
        self.assertEqual(self.closed('#[cfg(all(test, not(feature = "tls")))]\nmod tests;', {"tls": []}), [])

    def test_a_python_test_runs_when_a_workflow_or_a_test_that_runs_names_it(self):
        files = {"test_a": "from test_b import First\nfrom test_c import (\n    Third,\n)\nclass Own(unittest.TestCase):",
                 "test_b": "class First(unittest.TestCase):\nclass Second(unittest.TestCase):",
                 "test_c": "class Third(unittest.TestCase):", "test_d": "class Fourth(unittest.TestCase):",
                 "test_helper": "def launcher(): pass"}
        self.assertEqual(gated_tests.never_run_python(files, "python3 -m unittest discover -s dev -p test_a.py"),
                         [("test_b", "Second"), ("test_d", "Fourth")])


if __name__ == "__main__":
    unittest.main()
