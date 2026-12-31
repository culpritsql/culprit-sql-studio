import contextlib
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import repository_checks

GOOD = """import unittest


class Works(unittest.TestCase):
    def test_it(self):
        pass
"""


class RepositoryChecks(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        subprocess.run(["git", "init", "--quiet"], cwd=self.root, check=True)
        (self.root / "dev").mkdir()

    def add(self, name, text):
        # Modules stay loaded in this process, so each test uses file names of its own.
        (self.root / "dev" / name).write_text(text, encoding="utf-8")

    def result(self, *arguments, checks=None):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            failed = repository_checks.main([*arguments], self.root, checks or {})
        return failed, output.getvalue()

    def test_a_new_file_runs_without_being_registered(self):
        self.add("test_runner_new.py", GOOD)
        failed, output = self.result()
        self.assertFalse(failed)
        self.assertRegex(output, r"ok +\d+ s  dev/test_runner_new\.Works\n")

    def test_a_failure_is_named_and_shown_while_the_others_still_run(self):
        self.add("test_runner_good.py", GOOD)
        self.add("test_runner_bad.py", GOOD.replace("Works", "Breaks").replace("pass", "self.fail('the reason')"))
        failed, output = self.result(checks={"a check": ("git", "no-such-command")})
        self.assertTrue(failed)
        self.assertIn("the reason", output)
        self.assertRegex(output, r"ok +\d+ s  dev/test_runner_good\.Works\n")
        last = output.splitlines()[-1]
        self.assertTrue(last.startswith("2 of 3 failed: "), last)
        self.assertIn("a check", last)
        self.assertIn("dev/test_runner_bad.Breaks", last)

    def test_a_check_that_hangs_is_stopped_and_named(self):
        with mock.patch.object(repository_checks, "LONGEST", 1):
            failed, output = self.result(checks={"endless": (sys.executable, "-c", "import time; print('began', flush=True); time.sleep(60)")})
        self.assertTrue(failed)
        self.assertRegex(output, r"(?s)=== endless\n.* timed out after 1s\nbegan\n.*1 of 1 failed: endless")

    def test_no_run_leaves_files_behind_and_none_deletes_those_of_another(self):
        with mock.patch.object(tempfile, "tempdir", str(self.root)):
            (killed := self.root / "culprit-checks-killed").mkdir()
            (killed / "in-use").touch()
            with repository_checks.scratch_folder() as used:
                _, output = self.result(checks={"writes": (sys.executable, "-c", "import tempfile; exit(tempfile.mkdtemp())")})
                self.assertEqual(sorted(self.root.glob("culprit-checks-*")), [Path(used)])
            self.assertRegex(output, rf"=== writes\n{self.root}/culprit-checks-\w+/")
            self.assertEqual(list(self.root.glob("culprit-checks-*")), [])

    def test_a_class_that_another_file_imports_runs_once(self):
        self.add("test_runner_owner.py", GOOD)
        self.add("test_runner_borrower.py", "from test_runner_owner import Works\n" + GOOD.replace("Works", "Own"))
        _, output = self.result("--list")
        self.assertEqual(output.split(), ["dev/test_runner_borrower.Own", "dev/test_runner_owner.Works"])

    def test_the_test_that_compiles_core_starts_first(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            repository_checks.main(["--list"])
        self.assertEqual(output.getvalue().splitlines()[0], f"dev/{repository_checks.FIRST}")

    def test_a_file_that_cannot_be_loaded_fails(self):
        self.add("test_runner_broken.py", "import no_such_module\n")
        failed, output = self.result()
        self.assertTrue(failed)
        self.assertIn("no_such_module", output)
        self.assertIn("1 of 1 failed: dev/test_runner_broken", output)

    def test_a_filter_without_a_match_is_an_error(self):
        self.add("test_runner_other.py", GOOD)
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.result("typo")
