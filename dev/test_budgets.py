"""A limit only goes down, whichever way someone tries to raise it."""
from contextlib import redirect_stdout
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import budgets


class BudgetHistory(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "repo"
        (self.root / "dev").mkdir(parents=True)
        (self.root / "crates/clock/src").mkdir(parents=True)
        self.git("init", "-q", "-b", "main")
        self.guard(10)
        self.clocks(2)
        self.commit(guard=10, clocks=2)

    def git(self, *args):
        identity = ["-c", "user.name=Test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", "-C", str(self.root), *identity, *args], check=True, capture_output=True)

    def guard(self, lines):
        (self.root / "dev/check-boundaries.py").write_text("#\n" * lines)

    def clocks(self, files):
        for old in (self.root / "crates/clock/src").glob("*.rs"):
            old.unlink()
        for index in range(files):
            (self.root / f"crates/clock/src/clock{index}.rs").write_text("DateTime::parse_from_rfc3339(text)\n")

    def budget(self, guard, clocks, loosened=""):
        limits = "".join(f"{name} = {value}\n" for name, value in
                         (("clock-files", 0), ("guard-lines", guard), ("name-lookups", 0),
                          ("timestamp-files", clocks)) if value is not None)
        (self.root / budgets.BUDGET).write_text(f"[limits]\n{limits}[loosened]\n{loosened}")

    def commit(self, **limits):
        self.budget(**limits)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "Change")

    def check(self):
        output = io.StringIO()
        with redirect_stdout(output):
            failed = budgets.main(self.root)
        return failed, output.getvalue()

    def assertRefused(self, *words):
        failed, output = self.check()
        self.assertTrue(failed, output)
        for word in words:
            self.assertIn(word, output)

    def test_exact_counts_pass(self):
        self.assertEqual(self.check(), (False, "clock-files 0, guard-lines 10, name-lookups 0, timestamp-files 2\n"))

    def test_growth_and_unclaimed_improvement_both_fail(self):
        self.guard(11)
        self.clocks(1)
        self.assertRefused("guard-lines: 11 now, and the limit is 10.", "timestamp-files: down to 1.")

    def test_a_new_file_counts_before_it_is_committed(self):
        (self.root / "crates/clock/src/another.rs").write_text("Rfc3339\n")
        self.assertRefused("timestamp-files: 3 now")

    def test_each_lookup_by_name_counts(self):
        source = self.root / "crates/culprit-workspace/src"
        source.mkdir(parents=True)
        (source / "read.rs").write_text(
            "fn read() { a.saved_route(name)?; a.optional_saved_route(&name)?; a.capture_saved_route(name, row)?; }\n"
            '#[test]\nfn reads() { a.saved_route("shop"); }\n')
        self.assertRefused("name-lookups: 2 now, and the limit is 0.")

    def test_each_way_to_read_a_clock_counts(self):
        source = self.root / "crates/clock/src"
        for reader in ('NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S")', "NaiveDate::from_ymd_opt(year, 1, 1)",
                       "let era = days.div_euclid(146_097);", "let days = days + 719468;"):
            with self.subTest(reader):
                (source / "reader.rs").write_text(reader)
                self.assertRefused("clock-files: 1 now, and the limit is 0.")
        (source / "reader.rs").write_text("NaiveDate::from_ymd_opt(1900, 1, 1); serde_json::from_str(text);")
        self.assertFalse(self.check()[0])

    def test_tests_do_not_count(self):
        (self.root / "crates/clock/src/clock_tests.rs").write_text("Rfc3339\n")
        (self.root / "crates/clock/tests").mkdir()
        (self.root / "crates/clock/tests/reads.rs").write_text("Rfc3339\n")
        self.assertFalse(self.check()[0])

    def test_a_raise_still_fails_after_it_is_committed(self):
        self.guard(12)
        self.commit(guard=12, clocks=2)
        self.assertRefused("the limit is 12, but it was 10 before")
        (self.root / "README").write_text("later")
        self.commit(guard=12, clocks=2)
        self.assertRefused("the limit is 12, but it was 10 before")

    def test_the_lowest_limit_counts_not_the_first(self):
        self.guard(8)
        self.commit(guard=8, clocks=2)
        self.guard(10)
        self.commit(guard=10, clocks=2)
        self.assertRefused("the limit is 10, but it was 8 before")

    def test_deleting_and_restoring_the_file_does_not_reset_it(self):
        (self.root / budgets.BUDGET).unlink()
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "Drop")
        self.guard(12)
        self.commit(guard=12, clocks=2)
        self.assertRefused("the limit is 12, but it was 10 before")

    def test_a_limit_cannot_disappear(self):
        self.budget(guard=None, clocks=2)
        self.assertRefused("guard-lines: add its limit")
        with patch.dict(budgets.COUNTS):
            del budgets.COUNTS["guard-lines"]
            self.assertRefused("guard-lines: this limit was removed")

    def test_loosening_needs_a_reason_and_is_always_printed(self):
        self.guard(12)
        self.budget(guard=12, clocks=2, loosened='guard-lines = { to = 12 }\n')
        self.assertRefused("needs a reason")
        self.budget(guard=12, clocks=2, loosened='guard-lines = { to = 12, reason = "New rule" }\n')
        failed, output = self.check()
        self.assertFalse(failed, output)
        self.assertIn("LOOSENED guard-lines: New rule", output)
        self.guard(13)
        self.budget(guard=13, clocks=2, loosened='guard-lines = { to = 12, reason = "New rule" }\n')
        self.assertRefused("the limit is 13, but it was 12 before")

    def test_an_unreadable_old_version_does_not_break_the_check_for_good(self):
        (self.root / budgets.BUDGET).write_text("[limits\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "Break")
        self.commit(guard=10, clocks=2)
        self.assertFalse(self.check()[0])

    def test_a_shallow_checkout_is_refused(self):
        self.guard(9)
        self.commit(guard=9, clocks=2)
        shallow = self.root.parent / "shallow"
        subprocess.run(["git", "clone", "-q", "--depth", "1", self.root.as_uri(), str(shallow)], check=True)
        with self.assertRaisesRegex(SystemExit, "full history"):
            budgets.main(shallow)


if __name__ == "__main__":
    unittest.main()
