"""The trial runs on a tiny repository whose only guard compares its rules with its list."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import captured_read_trial
import shared_check_trial as trial

LISTED = """
import pathlib, sys
rules = {path.stem for path in pathlib.Path("rules").glob("*.rs")}
missing = rules - set(pathlib.Path(sys.argv[1]).read_text().split())
sys.exit(f"not listed: {missing}" if missing else 0)
"""
STEPS = """
owner = "rules/"
halfway = ["rule"]
generate = ["generate.py"]

[[step]]
name = "rule"
file = "rules/often.rs"
new = "rule.rs"

[[step]]
name = "list"
file = "list.txt"
after = "early"
insert = "often"

[[step]]
name = "label"
file = "labels.txt"
within = "second = ["
after = "early"
insert = "often"
"""
EXPECTED = """
hand_edits = 3

[outside]
"list.txt" = { now = 1, goal = 0 }
"labels.txt" = { now = 1 }

[noticed_by]
"own tests" = "UNNOTICED"
"abandoned halfway" = "listed"
rule = "UNNOTICED"
list = "listed"
label = "UNNOTICED"
generate = "UNNOTICED"
"""


class SharedCheckTrial(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root, self.scratch = Path(temporary.name) / "checkout", Path(temporary.name) / "scratch"
        self.scratch.mkdir()
        self.trial = self.root / "trial"
        for name, text in {
            "rules/early.rs": "", "list.txt": "early\n", "labels.txt": "first = [\nearly\n]\nsecond = [\nearly\n]\n",
            "listed.py": LISTED, "generate.py": "", "trial/trial.toml": STEPS, "trial/expected.toml": EXPECTED,
            "trial/rule.rs": "fn often() {}\n\n#[cfg(test)]\nmod tests {}\n",
        }.items():
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            (self.root / name).write_text(text, encoding="utf-8")
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        self.enterContext(mock.patch.object(trial, "ROOT", self.root))
        self.guards(listed="list.txt")

    def guards(self, **files):
        fast = {name: (sys.executable, "listed.py", file) for name, file in files.items()}
        self.addition = trial.Addition("a rule", self.trial, fast)

    def edit(self, name, old, new):
        path = self.root / name
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new), encoding="utf-8")

    def run_trial(self):
        before = {path: path.read_bytes() for path in self.root.rglob("*") if path.is_file()}
        try:
            with contextlib.redirect_stdout(io.StringIO()) as output:
                return trial.trial_run(self.addition, self.scratch), output.getvalue()
        finally:
            self.assertEqual(list(self.scratch.iterdir()), [], "the scratch copy is left behind")
            self.assertEqual({path: path.read_bytes() for path in self.root.rglob("*") if path.is_file()}, before)

    def test_a_forgotten_step_is_reported_with_the_guard_that_notices_it(self):
        problems, output = self.run_trial()
        self.assertEqual(problems, [])
        self.assertIn("3 hand edits in 3 files. Outside rules/:\n  1 in list.txt (the goal is 0)\n  1 in labels.txt\n",
                      output)
        self.assertRegex(output, r"(?m)^list +listed: not listed: \{'often'\}$")
        self.assertRegex(output, r"(?m)^label +UNNOTICED$")

    def test_a_guard_that_stops_working_fails(self):
        self.edit("listed.py", "sys.exit(", "print(")
        self.assertEqual(sorted(self.run_trial()[0]), [
            "abandoned halfway: listed used to notice this, now nothing does",
            "list: listed used to notice this, now nothing does",
        ])

    def test_a_closed_gap_has_to_leave_the_list(self):
        self.edit("trial/expected.toml", 'list = "listed"', 'list = "UNNOTICED"')
        self.assertEqual(self.run_trial()[0], ["list: listed notices this now, but the list says UNNOTICED"])

    def test_an_addition_without_tests_of_its_own_forgets_none(self):
        self.edit("trial/rule.rs", "#[cfg(test)]\nmod tests {}\n", "")
        self.assertEqual(self.run_trial()[0], ["own tests: only in the list"])

    def test_one_more_necessary_edit_fails_until_it_is_a_step_and_then_until_it_is_allowed(self):
        (self.root / "extra.txt").write_text("early\n", encoding="utf-8")
        self.guards(listed="list.txt", extra="extra.txt")
        with self.assertRaisesRegex(trial.TrialError, "with every step in place, extra still fails.*add the edit"):
            self.run_trial()

        with (self.trial / "trial.toml").open("a", encoding="utf-8") as steps:
            steps.write('\n[[step]]\nname = "extra"\nfile = "extra.txt"\nafter = "early"\ninsert = "often"\n')
        self.assertEqual(sorted(self.run_trial()[0]), [
            "a rule takes 4 hand edits, but the list says 3",
            "extra.txt takes 1 of them, but the list says 0",
            "extra: only in the trial",
        ])

    def test_a_pinned_count_counts_as_an_edit_and_has_to_stay_below_its_anchor(self):
        (self.root / "pin.rs").write_text("let all = checks();\n    assert_eq!(all.len(), 7);\n", encoding="utf-8")
        with (self.trial / "trial.toml").open("a", encoding="utf-8") as steps:
            steps.write('\n[[step]]\nname = "pin"\nfile = "pin.rs"\nafter = "let all = checks();"\npinned = "pin test"\n')
        problems, output = self.run_trial()
        self.assertEqual(problems, ["a rule takes 4 hand edits, but the list says 3",
                                    "pin.rs takes 1 of them, but the list says 0"])
        self.assertRegex(output, r"(?m)^pin +not tried: pin test fails$")
        self.edit("pin.rs", "7", "many")
        with self.assertRaisesRegex(trial.TrialError, r"step pin: expected the line 'let all = checks\(\);' once in pin.rs, "
                                                      "followed by a count"):
            self.run_trial()

    def test_an_anchor_that_moved_names_the_step_and_the_file(self):
        self.edit("labels.txt", "second = [\nearly\n]", "second = [\n]")
        with self.assertRaisesRegex(trial.TrialError, "step label: expected the line 'early' once in labels.txt "
                                                      "inside its block, found it 0 times.*trial.toml"):
            self.run_trial()

    def test_uniquely_reindented_or_commented_anchors_still_match_while_duplicates_fail(self):
        self.edit("labels.txt", "second = [\nearly\n]", "  second = [\n    early\n  ]")
        self.assertEqual(self.run_trial()[0], [])
        self.assertEqual(trial.with_line("    mod a; // note\n", {"name": "m", "file": "lib.rs", "after": "    mod a;",
                                                                  "insert": "    mod b;"}), "    mod a; // note\n    mod b;\n")
        with self.assertRaisesRegex(trial.TrialError, "found it 0 times"):
            trial.with_line("  early\n  early\n", {"name": "list", "file": "list.txt", "after": "early", "insert": "often"})

    def test_what_only_a_build_notices_is_left_to_it(self):
        expected = {"hand_edits": 1, "outside": {}, "noticed_by": {"rule": "compiler"}}
        result = ("a rule", expected, 1, {}, {"rule": trial.UNNOTICED})
        self.assertEqual(trial.differences(*result, builds=("compiler",)), [])
        self.assertEqual(trial.differences(*result), ["rule: compiler used to notice this, now nothing does"])

    def test_the_quick_run_names_what_it_leaves_to_a_build_and_the_full_run_tries_it(self):
        build = json.dumps([sys.executable, "listed.py", "labels.txt"])
        self.edit("trial/trial.toml", "owner =", f'what = "a rule"\nguards = ["listed"]\nbuilds.compiler = {build}\nowner =')
        self.edit("trial/expected.toml", 'label = "UNNOTICED"', 'label = "compiler"')
        with mock.patch.dict(trial.FAST, self.addition.guards):
            quick, full = trial.described(self.trial), trial.described(self.trial, build=True)
        for self.addition, left in ((quick, True), (full, False)):
            problems, output = self.run_trial()
            self.assertEqual(problems, [])
            self.assertEqual("because only a build or a test notices it: label\n" in output, left)

    def test_the_reason_is_the_error_and_not_the_last_line(self):
        self.assertEqual(trial.reason("   Compiling a\nerror: no module `often`\n\nerror: aborting"),
                         "error: no module `often`")
        self.assertEqual(trial.reason("thread 'a' panicked at lib.rs:3:5:\nkeys not in English\nnote: run with"),
                         "keys not in English")
        self.assertEqual(trial.reason("loading\nnot listed"), "not listed")

    def test_a_command_that_runs_no_test_proves_nothing(self):
        for ran, said in (("0 tests", "it ran no test"), ("1 test", "")):
            command = (sys.executable, "-c", f"print('compiled', 'running {ran}', 'test result: ok', sep=chr(10))")
            self.assertEqual(trial.run(command, self.trial), said)


class TodaysSource(unittest.TestCase):
    def test_every_step_still_finds_its_place(self):
        """Needs no scratch copy and no compiler, so a moved line is noticed in the change that moves it."""
        incidents = map(trial.described, ("new_incident_trial/one_engine", "new_incident_trial/all_engines"))
        for addition in (trial.SHARED_CHECK, captured_read_trial.CAPTURED_READ, *incidents):
            with self.subTest(addition.what):
                today, expected = trial.Trial(addition.definition, trial.ROOT), addition.expected()
                self.assertNotEqual(today.files(), today.before)
                left_out = {step["name"] for step in today.steps if "pinned" not in step}
                noticed = expected["noticed_by"]
                also = {"abandoned halfway", *(["generate"] if today.generate else []),
                        *(["own tests"] if today.has_own_tests() else [])}
                self.assertEqual(noticed.keys(), left_out | also)
                edits = trial.edits_outside(today)
                self.assertEqual(trial.differences(addition.what, expected, len(today.steps), edits, noticed), [])


if __name__ == "__main__":
    unittest.main()
