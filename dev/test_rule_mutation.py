"""Which lines count as rules, which changes need a test and which engine answers can be silenced."""
import contextlib
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib
import unittest
from unittest import mock

import rule_mutation as mutation

REAL = {name: getattr(mutation, name) for name in ("build", "run_child", "run_tests")}
SOURCE = '''use a::b;
const LIMIT: f64 = 1_000.5;
pub(crate) const RUNS: usize = 20;
// if old >= limit
#[allow(unused)]
fn rule(a: f64, b: Option<f64>) -> bool {
    if a >= LIMIT && b.is_some() { say("a > b && c") } // was a > 3
    a < 2.0 || a == 3.0
}
#[cfg(test)]
mod tests {
    fn check() { a >= b }
}
'''


def found(lines=None, source=SOURCE):
    changes = list(mutation.changes("rule.rs", source, lines))
    # The column points at the text to replace.
    assert all(source.split("\n")[change.line - 1].startswith(change.old, change.column) for change in changes), changes
    return [(change.line, change.old.strip(), change.new.strip()) for change in changes]


class Rules(unittest.TestCase):
    def test_comparisons_and_constants_are_rules_but_text_comments_and_tests_are_not(self):
        self.assertEqual(found(), [
            (2, "1_000.5", "3002.5"), (3, "20", "61"),
            (7, ">=", "<"), (7, "&&", "||"), (7, ".is_some()", ".is_none()"),
            (8, "<", ">="), (8, "==", "!="), (8, "||", "&&"),
        ])

    def test_a_test_only_item_hides_none_of_the_rules_after_it(self):
        for item in ("mod tests;", "pub(crate) use other::{\n    a,\n    b,\n};", "fn fixture() -> bool {\n    a > b\n}",
                     "#[path = \"x.rs\"]\nmod other;", "mod tests {\n    const LIMIT: u32 = 3;\n}"):
            for only in ("test", 'any(test, feature = "test-support")', 'all(feature = "native-test-support", debug_assertions)'):
                source = f"#[cfg({only})]\n{item}\n\nconst BAR: u32 = 2;\n"
                self.assertEqual([change.new for change in mutation.changes("rule.rs", source)], ["7"], source)

    def test_a_report_can_be_limited_to_changed_lines(self):
        self.assertEqual(found({3, 12}), [(3, "20", "61")])

    def test_a_closure_without_arguments_is_no_rule(self):
        source = "fn a() { f(\n// Why.\n || b(),\n || c(), move || d()); let e = || g();\n e() || h\n// Why.\n || i }"
        self.assertEqual(found(source=source), [(5, "||", "&&"), (7, "||", "&&")])

    def test_multiline_strings_raw_strings_and_block_comments_are_not_rules(self):
        source = ('const SQL: &str = "SELECT 1\nWHERE a > b && c == d\nconst FAKE: u32 = 9;";\n'
                  'fn check(x: i32) -> bool {\n    let raw = r#"x >= 1 || y.is_some()\n && z != 2"#;\n'
                  '    /* x < 0 &&\n       x == 1 */ x > 3 && /* y <= 4 */ raw.len() == 1\n}\n')
        self.assertEqual(found(source=source), [(8, ">", "<="), (8, "==", "!="), (8, "&&", "||")])

    def test_changed_lines_come_from_the_new_side_of_the_diff(self):
        diff = "\n".join([
            "--- a/crates/x/src/old.rs", "+++ b/crates/x/src/new.rs",
            "@@ -1,2 +4,3 @@ fn a()", "+one", "@@ -9 +12 @@", "+two", "@@ -20,2 +22,0 @@", "-gone",
            "--- a/crates/x/src/dead.rs", "+++ /dev/null", "@@ -1,5 +0,0 @@", "-gone",
        ])
        self.assertEqual(mutation.changed_lines(diff), {"crates/x/src/new.rs": {4, 5, 6, 12}})

    def test_the_packages_below_are_built_as_core_builds_them(self):
        self.assertIn("culprit-model/test-support", mutation.features_of_core(mutation.ROOT, "culprit-clickhouse-knowledge"))

    def test_only_rule_owners_are_measured(self):
        named = [mutation.package_of(f"crates/{path}/src/lib.rs") for path in (
            "culprit-checks", "engines/mssql/knowledge", "culprit-pgwire-host",
            "culprit-pgwire", "engines/mssql/provider", "culprit-workspace")]
        self.assertEqual(named, ["culprit-checks", "culprit-mssql", "culprit-pgwire-host", None, None, None])

    def test_every_package_either_answers_for_its_rules_or_says_why_not(self):
        packages = {path.parent.relative_to(mutation.ROOT).as_posix()
                    for path in mutation.ROOT.glob("crates/**/Cargo.toml") if (path.parent / "src").is_dir()}
        patterns = [*mutation.OWNERS, *(pattern for left_out in mutation.LEFT_OUT.values() for pattern in left_out)]
        for package in sorted(packages):
            matching = [pattern for pattern in patterns if Path(package).match(pattern)]
            self.assertEqual(len(matching), 1, f"{package}: name it once, in OWNERS or in LEFT_OUT with the reason")
        for pattern in patterns:
            self.assertTrue(any(Path(package).match(pattern) for package in packages), f"{pattern} finds no package")

    def test_guards_yml_asks_for_each_package_that_the_other_run_leaves_out(self):
        workflow = (mutation.ROOT / ".github/workflows/guards.yml").read_text(encoding="utf-8")
        self.assertEqual(tuple(re.findall(r"--package[ =]([\w-]+)", workflow)), mutation.ON_THEIR_OWN)
        self.assertLessEqual({f"crates/{package}" for package in mutation.ON_THEIR_OWN}, set(mutation.OWNERS))

    def test_every_listed_survivor_is_still_a_rule_and_has_a_reason(self):
        listed = tomllib.loads((mutation.ROOT / mutation.SURVIVORS).read_text(encoding="utf-8"))
        today = {change.rule for rules in mutation.candidates(None, None).values() for change in rules}
        for entry in listed.get("survivor", ()):
            self.assertIn(entry["rule"], today, "this rule is gone: take it out of the list")
        for entry in (entry for entries in listed.values() for entry in entries):
            self.assertTrue(entry["reason"].strip(), entry)


class ChangedRules(unittest.TestCase):
    """A repository with one package, whose tests notice a change only in the rules named TESTED."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root, self.state = Path(temporary.name).resolve(), Path(temporary.name) / "state.json"
        self.rules, self.list = self.root / "crates/culprit-checks/src/lib.rs", self.root / mutation.SURVIVORS
        for path in (self.rules, self.list):
            path.parent.mkdir(parents=True)
        (self.root / "crates/culprit-checks/Cargo.toml").write_text('[package]\nname = "culprit-checks"\n')
        (self.root / ".gitignore").write_text("state.json\n")
        self.enterContext(mock.patch.multiple(
            mutation, ROOT=self.root, run_tests=self.own_tests,
            build=lambda tree, *_, **__: mutation.Program(tree, tree / "tests", [], {"TREE": str(tree)}),
            run_child=lambda *_, **__: subprocess.CompletedProcess([], 0)))
        self.enterContext(mock.patch.dict(mutation.os.environ))
        mutation.os.environ.pop("GITHUB_STEP_SUMMARY", None)
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        self.commit("const TESTED_OLD: u32 = 1;\nconst OLD: u32 = 1;\n")
        self.list.write_text("# Empty\n")
        self.switched_on = self.commit("const TESTED_OLD: u32 = 1;\nconst OLD: u32 = 2;\n")

    def own_tests(self, program, seconds, only=(), variables=None):
        now = Path(program.environment["TREE"], "crates/culprit-checks/src/lib.rs")
        then, now = ([line for line in file.read_text().splitlines() if "TESTED" in line] for file in (self.rules, now))
        return ("passed" if now == then else "noticed"), ""

    def commit(self, rules):
        self.rules.write_text(rules)
        subprocess.run(["git", "add", "-A"], cwd=self.root, check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                        "commit", "-q", "-m", "rules"], cwd=self.root, check=True)
        return mutation.git("rev-parse", "HEAD").strip()

    def run_in_a_copy(self, what, *arguments):
        with contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()):
            with mutation.workplace(self.root) as tree:
                return what(tree, *arguments), output.getvalue()

    def check(self, since=None, state=None, minutes=60, packages=None, lists=None):
        return self.run_in_a_copy(mutation.check_changed, since, packages, state, minutes, lists)

    def allow(self, rule):
        self.list.write_text(f"[[survivor]]\nrule = '''{rule}'''\nreason = \"Only a hint\"\n")

    def test_a_changed_rule_needs_a_test_or_a_reason(self):
        self.commit("const TESTED: u32 = 1;\n")
        self.assertFalse(self.check()[0])
        self.commit("const TESTED: u32 = 1;\nconst FREE: u32 = 5;\n")
        failed, output = self.check()
        self.assertTrue(failed)
        self.assertIn("- crates/culprit-checks/src/lib.rs:2 `5` to `16` in `const FREE: u32 = 5;`", output)
        rule = "crates/culprit-checks/src/lib.rs `5` to `16` in `const FREE: u32 = 5;`"
        self.assertIn(f"rule = '''{rule}'''", output)
        self.allow(rule)
        failed, output = self.check()
        self.assertFalse(failed)
        self.assertIn(": Only a hint", output)

    def test_what_fails_is_asked_for_again_and_is_no_new_starting_point(self):
        needless = "crates/culprit-checks/src/lib.rs `1` to `4` in `const TESTED: u32 = 1;`"
        for rule, reason, said in (("TESTED", needless, "A test notices these now"), ("FREE", "gone", "- .*const FREE")):
            self.allow(reason)
            self.commit(f"const {rule}: u32 = 1;\n")
            self.commit(self.rules.read_text() + "const TESTED_LATER: u32 = 1;\n")
            for _ in range(2):
                failed, output = self.check(state=self.state)
                self.assertTrue(failed)
                self.assertRegex(output, said)
                self.assertEqual(json.loads(self.state.read_text())["since"], self.switched_on)

    def test_rules_that_changed_before_the_check_was_switched_on_are_not_asked_for(self):
        first = mutation.git("rev-list", "--max-parents=0", "HEAD").strip()
        self.assertEqual(mutation.starting_point(first), self.switched_on)
        self.assertFalse(self.check(since=first)[0])
        later = self.commit("const FREE: u32 = 5;\n")
        self.assertEqual(mutation.starting_point("HEAD"), later)
        self.assertEqual(mutation.starting_point(None), self.switched_on)

    def test_what_a_run_left_out_is_named_and_tried_by_the_next_one(self):
        head = self.commit("const TESTED_A: u32 = 1;\nconst TESTED_B: u32 = 2;\nconst TESTED_C: u32 = 3;\n")
        summary = self.root / "summary.md"
        mutation.os.environ["GITHUB_STEP_SUMMARY"] = str(summary)
        for left in (2, 1):
            failed, output = self.check(state=self.state, minutes=0)
            self.assertFalse(failed)
            self.assertEqual(output.split("Not tried yet")[1].count("\n- "), left)
            self.assertIn(f"Remaining rule changes for the next run: {left}.", summary.read_text())
            self.assertNotIn("Not tried yet", summary.read_text())
            self.assertEqual(json.loads(self.state.read_text())["since"], self.switched_on)
        failed, output = self.check(state=self.state, minutes=0)
        self.assertNotIn("Not tried yet", output)
        self.assertEqual(json.loads(self.state.read_text()), {"since": head, "done": {}})

    def test_a_branch_keeps_its_starting_point_and_goes_on_with_what_is_left(self):
        base = self.commit("const TESTED_A: u32 = 1;\n")
        self.commit("const TESTED_A: u32 = 1;\nconst TESTED_B: u32 = 2;\nconst TESTED_C: u32 = 3;\n")
        mutation.os.environ["GITHUB_ACTIONS"] = "true"
        for so_far, tries in ((1, True), (2, True), (2, False)):
            failed, output = self.check(since=base, state=self.state, minutes=0)
            self.assertFalse(failed)
            self.assertIn(f"## culprit-checks: {so_far} of 2 changed rules tried, {2 - so_far} left\n", output)
            self.assertEqual("::warning title=Not every changed rule is tried::" in output, so_far < 2, "a green run says what is left")
            self.assertEqual("noticed 1 of 1 rule changes" in output, tries)
        kept = json.loads(self.state.read_text())
        self.assertEqual((kept["since"], len(kept["done"])), (base, 2))
        self.commit(self.rules.read_text() + "const FREE: u32 = 5;\n")
        failed, output = self.check(since=base, state=self.state)
        self.assertTrue(failed)
        self.assertIn("noticed 0 of 1 rule changes", output)

    def test_main_takes_over_a_rule_that_another_run_tried_in_the_same_file(self):
        rules = "const TESTED_A: u32 = 1;\nconst TESTED_B: u32 = 2;\n"
        self.commit(rules)
        self.check(since="HEAD^", state=self.state)
        tried, lists = self.state.read_text(), Path(self.enterContext(tempfile.TemporaryDirectory()))
        (lists / "17").mkdir()

        def taken_over(text):
            (lists / "17/state.json").write_text(text)
            failed, output = self.check(lists=lists)
            self.assertFalse(failed)
            self.assertEqual("noticed 2 of 2 rule changes" in output, "17: 2 of" not in output, output)
            return re.search(r"17: (.*) rules", output)[1]

        self.assertEqual(taken_over(tried), "2 of its 2")
        self.assertEqual(taken_over(tried.replace("TESTED_", "UNKNOWN_")), "0 of its 2")
        self.assertEqual(taken_over(re.sub(r'": "[0-9a-f]{40}"', '": null', tried)), "0 of its 2")
        for no_list in ("", "[]", "{}", '{"done": ["a rule without its file"]}'):
            self.assertEqual(taken_over(no_list), "0 of its 0")
        self.commit(rules + "// Something else in this file.\n")
        self.assertEqual(taken_over(tried), "0 of its 2")
        # Our own list keeps a rule, and the hash of the file in which it was tried.
        self.state.write_text(tried)
        self.assertIn("2 of 2 changed rules tried, 0 left", self.check(since="HEAD~2", state=self.state)[1])
        self.assertEqual(json.loads(self.state.read_text())["done"], json.loads(tried)["done"])

    def test_a_package_with_a_machine_of_its_own_is_asked_for_there_and_only_there(self):
        (self.root / "dev/rule_mutation.py").write_text('ON_THEIR_OWN = ("culprit-checks",)\n')
        self.commit("const FREE: u32 = 5;\n")
        self.commit("const FREE: u32 = 5;\nconst LATER: u32 = 6;\n")
        with mock.patch.object(mutation, "ON_THEIR_OWN", ("culprit-checks",)):
            _, output = self.check()
            self.assertRegex(output, r"\AEvery rule in this list .*\nThe rules of culprit-checks aren't in this result\.")
            # Its first list begins where it got the machine, not with all the rules that nobody asked for before.
            for since, count in ((self.switched_on, 2), (None, 1)):
                failed, output = self.check(since=since, packages=["culprit-checks"])
                self.assertEqual((failed, f"{count} of {count} changed rules tried, 0 left" in output), (True, True), output)

    def test_two_changes_that_read_the_same_are_both_tried_again_only_in_another_file(self):
        same = "const TESTED: u32 = 1;\n" * 2
        self.commit(same)
        for so_far in (1, 2):
            self.assertIn(f"{so_far} of 2 changed rules tried", self.check("HEAD^", self.state, minutes=0)[1])
        self.commit(f"// Their lines have moved.\n{same}")
        self.assertIn("1 of 2 changed rules tried", self.check("HEAD~2", self.state, minutes=0)[1])

    def test_a_real_build_judges_each_change_in_its_own_copy(self):
        (self.root / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/culprit-checks"]\nresolver = "3"\n')
        (self.root / "Cargo.lock").write_text('version = 4\n\n[[package]]\nname = "culprit-checks"\nversion = "0.0.0"\n')
        self.commit('const TESTED: u32 = 2;\nconst FREE: u32 = 2;\nconst SIZE: usize = 2;\nconst ROW: [u32; 2] = [FREE; SIZE];\n'
                    '#[test]\nfn holds() {\n    assert_eq!((TESTED, ROW.len()), (2, 2));\n'
                    '    assert!(std::fs::read_to_string("src/lib.rs").unwrap().contains(&format!("FREE: u32 = {FREE};")));\n}\n')
        with mock.patch.multiple(mutation, **REAL), contextlib.redirect_stderr(io.StringIO()), mutation.workplace(self.root) as tree:
            (_, tried, _), = mutation.measure(tree, mutation.candidates(self.switched_on, None), 5)
        self.assertEqual({change.text.split(":")[0]: outcome for change, outcome in tried},
                         {"const TESTED": "noticed", "const FREE": "passed", "const SIZE": "didn't compile"})

    def test_tests_that_do_not_compile_say_what_is_wrong_with_them(self):
        said = "   Compiling culprit-checks\nerror[E0308]: mismatched types\n  --> lib.rs:4\n\nCaused by:\n  " + "rustc --extern x " * 999
        with mock.patch.multiple(mutation, build=REAL["build"], features_of_core=lambda *_: "",
                                 run_child=lambda *_, **__: subprocess.CompletedProcess([], 101, "", said)):
            self.assertRaisesRegex(SystemExit, r"\Aerror\[E0308\]: mismatched types\n", mutation.build, self.root, "culprit-checks", 5)

    def test_a_file_has_rules_unless_only_tests_compile_it(self):
        for name in ("shipped", "fixture", "recorded", "recorded/part"):
            (path := self.rules.parent / f"{name}.rs").parent.mkdir(exist_ok=True)
            path.write_text("mod part;\nconst LIMIT: u32 = 2;\n" if name == "recorded" else "const LIMIT: u32 = 2;\n")
        self.commit('mod shipped;\nmod fixture;\n#[cfg(any(test, feature = "native-test-support"))]\n#[allow(unused)]\npub mod recorded;\n')
        self.assertEqual([Path(change.path).name for change in mutation.candidates(None, None)["culprit-checks"]],
                         ["fixture.rs", "shipped.rs"])

    def test_a_random_sample_only_reports(self):
        self.commit("const FREE: u32 = 5;\nconst TESTED: u32 = 1;\n")
        failed, output = self.run_in_a_copy(mutation.report_sample, ["culprit-checks"], 40, "seed", 60)
        self.assertIsNone(failed)
        self.assertRegex(output, r"^### .* noticed 1 of 2 rule changes\n\nTried 2 of 2, picked at random\.")


FACTS = '''impl EngineFact {
    pub(crate) fn statement(&self) -> Option<&str> {
        match self {
            Self::Mysql(fact) => fact.statement(),
            Self::Mssql(fact) => fact.statement(),
            Self::Sqlite(_) => None,
        }
    }

    fn redact(
        &mut self,
        mask: &mut dyn FnMut(&str),
    ) {
        if let Self::Postgres(fact) = self {
            fact.redact(mask);
        }
    }

    pub fn key(&self) -> Result<String> {
        match self {
            Self::Mssql(fact) => fact.key(),
        }
    }

    fn is_known(&self) -> bool {
        self.statement().is_some()
    }

    fn has_jobs(&self) -> bool {
        ask!(
            jobs,
            self,
            |own| own.has_jobs(),
            false
        )
    }

    fn clear(&mut self) {
        ask!(every, self, |fact| RequiredAnswers::<SourceLabels>::clear(fact))
    }
}

impl<Host: ShareRows, Row> RequiredAnswers<Host>
    for MysqlFact<Row> {
    fn clear(&mut self) {
        self.names.clear();
    }
}

impl RequiredAnswers<SourceLabels> for SqliteFact {
    fn clear(&mut self) {}
}

macro_rules! ask_engines {
    (every, [$($union:tt)+], $of:expr, |$fact:ident| $answer:expr) => {
        match $of {
            $($union)+::Mssql($fact) => $answer,
            $($union)+::Mysql($fact) => $answer,
            $($union)+::Sqlite($fact) => $answer,
        }
    };
    // Scheduled work.
    (jobs, [$($union:tt)+], $of:expr, |$fact:ident| $answer:expr, $none:expr) => {
        match $of {
            $($union)+::Mssql($fact) => $answer,
            $($union)+::Mysql($fact) => $answer,
            _ => $none,
        }
    };
}
'''


class Answers(unittest.TestCase):
    def test_every_engine_a_question_names_can_be_silenced_except_where_nothing_is_an_error(self):
        edited, pairs = mutation.silence(FACTS, mutation.answered_by([FACTS]))
        self.assertEqual(pairs, [("mssql", "statement"), ("mysql", "statement"), ("postgres", "redact"),
                                 ("mssql", "has_jobs"), ("mysql", "has_jobs"), ("mysql", "clear")])
        self.assertIn('if crate::silenced(self.engine(), "statement") {\n            return None;', edited)
        self.assertIn('if crate::silenced(self.engine(), "redact") {\n            return ();', edited)
        self.assertEqual(edited.count("crate::silenced"), 4)

    def test_a_list_of_facts_with_nothing_to_hide_is_no_answer(self):
        quiet = "        match self {\n            // Names.\n            Self::A(_) | Self::B { .. } => {}\n            Self::C(_) => {}\n        }\n"
        self.assertTrue(mutation.says_nothing(quiet))
        self.assertTrue(mutation.says_nothing("        // Counts.\n        let OnlyFact::Health(_) = self;\n"))
        self.assertFalse(mutation.says_nothing(quiet.replace("Self::C(_) => {}", "Self::C(point) => point.redact(),")))
        self.assertFalse(mutation.says_nothing("        self.redact_sample();\n"))

    def test_a_silent_answer_needs_a_test_or_a_reason_that_still_holds(self):
        verdicts = {"mssql.redact": True, "sqlite.redact": False}
        self.assertEqual(mutation.unexplained(verdicts, ["sqlite.redact"]), [])
        self.assertRegex("\n".join(mutation.unexplained(verdicts, [])), r"^sqlite\.redact: no test in culprit-core notices")
        for needless in ("mssql.redact", "sqlite.gone"):
            self.assertRegex(*mutation.unexplained(verdicts, ["sqlite.redact", needless]), rf"^{needless}: a test notices it")

    def test_nothing_fits_the_type_of_the_answer(self):
        for answer, empty in (("bool", "false"), ("Option<&'a str>", "None"), ("Result<()>", "Ok(())"),
                              ("culprit_model::error::Result<Option<bool>>", "Ok(None)"), ("Result<bool>", None),
                              ("Result<Vec<ReplacedPart>>", "Ok(Vec::new())")):
            self.assertEqual(mutation.nothing(answer), empty, answer)
        with self.assertRaises(KeyError):
            mutation.nothing("Verdict")

    def test_every_engine_in_core_has_answers_to_silence(self):
        core = [path.read_text(encoding="utf-8") for path in mutation.ROOT.glob("crates/culprit-core/src/**/*.rs")
                if not mutation.is_test(path.relative_to(mutation.ROOT).as_posix())]
        named = mutation.answered_by([*core, *mutation.owners_sources(mutation.ROOT)])
        pairs = [pair for source in core for pair in mutation.silence(source, named)[1]]
        self.assertEqual({engine for engine, _ in pairs},
                         {"clickhouse", "mssql", "mysql", "postgres", "sqlite", "yugabyte"})
        self.assertGreater(len(pairs), 100)


if __name__ == "__main__":
    unittest.main()
