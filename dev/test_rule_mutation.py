"""Which lines count as rules, which changes a report covers and which engine answers can be silenced."""
import unittest

import rule_mutation as mutation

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


def found(lines=None):
    return [(change.line, change.old.strip(), change.new.strip()) for change in
            mutation.changes("rule.rs", SOURCE, lines)]


class Rules(unittest.TestCase):
    def test_comparisons_and_constants_are_rules_but_text_comments_and_tests_are_not(self):
        self.assertEqual(found(), [
            (2, "1_000.5", "3002.5"), (3, "20", "61"),
            (7, ">=", "<"), (7, "&&", "||"), (7, ".is_some()", ".is_none()"),
            (8, "<", ">="), (8, "==", "!="), (8, "||", "&&"),
        ])

    def test_a_test_only_item_hides_none_of_the_rules_after_it(self):
        for item in ("mod tests;", "pub(crate) use other::{\n    a,\n    b,\n};", "fn fixture() -> bool {\n    a > b\n}",
                     "#[path = \"x.rs\"]\nmod other;"):
            source = f"#[cfg(test)]\n{item}\n\nconst BAR: u32 = 2;\n"
            self.assertEqual([change.new for change in mutation.changes("rule.rs", source)], ["7"], item)

    def test_a_report_can_be_limited_to_changed_lines(self):
        self.assertEqual(found({3, 12}), [(3, "20", "61")])

    def test_the_column_points_at_the_text_to_replace(self):
        for change in mutation.changes("rule.rs", SOURCE):
            self.assertTrue(SOURCE.split("\n")[change.line - 1].startswith(change.old, change.column), change)

    def test_changed_lines_come_from_the_new_side_of_the_diff(self):
        diff = "\n".join([
            "--- a/crates/x/src/old.rs", "+++ b/crates/x/src/new.rs",
            "@@ -1,2 +4,3 @@ fn a()", "+one", "@@ -9 +12 @@", "+two", "@@ -20,2 +22,0 @@", "-gone",
            "--- a/crates/x/src/dead.rs", "+++ /dev/null", "@@ -1,5 +0,0 @@", "-gone",
        ])
        self.assertEqual(mutation.changed_lines(diff), {"crates/x/src/new.rs": {4, 5, 6, 12}})

    def test_only_rule_owners_are_measured(self):
        self.assertEqual(mutation.package_of("crates/culprit-checks/src/lock_time.rs"), "culprit-checks")
        self.assertEqual(mutation.package_of("crates/engines/mssql/knowledge/src/hot_rows.rs"), "culprit-mssql")
        self.assertIsNone(mutation.package_of("crates/engines/mssql/provider/src/lib.rs"))
        self.assertIsNone(mutation.package_of("crates/culprit-core/src/lib.rs"))

    def test_every_owner_pattern_still_finds_a_package(self):
        for pattern in mutation.OWNERS:
            self.assertTrue(list(mutation.ROOT.glob(f"{pattern}/Cargo.toml")), pattern)

    def test_the_report_names_what_no_test_noticed(self):
        change, other, broken = list(mutation.changes("rule.rs", SOURCE))[:3]
        text = "\n".join(mutation.report("owner", [(change, "passed"), (other, "noticed"), (broken, "didn't compile")], 9))
        self.assertIn("noticed 1 of 2 rule changes", text)
        self.assertIn("Tried 3 of 9", text)
        self.assertIn("- rule.rs:2 `1_000.5` to `3002.5`", text)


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
            |fact| fact.has_jobs(),
            false
        )
    }

    fn clear(&mut self) {
        ask!(every, self, |fact| RequiredAnswers::clear(fact))
    }
}

impl RequiredAnswers for MysqlFact {
    fn clear(&mut self) {
        self.names.clear();
    }
}

impl RequiredAnswers for SqliteFact {
    fn clear(&mut self) {}
}

macro_rules! ask {
    (every, $($ask:tt)+) => { ask!(@ [Mssql Mysql Sqlite] $($ask)+) };
    (jobs, $($ask:tt)+) => { ask!(@ [Mssql Mysql] $($ask)+) };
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

    def test_nothing_fits_the_type_of_the_answer(self):
        for answer, empty in (("bool", "false"), ("Option<&'a str>", "None"), ("Result<()>", "Ok(())"),
                              ("culprit_model::error::Result<Option<bool>>", "Ok(None)"), ("Result<bool>", None)):
            self.assertEqual(mutation.nothing(answer), empty, answer)
        with self.assertRaises(KeyError):
            mutation.nothing("Verdict")

    def test_every_engine_in_core_has_answers_to_silence(self):
        core = [path.read_text(encoding="utf-8") for path in mutation.ROOT.glob("crates/culprit-core/src/**/*.rs")
                if not mutation.is_test(path.relative_to(mutation.ROOT).as_posix())]
        named = mutation.answered_by(core)
        pairs = [pair for source in core for pair in mutation.silence(source, named)[1]]
        self.assertEqual({engine for engine, _ in pairs},
                         {"clickhouse", "mssql", "mysql", "postgres", "sqlite", "yugabyte"})
        self.assertGreater(len(pairs), 100)


if __name__ == "__main__":
    unittest.main()
