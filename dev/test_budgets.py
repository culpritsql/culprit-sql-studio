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
            (self.root / f"crates/clock/src/clock{index}.rs").write_text("Time::parse_from_str(text)\n")

    def budget(self, guard, clocks, loosened=""):
        values = {"check-names-as-text": 0, "clock-files": clocks, "credentials-outside-secret": 0, "cut-lists": 0,
                  "guard-lines": guard, "name-lookups": 0, "one-engine-code": 0, "one-engine-lines": 0, "one-engine-questions": 0, "one-engine-settings": 0, "swallowed-reads": 0}
        limits = "".join(f"{name} = {value}\n" for name, value in values.items() if value is not None)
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
        self.assertEqual(self.check(), (False, "check-names-as-text 0, clock-files 2, credentials-outside-secret 0, cut-lists 0, "
                                               "guard-lines 10, name-lookups 0, one-engine-code 0, one-engine-lines 0, one-engine-questions 0, "
                                               "one-engine-settings 0, secret-openings 0, swallowed-reads 0\n"))

    def test_growth_and_unclaimed_improvement_both_fail(self):
        self.guard(11)
        self.clocks(1)
        self.assertRefused("guard-lines: 11 now, and the limit is 10.", "clock-files: down to 1.")

    def test_a_deleted_guard_leaves_some_room_for_the_next_one(self):
        with patch.dict(budgets.ROOM, {"guard-lines": 3}):
            self.guard(7)
            self.assertFalse(self.check()[0])
            self.guard(6)
            self.assertRefused("guard-lines: down to 6. Lower the limit from 10")

    def test_trials_and_the_tests_of_guards_count_as_guards(self):
        for name in ("test_check_boundaries.py", "test_budgets.py", "oak_trial.py", "warehouse-read-boundary.py"):
            (self.root / "dev" / name).write_text("#\n" * 5)
        for name in ("refresh-demo.py", "smoke-oak.py", "test_smoke_oak.py"):
            (self.root / "dev" / name).write_text("#\n" * 5)
        self.assertRefused("guard-lines: 30 now, and the limit is 10.")

    def test_a_new_file_counts_before_it_is_committed(self):
        (self.root / "crates/clock/src/another.rs").write_text("Time::parse_from_str(text)\n")
        self.assertRefused("clock-files: 3 now")

    def test_each_lookup_by_name_counts(self):
        source = self.root / "crates/culprit-workspace/src"
        source.mkdir(parents=True)
        (source / "read.rs").write_text(
            "fn read() { a.saved_route(name)?; a.optional_saved_route(&name)?; a.capture_saved_route(name, row)?; }\n"
            '#[test]\nfn reads() { a.saved_route("shop"); }\n')
        self.assertRefused("name-lookups: 2 now, and the limit is 0.")

    def test_a_failed_read_that_looks_empty_counts(self):
        source = self.root / "crates/engines/shop/knowledge/src"
        source.mkdir(parents=True)
        (source / "reads.rs").write_text(
            "fn reads() { query(conn, SQL).await.unwrap_or_default(); query(conn, SQL)\n    .await\n"
            "    .unwrap_or_default(); coverage.read_rows(&TRIGGERS, query(conn, SQL).await).unwrap_or_default();\n"
            "    query_one(conn, SQL).await.ok().flatten(); }\n")
        self.assertRefused("swallowed-reads: 3 now, and the limit is 0.")

    def test_every_way_to_drop_a_failed_read_counts(self):
        source = self.root / "crates/engines/shop/knowledge/src"
        source.mkdir(parents=True)
        dropped = ("if let Ok(rows) = query(conn, SQL).await { }", "let Ok(Some((a, b))) = keys(conn).await else { return };",
                   "if wanted && let Ok(rows) = query(conn, |r| r == 1).await && !rows.is_empty() { }",
                   "query(conn, SQL)\n    .await\n    .unwrap_or(false);", "query(conn, SQL).await.unwrap_or_else(|_| Vec::new());",
                   "query(conn, SQL).await.map_or(0, |rows| rows.len());", "query(conn, SQL).await.map_or_else(|_| 0, count);",
                   "query(conn, SQL).await.is_ok_and(|rows| rows.is_empty());", "query(conn, SQL).await.into_iter().flatten();")
        kept = ("let Ok(rows) = query(conn, SQL).await? else { return };", "query(conn, SQL).await.map(Some)?;",
                "timeout(budget, work).await.unwrap_or_else(|_| Err(timed_out()));", "let Ok(number) = text.parse() else { return };",
                "let Ok(number) = text.parse() else { return }; query(conn, SQL).await?;",
                "// query(conn, SQL).await.ok()\n", "#[cfg(test)]\nmod tests { async fn t() { q().await.ok(); } }")
        for texts, counted in ((dropped, 1), (kept, 0)):
            for text in texts:
                with self.subTest(text):
                    (source / "reads.rs").write_text(text if text.startswith("#[") else f"async fn read() {{ {text} }}")
                    self.assertEqual(budgets.swallowed_reads(self.root), counted)
        (source / "reads.rs").write_text("")
        (source / "test_support.rs").write_text(dropped[0])
        self.assertEqual(budgets.swallowed_reads(self.root), 0)
        cloud = self.root / "crates/culprit-cloud/src"
        cloud.mkdir(parents=True)
        (cloud / "metrics.rs").write_text(f"async fn read() {{ {dropped[0]} }}")
        self.assertEqual(budgets.swallowed_reads(self.root), 1)

    def test_a_check_that_cuts_its_own_list_counts(self):
        source = self.root / "crates/clock/src"
        (source / "check.rs").write_text(
            "impl Diagnosis for Slow {}\nfn decide() { cases.truncate(5); cases.take(8); cases.take(MAX_TABLES);\n"
            "    text.chars().take(40); first_few(5, names); }\n")
        (source / "reader.rs").write_text("fn read() { rows.truncate(5); }\n")
        self.assertRefused("cut-lists: 3 now, and the limit is 0.")

    def test_each_way_to_read_a_clock_counts(self):
        source = self.root / "crates/clock/src"
        for reader in ('NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S")', "NaiveDate::from_ymd_opt(year, 1, 1)",
                       "let era = days.div_euclid(146_097);", "let days = days + 719468;"):
            with self.subTest(reader):
                (source / "reader.rs").write_text(reader)
                self.assertRefused("clock-files: 3 now, and the limit is 2.")
        (source / "reader.rs").write_text("NaiveDate::from_ymd_opt(1900, 1, 1); serde_json::from_str(text);")
        self.assertFalse(self.check()[0])

    def test_tests_do_not_count(self):
        (self.root / "crates/clock/src/clock_tests.rs").write_text("Time::parse_from_str(text)\n")
        (self.root / "crates/clock/tests").mkdir()
        (self.root / "crates/clock/tests/reads.rs").write_text("Time::parse_from_str(text)\n")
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

    def test_a_loosened_limit_tightens_again(self):
        def loosened(to, why="New rule"):
            return f'guard-lines = {{ to = {to}, reason = "{why}" }}\n'

        for lines in (12, 11):
            self.guard(lines)
            self.commit(guard=lines, clocks=2, loosened=loosened(12))
            self.assertFalse(self.check()[0])
        self.guard(12)
        for reason in ("New rule", "The same rule in other words"):
            self.budget(guard=12, clocks=2, loosened=loosened(12, reason))
            self.assertRefused("the limit is 12, but it was 11 before")
        self.commit(guard=12, clocks=2, loosened=loosened(12))
        self.assertRefused("the limit is 12, but it was 11 before")
        self.guard(13)
        self.budget(guard=13, clocks=2, loosened=loosened(13, "Another rule"))
        self.assertFalse(self.check()[0])

    def test_a_limit_that_was_loosened_cannot_disappear(self):
        self.budget(guard=None, clocks=2, loosened='guard-lines = { to = 12, reason = "New rule" }\n')
        with patch.dict(budgets.COUNTS):
            del budgets.COUNTS["guard-lines"]
            self.assertRefused("guard-lines: this limit was removed")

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


class Compiled(unittest.TestCase):
    """Counts over the code that ends up in a program."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        self.secret = (budgets.ROOT / budgets.SECRET).read_text(encoding="utf-8")
        self.write(budgets.SECRET, self.secret)
        for package in ("culprit-model", "oak"):
            self.write(f"crates/{package}/Cargo.toml", f'[package]\nname = "{package}"\n')
        self.write("crates/culprit-model/src/lib.rs", "mod secret;")

    def write(self, name, text):
        budgets.compiled.cache_clear()
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_each_place_that_opens_a_secret_counts_once_for_its_package(self):
        self.write("crates/oak/src/lib.rs", "mod shared;")
        self.write("crates/oak/examples/run.rs", '#[path = "../src/shared.rs"] mod shared;')
        self.write("crates/oak/src/nobody_compiles.rs", "fn unused() { secret.copy_secret(); }")
        self.write("crates/oak/src/shared.rs", """
            // secret.copy_secret()
            const TEXT: &str = r#"secret.expose_secret()"#;
            #[cfg(test)] fn check() { secret.copy_secret(); }
            fn expose_secret(&self) {}
            fn run() { secret.expose_secret(); option.map(Secret::copy_secret); secret.is_empty(); Secret::new(text); }
            fn more() { secret.expose_value(); secret.expose_value_mut(); }
        """)
        self.assertEqual(budgets.secret_openings(self.root), {"crates/oak": 4})
        self.write("crates/oak/src/shared.rs", "fn run() { secret.reveal(); }")
        self.assertEqual(budgets.secret_openings(self.root), {})
        self.write(budgets.SECRET, self.secret + "impl Secret { pub fn reveal(&self) -> &str { &self.0 } }")
        self.assertEqual(budgets.secret_openings(self.root), {"crates/oak": 1})

    def test_the_name_of_a_check_written_as_text_counts(self):
        self.write("crates/oak/src/check_list.rs", 'check_list! { enum Oak { Rings = "missing-rings", Config = "config" } }')
        for text, counted in (('fn a(id: &str) -> bool { id == "missing-rings" }', 1),
                              ('const FOCUS: &[&str] = &["missing-rings", "missing-rings:elm", "missing", "config"];', 2),
                              ('// "missing-rings"\n#[cfg(test)] mod tests { const A: &str = "missing-rings"; }', 0)):
            self.write("crates/oak/src/lib.rs", "mod check_list; " + text)
            self.assertEqual(budgets.check_names_as_text(self.root), counted, text)

    def test_an_opening_cannot_move_to_another_package(self):
        def problems(limits, counts, lowest={}):
            return list(budgets.problems({"limits": {"secret-openings": limits}},
                                         budgets.flat({"secret-openings": counts}), lowest))

        self.assertEqual(problems({"crates/oak": 2, "crates/elm": 0}, {"crates/oak": 2}), [])
        self.assertEqual(problems({"crates/oak": 2}, {"crates/oak": 1, "crates/elm": 1}),
                         ["secret-openings crates/elm: 1 now, and the limit is 0.",
                          "secret-openings crates/oak: down to 1. Lower the limit from 2 to keep the improvement."])
        self.assertEqual(problems({"crates/oak": 3}, {"crates/oak": 3}, {"secret-openings crates/oak": 2}),
                         ["secret-openings crates/oak: the limit is 3, but it was 2 before. Limits only go down."])

    def test_each_way_to_keep_a_credential_outside_a_secret_counts(self):
        for name in budgets.CREDENTIALS:
            owner, _, field = name.rpartition(".")
            for kept in ("String", "Vec<u8>", "Option<(crate::Secret, String)>", "Other"):
                self.assertCounted(1, f"struct {owner or 'Oak'}<T> where T: Fn(u8) {{ {field}: {kept} }}")
        for text in ("enum Oak { Stored { sas: String } }", "struct Oak(zeroize::Zeroizing<String>);",
                     "struct Oak { bytes: Option<Zeroizing<String>> }", "type Bytes = zeroize::Zeroizing<Vec<u8>>;",
                     "fn store() { static KEPT: OnceLock<Zeroizing<String>> = OnceLock::new(); }",
                     "use zeroize::Zeroizing as Buffer;", "#[derive(Default, zeroize::ZeroizeOnDrop)] struct Oak(String);",
                     "impl ZeroizeOnDrop for Oak {}", "impl Drop for Oak { fn drop(&mut self) { self.0.zeroize(); } }",
                     'fn main() { let url = std::env::var("CULPRIT_PG_URL").unwrap(); }',
                     'fn main() { let url = env::var("CULPRIT_MYSQL_URL").map(String::from); }'):
            self.assertCounted(1, text)

    def test_a_credential_in_its_secret_does_not_count(self):
        for text in ("struct Oak<'a> { password: Option<crate::Secret>, sas: &'a Secret<Vec<u8>>, token: String }",
                     "enum Oak { Stored { session_token: Option<Secret> } }", "struct ConnectionSpec { token: Option<Secret> }",
                     "fn scratch() -> Zeroizing<Vec<u8>> { let bytes = Zeroizing::new(Vec::new()); bytes }",
                     "fn plant() { let oak = Oak { password: text.into(), sas: None }; }",
                     "#[cfg(test)] mod tests { struct Oak { password: String } }",
                     'fn main() { let url = std::env::var("CULPRIT_PG_URL")\n    .map(culprit_model::Secret::from); }'):
            self.assertCounted(0, text)

    def assertCounted(self, expected, text):
        self.write("crates/oak/src/lib.rs", text)
        self.assertEqual(budgets.credentials_outside_secret(self.root), expected, text)

    def test_the_types_that_say_what_their_field_holds_are_there(self):
        code = "".join(budgets.compiled(budgets.ROOT).values())
        for owner in (name.split(".")[0] for name in budgets.CREDENTIALS if "." in name):
            self.assertRegex(code, rf"\bpub struct {owner}\b")


class OneEngine(unittest.TestCase):
    """What the shared packages keep for a single engine."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        for engine in ("oak", "elm", "ash"):
            self.write(f"crates/engines/{engine}/provider/src/lib.rs", "")

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def code(self, text, name="facts.rs"):
        self.write(f"crates/culprit-core/src/{name}", text)
        return budgets.one_engine_code(self.root)

    def test_each_kind_of_item_for_one_engine_counts(self):
        for item in ("struct Row { oak: u8, shared: u8 }", "fn leaves(fact: OakFact) {}", "enum Slot { Oak(u8) }",
                     "type Leaf = culprit_oak::Leaf;", "const LEAF: u8 = culprit_oak::LEAF;", "struct Leaf(OakLeaf);",
                     "fn leaf(x: Option<u8>) -> bool { if x == OAK { true } else { false } }",
                     "use culprit_oak::{a::Leaf, Branch as Limb};\nfn cut(limb: Limb) {}"):
            self.assertEqual(self.code(item), 1, item)
            self.assertEqual(self.code(item.replace(" ", "\n    ")), 1, item)

    def test_what_several_engines_share_does_not_count(self):
        for item in ("fn leaves(fact: &Fact) { match fact { Fact::Oak(x) => x.leaves(), Fact::Elm(x) => x.leaves() } }",
                     "enum Fact { Oak(u8), Elm(u8), Ash(u8) }", "fn shared(x: u8) {}", "type Leaf = culprit_oak_family::Leaf;",
                     '// fn oak() {}\nfn say() { print("oak") }', "#[cfg(test)]\nmod tests { fn oak() {} }"):
            self.assertEqual(self.code(item), 0, item)
        self.assertEqual(self.code("fn oak() {}", "oak/leaves.rs"), 0)
        self.assertEqual(self.code("fn oak() {}", "leaves_tests.rs"), 0)

    def test_code_in_a_file_named_after_an_engine_counts(self):
        text = "//! Leaves.\n\nfn leaves() {\n    // One.\n    1\n}\n#[cfg(test)]\nmod tests {\n    fn oak() {}\n}\n"
        for name, lines in (("oak.rs", 3), ("views/oak/leaves.rs", 6), ("leaves.rs", 6), ("oak_family.rs", 6),
                            ("oak/leaves_tests.rs", 6)):
            self.write(f"crates/culprit-core/src/{name}", text)
            self.assertEqual(budgets.one_engine_lines(self.root), lines, name)

    def test_a_question_only_one_engine_answers_counts(self):
        engines = budgets.QUESTIONS
        self.write(f"{engines}/native/growth.rs", "pub trait NativeGrowth: Send {\n    fn rings(&self) -> u8 { 0 }\n"
                                                  "    fn leaves(&self) -> u8;\n}\nimpl NativeGrowth for Portable {}\n")

        def questions(oak="", elm="", family=""):
            for name, answers in (("oak/growth", oak), ("elm", elm), ("oak_family", family)):
                self.write(f"{engines}/{name}.rs", f"impl super::NativeGrowth for Tree {{ {answers} }}\n")
            return budgets.one_engine_questions(self.root)

        rings, leaves = "fn rings(&self) -> u8 { 9 }", "fn leaves(&self) -> u8 { 5 }"
        self.assertEqual(questions(), 0)
        self.assertEqual(questions(oak=rings), 1)
        self.assertEqual(questions(oak=rings + leaves), 2)
        self.assertEqual(questions(oak=rings + leaves, elm=leaves), 1)
        self.assertEqual(questions(oak=rings, elm=rings), 0)
        self.assertEqual(questions(elm=rings, family=rings), 0)
        self.assertEqual(questions(family=rings), 0)

    def test_a_setting_only_one_engine_fills_in_differently_counts(self):
        self.write(budgets.SETTINGS[0], "pub struct Profile { pub port: u16, pub deep_roots: bool, pub words: Words }\n"
                                        "pub struct Words { pub hint: Option<&'static str> }")

        def settings(oak, elm, ash):
            for engine, text in (("oak", oak), ("elm", elm), ("ash", ash)):
                self.write(f"crates/engines/{engine}/portable/src/profile.rs", text)
            return budgets.one_engine_settings(self.root)

        same = "const P: Profile = Profile { port: 1, deep_roots: false, words: Words { hint: None } };"
        self.assertEqual(settings(same, same, same), 0)
        self.assertEqual(settings(same.replace("false", "true"), same, same), 1)
        self.assertEqual(settings(same.replace("None", 'Some("deep")'), same, same), 1)
        self.assertEqual(settings(same.replace("1", "2"), same.replace("1", "3"), same), 0)
        self.assertEqual(settings(same.replace(", ", ",\n    ").replace(" }", ",\n}"), same, same), 0)
        self.assertEqual(settings(same.replace("deep_roots: false, ", ""), same, same), 1)

    def test_every_file_of_settings_is_there(self):
        for name in budgets.SETTINGS:
            self.assertIn("pub struct ", (budgets.ROOT / name).read_text(encoding="utf-8"), name)

    def test_the_evidence_policy_is_a_setting(self):
        declared = [name for name in budgets.SETTINGS
                    if "pub struct EvidencePolicy {" in (budgets.ROOT / name).read_text(encoding="utf-8")]
        self.assertEqual(len(declared), 1)


if __name__ == "__main__":
    unittest.main()
