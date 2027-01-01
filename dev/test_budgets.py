"""A limit only goes down, whichever way someone tries to raise it."""
from contextlib import redirect_stdout
import io
import json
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
        values = {"approvals-only-azure-can-measure": 0, "approvals-without-numbers": 0, "check-names-as-text": 0, "clock-files": clocks, "credentials-outside-secret": 0, "cut-lists": 0,
                  "guard-lines": guard, "name-lookups": 0, "one-engine-code": 0, "one-engine-questions": 0, "one-engine-settings": 0,
                  "unnamed-culprits": 0, "unproven-incidents": 0, "unproven-shared-incidents": 0, "unscheduled-incidents": 0}
        limits = "".join(f"{name} = {value}\n" for name, value in values.items() if value is not None)
        (self.root / budgets.BUDGET).write_text(f"[limits]\n{limits}[loosened]\n{loosened}")

    def commit(self, **limits):
        if limits:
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
        self.assertEqual(self.check(), (False, "approvals-only-azure-can-measure 0, approvals-without-numbers 0, borrowed-texts 0, check-names-as-text 0, clock-files 2, credentials-outside-secret 0, cut-lists 0, engine-lines 0, "
                                               "engine-packages 0, engine-texts 0, guard-lines 10, name-lookups 0, neutral-names 0, one-engine-code 0, one-engine-questions 0, "
                                               "one-engine-settings 0, secret-openings 0, unnamed-culprits 0, unproven-incidents 0, unproven-shared-incidents 0, unscheduled-incidents 0\n"
                                               "Without a limit: 0 more lines in shared files that use the packages of only one engine.\n"))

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

    def test_a_check_that_cuts_its_own_list_counts(self):
        source = self.root / "crates/clock/src"
        (source / "check.rs").write_text(
            "impl Diagnosis for Slow {}\nfn decide() { cases.truncate(5); cases.take(8); cases.take(MAX_TABLES);\n"
            "    text.chars().take(40); first_few(5, names); }\n")
        (source / "reader.rs").write_text("fn read() { rows.truncate(5); }\n")
        self.assertRefused("cut-lists: 3 now, and the limit is 0.")

    def test_each_name_in_a_list_of_what_is_still_missing_counts(self):
        for name, *counts in ((budgets.UNPROVEN, "unproven-incidents"), (budgets.UNPROVEN_SHARED, "unproven-shared-incidents"), (budgets.UNSCHEDULED, "unscheduled-incidents"),
                              ("crates/engines/any/knowledge/src/reads/pages.rs", "approvals-without-numbers", "approvals-only-azure-can-measure", "unnamed-culprits")):
            (path := self.root / name).parent.mkdir(parents=True, exist_ok=True)
            path.write_text('const LEFT: &[(&str, &[&str])] = &[("Nobody knew `a` how.", &["One", "a.two-three"]), ("Later.", &["Three"])];\n'
                            "if let Who::Unnamed { missing } = lag {}\n" + "Who::Unnamed { missing: || message!(LAG) }\n" * 3
                            + "".join(f"Cost::Unmeasured({why}) Cost::ApprovedUnmeasured({why}) Cost::ApprovedUnmeasured(\n    {why}) "
                                      f"Cost::UnmeasuredButWritesNoLog({why})\n" for why in ('"Later"', "ONLY_AZURE", "reason", "_")))
            self.assertRefused(*(f"{count}: 3 now, and the limit is 0." for count in counts))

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
        self.commit()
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
        self.commit()
        self.commit(guard=10, clocks=2)
        self.assertFalse(self.check()[0])

    def test_a_shallow_checkout_is_refused(self):
        self.guard(9)
        self.commit(guard=9, clocks=2)
        shallow = self.root.parent / "shallow"
        subprocess.run(["git", "clone", "-q", "--depth", "1", self.root.as_uri(), str(shallow)], check=True)
        with self.assertRaisesRegex(SystemExit, "full history"):
            budgets.main(shallow)


class Repository(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def write(self, name, text):
        budgets.compiled.cache_clear()
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


class Compiled(Repository):
    """Counts over the code that ends up in a program."""

    def setUp(self):
        super().setUp()
        self.secret = (budgets.ROOT / budgets.SECRET).read_text(encoding="utf-8")
        self.write(budgets.SECRET, self.secret)
        for package in ("culprit-model", "oak"):
            self.write(f"crates/{package}/Cargo.toml", f'[package]\nname = "{package}"\n')
        self.write("crates/culprit-model/src/lib.rs", "mod secret;")

    def test_a_text_of_an_engine_counts_where_shared_code_says_it(self):
        self.write("crates/engines/elm/locales/en.json", '{"_meta": {}, "elm.leaves": "Leaves", "elm.roots": "Roots"}')
        says = 'fn a() { t!("elm.leaves"); t!("elm.leaves"); t!("oak.leaves"); }\n#[cfg(test)]\nfn b() { t!("elm.roots"); }\n'
        for package in ("crates/shared", "crates/engines/elm/knowledge", "crates/culprit-knowledge-roster"):
            self.write(f"{package}/Cargo.toml", '[package]\nname = "any"\n')
            self.write(f"{package}/src/lib.rs", says)
        self.assertEqual(budgets.borrowed_texts(self.root), {"crates/shared": 1})

    def test_a_text_counts_where_only_another_engine_says_it(self):
        for engine in ("elm", "oak"):
            self.write(f"crates/engines/{engine}/provider/Cargo.toml", '[package]\nname = "any"\n')
        self.write("crates/engines/elm/locales/en.json", '{"elm.leaves": "Leaves", "elm.roots": "Roots"}')
        self.write("crates/engines/families/trees/locales/en.json", '{"trees.bark": "Bark", "trees.wood": "Wood"}')
        self.write("crates/engines/elm/provider/src/lib.rs", 'fn a() { t!("elm.roots"); t!("trees.wood"); }\n')
        self.write("crates/engines/oak/provider/src/lib.rs",
                   'fn a() { t!("elm.leaves"); t!("elm.roots"); t!("trees.bark"); t!("trees.wood"); }\n')
        self.assertEqual(budgets.borrowed_texts(self.root), {"crates/engines/oak/provider": 2},
                         "leaves belong to oak, and so does the bark that no other tree of the family has")

    def test_every_line_of_one_engine_counts_in_every_shared_package(self):
        engine = "crates/engines/elm"
        lines = "//! Leaves.\n\nfn leaves() {\n    // One.\n    1\n}\n#[cfg(test)]\nmod tests {\n    fn elm() {}\n}\n"
        for package in (engine + "/provider", "crates/shared", "crates/culprit-knowledge-roster"):
            self.write(f"{package}/Cargo.toml", '[package]\nname = "any"\n')
            self.write(f"{package}/src/lib.rs", "mod elm;")
            self.write(f"{package}/src/elm.rs", lines)
        self.assertEqual(budgets.engine_lines(self.root), {"crates/shared": 4})
        for text, more in (("fn cut(limb: ElmLimb) {}", 1), ("fn cut() {}\nuse culprit_elm::Limb;", 1), ("// An elm.", 0),
                           ("fn cut() { rusqlite::open() }", 0), ('const TREE: &str = "elm";', 0),
                           ("#[cfg(test)]\nfn elm() {}", 0), ("fn cut() { elm_family::limb() }", 0)):
            self.write("crates/shared/src/lib.rs", "mod elm;\n" + text)
            self.assertEqual(budgets.engine_lines(self.root), {"crates/shared": 4 + more}, text)

    def test_an_engine_in_a_shared_manifest_counts(self):
        self.write("crates/engines/elm/provider/src/lib.rs", "")
        self.write("crates/engines/elm/provider/Cargo.toml", '[package]\nname = "elm-provider"\n')
        for package in ("shared", "culprit-knowledge-roster"):
            self.write(f"crates/{package}/Cargo.toml", '[package]\nname = "any"\n[dependencies]\nelm-provider = "1"\noak = "1"\n'
                                                       '[dev-dependencies]\nelm-provider = "1"\n')
        self.assertEqual(budgets.engine_packages(self.root), {"crates/shared": 1})

    def test_the_rest_of_a_file_for_one_engine_is_watched(self):
        for engine in ("elm", "ash"):
            self.write(f"crates/engines/{engine}/provider/src/lib.rs", "")
            self.write(f"crates/engines/{engine}/provider/Cargo.toml", f'[package]\nname = "{engine}"\n')
        for text, lines in (("use elm::Leaf;\nfn a() {}\nfn b() {}", 2), ("use elm::Leaf;\nuse ash::Leaf;\nfn b() {}", 0), ("fn a() {}", 0)):
            self.write("crates/oak/src/lib.rs", text)
            self.assertEqual(budgets.watched_lines(self.root), lines, text)

    def test_a_neutral_name_for_one_engine_counts_where_it_is_used(self):
        self.write("crates/oak/src/lib.rs", "fn scan(options: &Options) -> bool {\n    options.collect_task_space // collect_task_space\n}")
        self.assertEqual(budgets.neutral_names(self.root), {"collect_task_space": 1})

    def test_only_a_registered_engine_projection_may_name_its_native_fields(self):
        self.write("crates/engines/elm/provider/src/lib.rs", "")
        self.write("crates/culprit-provider-roster/Cargo.toml", '[package]\nname = "culprit-provider-roster"\n')
        path = "crates/culprit-provider-roster/src"
        self.write(f"{path}/lib.rs", "mod bindings;")
        self.write(f"{path}/bindings.rs", "mod elm; mod adapter; mod fake;")
        for module in ("elm", "adapter", "fake"):
            self.write(f"{path}/bindings/{module}/mod.rs", "fn apply() { let _ = o.collect_task_space; }")
        self.assertEqual(budgets.neutral_names(self.root), {"collect_task_space": 2})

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


class OneEngine(Repository):
    """What the shared packages keep for a single engine."""

    def setUp(self):
        super().setUp()
        for engine in ("oak", "elm", "ash"):
            self.write(f"crates/engines/{engine}/provider/src/lib.rs", "")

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
        self.write("crates/culprit-protocol/src/warehouse_connection.rs", "fn oak() {}")
        self.assertEqual(budgets.one_engine_code(self.root), 0)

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

    def test_a_shared_text_that_names_an_engine_counts_unless_it_has_a_reason(self):
        self.write(budgets.ROSTER, json.dumps({"oak": {"label": "Oak", "products": [{"label": "Acorn"}]}}))
        self.write("crates/engines/oak/locales/en.json", json.dumps({"oak.name": "Oak reads it"}))
        shared = {"_meta": {"name": "Oak"}, "a": "Oak reads it", "b": {"one": "One Acorn", "other": "Many"}, "c": "Oaks read it",
                  "d": "{engine, select, elm {Elsewhere} oak {Here} other {Nowhere}}", "e": "{timed, select, yes {In oak} other {}}"}
        self.write("crates/clock/locales/clock/en.json", json.dumps(shared))
        self.write(budgets.BUDGET, "")
        self.assertEqual(budgets.engine_texts(self.root), {"named": 2, "chosen": 1})
        self.write(budgets.BUDGET, '[texts-that-may-name-an-engine]\n"It lists what can be opened" = ["a", "c"]\n')
        self.assertEqual(budgets.engine_texts(self.root), {"named": 1, "chosen": 1, "allowed-for-nothing": 1})

    def test_every_file_of_settings_is_there(self):
        for name in budgets.SETTINGS:
            self.assertIn("pub struct ", (budgets.ROOT / name).read_text(encoding="utf-8"), name)

    def test_what_every_engine_fills_in_is_a_setting(self):
        text = "".join((budgets.ROOT / name).read_text(encoding="utf-8") for name in budgets.SETTINGS)
        for name in ("EvidencePolicy", "OwnPolicies", "CounterPolicy", "ReplicationPolicy", "WaitRules", "ScanSources"):
            self.assertEqual(text.count(f"pub struct {name} {{"), 1, name)


if __name__ == "__main__":
    unittest.main()
