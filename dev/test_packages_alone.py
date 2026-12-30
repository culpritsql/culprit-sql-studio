import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import packages_alone

# `writer` builds `base` without its default feature. The tests of `reader` get features of `base` and `other` from
# `writer`, and one of `reader` itself from `friend`. Whatever these two stop asking for stays on in the workspace,
# because `keeper` asks for it too.
FILES = {
    "Cargo.toml": '[workspace]\nmembers = ["base", "writer", "reader", "keeper", "friend"]\nexclude = ["vendor"]\nresolver = "3"\n',
    ".cargo/config.toml": "",
    "base/Cargo.toml": '[features]\ndefault = ["plain"]\nplain = []\nextra = []\n[dependencies]\nother = { path = "../vendor/other" }\n',
    "base/build.rs": 'fn main() {\n    let on = std::env::var_os("CARGO_FEATURE_EXTRA").is_some();\n'
                     '    println!("cargo:rustc-check-cfg=cfg(scripted)");\n    if on { println!("cargo:rustc-cfg=scripted"); }\n}\n',
    "base/src/lib.rs": 'mod macros;\npub fn always() -> u8 { 1 }\npub struct Row;\n#[cfg(feature = "plain")]\npub fn plain() {}\n'
                       '#[cfg(feature = "extra")]\npub mod more;\n#[cfg(scripted)]\npub fn scripted() -> u8 { 2 }\n'
                       '#[cfg(not(culprit_browser_catalog))]\npub fn native() -> u8 { 6 }\nmod whole;\n'
                       '#[cfg_attr(feature = "extra", derive(Clone))]\npub struct Derived;\n'
                       '#[cfg(feature = "extra")]\npub mod group { pub mod member; }\n'
                       'macro_rules! filled { ($name:literal) => { #[cfg(feature = $name)] pub fn filled() -> u8 { 8 } } }\nfilled!("extra");\n',
    "base/src/whole.rs": '#![cfg(feature = "extra")]\npub struct First;\npub fn whole() -> u8 { 7 }\n',
    "base/src/group/member.rs": "pub fn member() {}\n",
    "base/src/macros.rs": '#[macro_export]\nmacro_rules! each { () => { #[cfg(feature = "own")] pub fn own() -> u8 { 5 } } }\n',
    "base/src/more.rs": "pub fn written() -> u8 { 3 }\npub mod deeper;\n",
    "base/src/more/deeper.rs": "pub fn deep() -> u8 { 4 }\n",
    "base/tests/all.rs": "#[test]\nfn works() { let _ = base::Row; }\n",
    "base/notes.md": "Notes\n",
    "writer/Cargo.toml": '[dependencies]\nbase = { path = "../base", default-features = false, features = ["extra"] }\n'
                         'other = { path = "../vendor/other", features = ["fast"] }\n',
    "writer/src/lib.rs": "pub fn write() -> u8 { base::more::written() }\n",
    "reader/Cargo.toml": '[features]\nown = []\ntested = []\n[dependencies]\nbase = { path = "../base" }\n[dev-dependencies]\nwriter = { path = "../writer" }\n'
                         'friend = { path = "../friend" }\n',
    "reader/src/lib.rs": 'mod inline {\n    #[path = "../../../shared/taken.rs"]\n    mod taken;\n}\nbase::each!();\npub fn read() -> u8 { base::always() }\n',
    "reader/src/inline/folder.txt": "",
    "keeper/Cargo.toml": '[dependencies]\nbase = { path = "../base", features = ["extra"] }\nreader = { path = "../reader", features = ["own", "tested"] }\n'
                         'other = { path = "../vendor/other", features = ["fast"] }\n',
    "keeper/src/lib.rs": "",
    "friend/Cargo.toml": '[dependencies]\nreader = { path = "../reader", features = ["tested"] }\n',
    "friend/src/lib.rs": "",
    "shared/taken.rs": "pub fn taken() {}\n",
    "vendor/other/Cargo.toml": "[features]\nfast = []\n",
    "vendor/other/src/lib.rs": "pub fn other() {}\n",
}
BASE, WRITER, READER, KEEPER, FRIEND = ({f"-p {name}", f"-p {name} --all-targets"} for name in ("base", "writer", "reader", "keeper", "friend"))
# These build `base` with other features than the workspace does.
USERS = {"-p writer", "-p reader"} | FRIEND


class PackagesAlone(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        for file, text in FILES.items():
            name = Path(file).parent.name
            self.write(file, f'[package]\nname = "{name}"\nversion = "1.0.0"\nedition = "2024"\n{text}' if file.endswith("/Cargo.toml") else text)
        (self.root / "lists/main").mkdir(parents=True)
        self.list = self.root / "lists/main/proven-packages.json"

    def write(self, file, text):
        (self.root / file).parent.mkdir(parents=True, exist_ok=True)
        (self.root / file).write_text(text, encoding="utf-8")

    def tree(self):
        subprocess.run(["cargo", "generate-lockfile", "--offline", "-q"], cwd=self.root, check=True)
        return packages_alone.Tree(self.root)

    def test_what_each_kind_of_change_asks_again(self):
        """A key that no longer sees one of these would let the fault through, and one that sees more takes longer."""
        known = self.tree().keys()
        for kind, file, old, new, expected in (
            ("a package's own file", "reader/src/lib.rs", "always() }", "always() + 1 }", READER),
            ("a manifest", "reader/Cargo.toml", "own = []", "own = []\nunused = []", READER),
            ("its tests", "base/tests/all.rs", "works", "still_works", {"-p base --all-targets"}),
            ("a file that Rust doesn't read", "base/notes.md", "Notes", "More notes", set()),
            ("a file from another folder", "shared/taken.rs", "taken()", "taken(_: u8)", READER),
            ("code that is always there, and that a user builds without the default feature", "base/src/lib.rs", "{ 1 }", "{ 1 + 0 }", BASE | {"-p writer"}),
            ("an item that moves behind a feature", "base/src/lib.rs", "pub struct Row", '#[cfg(feature = "extra")]\npub struct Row',
             BASE | USERS),
            ("a module behind a feature", "base/src/more.rs", "u8 { 3 }", "u16 { 3 }", BASE | USERS),
            ("a module in that module", "base/src/more/deeper.rs", "deep()", "deeper()", BASE | USERS),
            ("a module in a module without a file", "base/src/group/member.rs", "member()", "member(_: u8)", BASE | USERS),
            ("a file that is behind a feature itself", "base/src/whole.rs", "u8 { 7 }", "u16 { 7 }", BASE | USERS),
            ("a feature that a macro fills in", "base/src/lib.rs", "u8 { 8 }", "u16 { 8 }", BASE | USERS | WRITER),
            ("what an item derives for a feature", "base/src/lib.rs", "derive(Clone)", "derive(Debug)", BASE | USERS),
            ("what a build script switches", "base/src/lib.rs", "u8 { 2 }", "u16 { 2 }", BASE | USERS),
            ("what only the browser build leaves out", "base/src/lib.rs", "u8 { 6 }", "u16 { 6 }", BASE | {"-p writer"}),
            ("the build script", "base/build.rs", "fn main() {", "fn main() {\n    let _ = 1;", BASE | USERS),
            ("an exported macro, by the features of its user", "base/src/macros.rs", "u8 { 5 }", "u16 { 5 }", BASE | USERS | READER),
            ("a feature of ours that a package stops asking for", "writer/Cargo.toml", ', features = ["extra"]', "", WRITER | {"-p reader --all-targets"}),
            ("a feature of others that a package stops asking for", "writer/Cargo.toml", ', features = ["fast"]', "", WRITER | {"-p reader --all-targets"}),
            ("a feature that only the tests of a package get", "friend/Cargo.toml", ', features = ["tested"]', "", FRIEND | {"-p reader --all-targets"}),
            ("the version of what others wrote", "vendor/other/Cargo.toml", "1.0.0", "1.0.1", BASE | WRITER | READER | FRIEND),
            ("a patched package of others", "vendor/other/src/lib.rs", "other()", "another()", BASE | WRITER | READER | FRIEND),
            ("the flags", ".cargo/config.toml", "", "[build]\nrustflags = []\n", BASE | WRITER | READER | KEEPER | FRIEND),
        ):
            with self.subTest(kind):
                text = (self.root / file).read_text(encoding="utf-8")
                self.assertIn(old, text)
                self.write(file, text.replace(old, new, 1))
                before, known = known, self.tree().keys()
                self.assertEqual({check for check in known if before[check][0] != known[check][0]}, expected)

    def test_another_rust_and_another_script_ask_for_everything_again(self):
        tree = self.tree()
        keys = [tree.keys()]
        with mock.patch.object(tree, "output", return_value="rustc 9.9.9"):
            keys.append(tree.keys())
        self.write("script.py", "")
        with mock.patch.object(packages_alone, "__file__", self.root / "script.py"):
            keys.append(tree.keys())
        self.assertEqual(len({key for found in keys for key, _ in found.values()}), 3 * len(keys[0]))

    def test_what_the_compiler_cannot_explain_the_features_do(self):
        # It doesn't say why a method is missing.
        tree = self.tree()
        self.assertEqual(tree.missing("-p reader", "    Checking other v1.0.0\nerror[E0599]: no method for `&base::Row`"), " There, base lacks extra.")
        self.assertEqual(tree.missing("-p reader", "    Checking base v1.0.0\nerror: anything"), "")
        # Where it does say it, nothing else counts.
        note = '\nnote: found an item that was configured out\n --> base/src/lib.rs:6:9\n  |\n5 | #[cfg(feature = "extra")]\n'
        self.assertEqual(tree.missing("-p base", "error: no `base::more`, `other`"), " There, base lacks extra; other lacks fast.")
        self.assertEqual(tree.missing("-p base", f"error: no `base::more`, `other`{note}"), " There, base lacks extra.")

    def run_main(self, *options, cargo=subprocess.run):
        """Whether it failed, the checks that ran in their order, and what was printed."""
        self.tree()  # Writes the lock file.
        ran, printed, others = [], [], subprocess.run

        def run(command, **settings):
            if "--target-dir" not in command:
                return others(command, **settings)
            ran.append(" ".join(command[3:command.index("--target-dir")]))
            return cargo(command, **settings)

        with mock.patch.object(packages_alone, "ROOT", self.root), mock.patch.object(packages_alone, "LANES", 1), \
                mock.patch.object(subprocess, "run", run), mock.patch.dict("os.environ", GITHUB_STEP_SUMMARY=str(self.root / "summary"), CARGO_TERM_COLOR="always"), \
                mock.patch("sys.argv", ["", "--lists", str(self.list.parent.parent), *map(str, options)]), \
                mock.patch("builtins.print", lambda text, **_: printed.append(text)):
            return packages_alone.main(), ran, "\n".join(printed)

    def summary(self):
        return (self.root / "summary").read_text(encoding="utf-8").splitlines()[-1]

    def test_a_missing_feature_is_found_and_named_and_stays_until_it_is_repaired(self):
        failed, ran, _ = self.run_main("--write", self.list)
        self.assertEqual((failed, len(ran), self.summary()), (False, 10, "All 10 checks are proven. Nothing is left"))
        self.assertEqual(self.run_main()[:2], (False, []))
        # `reader` doesn't change, and in the workspace it still compiles.
        self.write("base/src/lib.rs", FILES["base/src/lib.rs"].replace("pub fn always", '#[cfg(feature = "extra")]\npub fn always'))
        failed, ran, printed = self.run_main("--write", self.list)
        self.assertTrue(failed)
        self.assertEqual((set(ran[:2]), set(ran[2:])), (BASE, USERS))  # What changed comes first.
        self.assertIn("::error::reader doesn't compile alone. There, base lacks extra. Repeat it with: cargo check --locked -p reader", printed)
        self.assertEqual(self.summary(), "3 don't compile alone: friend, friend --all-targets, reader")
        # On main it fails again. A pull request that didn't cause it goes on, also if it changes that package.
        failed, ran, _ = self.run_main()
        self.assertEqual((failed, set(ran)), (True, FRIEND | {"-p reader"}))
        self.assertEqual(self.run_main("--pull-request")[:2], (False, []))
        self.assertEqual(self.summary(), "Already broken on main, and not by this pull request: friend, friend --all-targets, reader")
        self.write("reader/src/lib.rs", FILES["reader/src/lib.rs"] + "pub fn more() {}\n")
        self.assertEqual(self.run_main("--pull-request")[:2], (False, ["-p reader", "-p reader --all-targets"]))
        self.write("reader/src/lib.rs", FILES["reader/src/lib.rs"] + "pub fn more() { base::more::written(); }\n")
        self.assertTrue(self.run_main("--pull-request")[0])
        self.write("base/src/lib.rs", FILES["base/src/lib.rs"])
        self.write("reader/src/lib.rs", FILES["reader/src/lib.rs"])
        self.assertFalse(self.run_main("--write", self.list)[0])
        self.assertEqual(json.loads(self.list.read_text(encoding="utf-8"))["broken"], {})

    def test_what_failed_in_the_last_push_comes_first_and_then_what_changed(self):
        unchanged = {check: own for check, (_, own) in self.tree().keys().items() if check not in KEEPER}
        self.list.write_text(json.dumps({"proven": unchanged, "broken": {}}), encoding="utf-8")
        fault = {"key": "", "errors": ["error: anything"]}
        self.write("lists/branch/proven-packages.json", json.dumps({"proven": {}, "broken": {"-p writer": fault}}))
        failed, ran, printed = self.run_main("--pull-request", cargo=lambda command, **_: mock.Mock(returncode="writer" in command, stdout="error: anything"))
        self.assertEqual((failed, ran[:3]), (True, ["-p writer", "-p keeper", "-p keeper --all-targets"]))
        self.assertIn("::error::writer doesn't compile alone", printed)  # Only main's faults are excused.
        # Main has the same fault, but nobody can say whether this one is the same.
        self.list.write_text(json.dumps({"proven": unchanged, "broken": dict.fromkeys(WRITER, fault)}), encoding="utf-8")
        self.assertFalse(self.run_main("--pull-request", cargo=lambda command, **_: mock.Mock(returncode="writer" in command, stdout="error: anything"))[0])
        self.assertTrue(self.run_main("--pull-request", cargo=lambda command, **_: mock.Mock(returncode="writer" in command, stdout="killed"))[0])

    def test_a_release_compiles_everything_and_says_when_a_key_was_wrong(self):
        self.list.write_text(json.dumps({"proven": dict(self.tree().keys().values()), "broken": {}}), encoding="utf-8")
        self.assertEqual(self.run_main()[:2], (False, []))

        def broken(command, **_):
            return mock.Mock(returncode="writer" in command, stdout="error: anything")

        failed, ran, printed = self.run_main("--all", cargo=broken)
        self.assertEqual((failed, len(ran)), (True, 10))
        self.assertEqual(printed.count("Main has proven this very key, so the key misses something"), 2)

    def test_what_there_was_no_time_for_is_named_and_left_to_the_next_run(self):
        keys = self.tree().keys()
        proven = dict(keys[check] for check in WRITER)
        self.list.write_text(json.dumps({"proven": proven, "broken": {"-p base": {"key": "", "errors": []}}}), encoding="utf-8")

        def slow(command, timeout, **_):
            raise subprocess.TimeoutExpired(command, timeout)

        following = self.root / "next.json"
        failed, ran, printed = self.run_main("--write", following, "--minutes", 1, "--pull-request", cargo=slow)
        self.assertEqual((failed, len(ran)), (False, 1))
        self.assertIn("::warning::There was no time for 8. The next push goes on with them, and main does the rest: base, base --all-targets, friend", printed)
        self.assertEqual(json.loads(following.read_text(encoding="utf-8")), {"proven": proven, "broken": {}})
        # On main a fault stays one, also when there was no time for it.
        self.assertEqual(self.run_main("--minutes", 0)[:2], (True, []))


if __name__ == "__main__":
    unittest.main()
