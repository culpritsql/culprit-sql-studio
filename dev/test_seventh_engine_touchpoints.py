"""Run the portable owner touchpoint proof without compiling or modifying a checkout."""

import hashlib
import json
from pathlib import Path
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "dev/engine-roster.py"
ROSTER = Path("crates/culprit-portable-roster")
MANIFEST = ROSTER / "engines.toml"
OWNER = Path("crates/engines/fixture-seventh/portable")
KNOWLEDGE_ROSTER = Path("crates/culprit-knowledge-roster")
GENERATED_RUST_AND_CARGO = {
    Path("crates/culprit-core/build.rs"),
    Path("crates/culprit-core/Cargo.toml"),
    Path("crates/culprit-native-collector/Cargo.toml"),
    *(ROSTER / path for path in ("Cargo.toml", "src/entries.rs", "src/plan_entries.rs")),
    *(KNOWLEDGE_ROSTER / path for path in ("Cargo.toml", "src/lib.rs")),
}
GENERATED_TS = {"Engine.ts", "DatabaseProduct.ts", "AnyNativePlan.ts", "PlanFormat.ts"}


def changed_files(before, after):
    return {path for path in before.keys() | after.keys() if before.get(path) != after.get(path)}


def snapshot(root):
    return {
        path.relative_to(root): hashlib.sha256(path.read_bytes()).digest()
        for path in root.rglob("*")
        if path.is_file()
    }


def copy_inputs(scratch):
    paths = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "crates", "app/src", "tests"], cwd=ROOT
    ).decode().split("\0")
    for relative in map(Path, filter(None, paths)):
        if relative != MANIFEST and relative.suffix not in {".rs", ".toml", ".ts", ".tsx", ".js", ".jsx", ".css"}:
            continue
        source = ROOT / relative
        target = scratch / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)


def generate(scratch, mode):
    return subprocess.run(
        [sys.executable, "-B", str(GENERATOR), mode, "--root", str(scratch)],
        check=True, capture_output=True, text=True,
    )


def append_fixture_owner(path):
    manifest = tomllib.loads(path.read_text(encoding="utf-8"))
    rank = len(manifest["engines"])
    priority = 1 + max(codec["priority"] for owner in manifest["engines"] for codec in owner["plan_codecs"])
    with path.open("a", encoding="utf-8") as file:
        file.write(f"""
[[engines]]
package = "culprit-fixture-seventh-portable"
path = "{OWNER.as_posix()}"
tag = "fixture-seventh"
presentation_rank = {rank}
comparison_rank = {rank}
sql_syntax = "fixture-seventh"
products = ["fixture-db"]
native_plan_facts = "FixtureSeventhPlanFacts"
plan_codecs = [{{ tag = "fixture-plan", priority = {priority} }}]
deadlock_codecs = []
event_formats = []

[engines.knowledge]
package = "culprit-fixture-seventh-knowledge"
fact = "facts::FixtureSeventhFact"
over = ["Row"]
answers = ["samples"]
""")


def authored_changes(before, after):
    return changed_files(before, after) - GENERATED_RUST_AND_CARGO


class SeventhEngineTouchpoints(unittest.TestCase):
    def assert_hostless_selection(self, root):
        """A saved-data owner can join analysis without registering a database connection."""
        def features(package):
            manifest = root / "crates" / f"culprit-{package}" / "Cargo.toml"
            return tomllib.loads(manifest.read_text(encoding="utf-8"))["features"]

        tag = "fixture-seventh"
        self.assertEqual(features("core")[tag], [
            f"culprit-knowledge-roster/{tag}", f"culprit-portable-roster/{tag}",
        ])
        self.assertEqual(features("native-collector")[f"engine-{tag}"], [f"culprit-core/{tag}"])
        for package in ("workspace", "provider-roster", "cli", "mcp"):
            self.assertNotIn(tag, features(package))
            self.assertNotIn(f"engine-{tag}", features(package))

        build = (root / "crates/culprit-core/build.rs").read_text(encoding="utf-8")
        self.assertIn(f'const FIXTURE_SEVENTH: bool = cfg!(feature = "{tag}");', build)
        enabled = [line.split('"')[3] for line in build.splitlines()
                   if line.strip().startswith("capability(") and "FIXTURE_SEVENTH" in line]
        self.assertEqual(enabled, ["every", "samples"])
        gate = f'#[cfg(feature = "{tag}")]'
        facts = (root / KNOWLEDGE_ROSTER / "src/lib.rs").read_text(encoding="utf-8")
        self.assertIn(f"{gate}\n#[doc(hidden)]\npub use culprit_fixture_seventh_knowledge as fixture_seventh;", facts)
        self.assertIn(f"{gate}\nuse culprit_fixture_seventh_portable as owner_fixture_seventh;",
                      (root / ROSTER / "src/entries.rs").read_text(encoding="utf-8"))

    def test_owner_registration_requires_no_generic_source_edits(self):
        generator = runpy.run_path(str(GENERATOR))
        with tempfile.TemporaryDirectory(prefix="culprit-seventh-engine-") as directory:
            scratch = Path(directory)
            copy_inputs(scratch)
            manifest_path = scratch / MANIFEST
            # Normalize both sides with the same generator so prior checked-in drift cannot mask changes.
            generate(scratch, "--write")
            manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
            before = snapshot(scratch)
            before_ts = generator["typescript_preview"](generator["parse_manifest"](manifest))

            append_fixture_owner(manifest_path)
            # Generator inputs describe the owner but never read its implementation. The executable fixture lives in tests/.
            owned_files = {OWNER.parent / layer / file for layer in ("portable", "knowledge")
                           for file in ("Cargo.toml", "src/lib.rs")}
            for file in owned_files:
                path = scratch / file
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"")
            self.assertEqual(authored_changes(before, snapshot(scratch)), {MANIFEST, *owned_files})

            generate(scratch, "--write")
            generate(scratch, "--check")
            after = snapshot(scratch)
            self.assertEqual(changed_files(before, after), {MANIFEST, *owned_files, *GENERATED_RUST_AND_CARGO})
            self.assertEqual(authored_changes(before, after), {MANIFEST, *owned_files})
            self.assert_hostless_selection(scratch)
            self.assertIn(b"owner_fixture_seventh::ID", (scratch / ROSTER / "src/entries.rs").read_bytes())
            self.assertIn(b"fixture-plan", (scratch / ROSTER / "src/plan_entries.rs").read_bytes())
            self.assertIn(b"culprit-fixture-seventh-portable", (scratch / ROSTER / "Cargo.toml").read_bytes())
            self.assertIn(b"culprit-fixture-seventh-knowledge", (scratch / KNOWLEDGE_ROSTER / "Cargo.toml").read_bytes())
            facts = (scratch / KNOWLEDGE_ROSTER / "src/lib.rs").read_text(encoding="utf-8")
            self.assertIn("FixtureSeventh($crate::fixture_seventh::facts::FixtureSeventhFact<$Row>)", facts)
            # Asked of every engine, asked about its samples, and never about a group it doesn't answer.
            self.assertEqual(facts.count("$($union)+::FixtureSeventh($fact) => $answer"), 2)

            manifest = generator["parse_manifest"](tomllib.loads(manifest_path.read_text(encoding="utf-8")))
            after_ts = generator["typescript_preview"](manifest)
            self.assertEqual(changed_files(before_ts, after_ts), GENERATED_TS)
            for name, tag in [
                ("Engine.ts", b'"fixture-seventh"'),
                ("DatabaseProduct.ts", b'"fixture-db"'),
                ("AnyNativePlan.ts", b'"engine": "fixture-seventh", "facts": FixtureSeventhPlanFacts'),
                ("PlanFormat.ts", b'"fixture-plan"'),
            ]:
                self.assertIn(tag, after_ts[name])

            # A handwritten engine arm in a generic file must show up as an additional authored touchpoint.
            generic_path = Path("crates/culprit-plans/src/lib.rs")
            generic = scratch / generic_path
            generic.write_bytes(generic.read_bytes() + b"\n// Unwanted generic owner branch\n")
            self.assertEqual(authored_changes(after, snapshot(scratch)), {generic_path})

    def test_duplicate_owner_tag_is_refused_before_writing_generated_files(self):
        with tempfile.TemporaryDirectory(prefix="culprit-duplicate-engine-") as directory:
            scratch = Path(directory)
            path = scratch / MANIFEST
            path.parent.mkdir(parents=True)
            data = (ROOT / MANIFEST).read_text(encoding="utf-8")
            first = data.split("[[engines]]", 2)[1]
            path.write_text(f"{data}\n[[engines]]{first}", encoding="utf-8")
            with self.assertRaises(subprocess.CalledProcessError) as refusal:
                generate(scratch, "--write")
            self.assertIn("duplicate engine tag", refusal.exception.stderr)
            self.assertEqual(set(snapshot(scratch)), {MANIFEST})


def write_harness():
    """Place the external Rust test in a scratch Cargo package without modifying the workspace."""
    directory = ROOT / "target/tmp-builder/seventh-engine-proof"
    path = directory / "Cargo.toml"
    test = ROOT / "tests/seventh_engine_proof.rs"
    crate = ROOT / "crates"
    shared = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["dependencies"]
    serde_version = json.dumps(shared["serde"]["version"])
    json_version = json.dumps(shared["serde_json"]["version"])
    directory.mkdir(parents=True, exist_ok=True)
    # Start offline resolution with the exact dependency versions already admitted by the workspace.
    # Cargo prunes unrelated packages when it resolves the smaller, independent consumer.
    shutil.copyfile(ROOT / "Cargo.lock", directory / "Cargo.lock")
    path.write_text(f"""[workspace]

[package]
name = "culprit-seventh-engine-proof"
version = "0.0.0"
edition = "2024"
publish = false

[[test]]
name = "seventh_engine_proof"
path = {json.dumps(str(test))}

[dependencies]
culprit-model = {{ path = {json.dumps(str(crate / "culprit-model"))} }}
culprit-plans = {{ path = {json.dumps(str(crate / "culprit-plans"))}, default-features = false }}
culprit-portable-roster = {{ path = {json.dumps(str(crate / "culprit-portable-roster"))}, default-features = false, features = ["plan-codecs", "sqlite"] }}
culprit-protocol = {{ path = {json.dumps(str(crate / "culprit-protocol"))} }}
culprit-check-kit = {{ path = {json.dumps(str(crate / "culprit-check-kit"))} }}
culprit-checks = {{ path = {json.dumps(str(crate / "culprit-checks"))} }}
serde = {{ version = {serde_version}, features = ["derive"] }}
serde_json = {json_version}
""", encoding="utf-8")
    print(shlex.join(["cargo", "test", "--offline", "--manifest-path", str(path)]))


if __name__ == "__main__":
    if sys.argv[1:] == ["--write-harness"]:
        write_harness()
    else:
        unittest.main()
