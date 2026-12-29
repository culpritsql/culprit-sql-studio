"""Exercise the probe matcher and check public signatures in a normal Core build."""

import fcntl
import json
import os
import re
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import tomllib
import unittest
from unittest.mock import patch

from signature_probes import (
    ROOT, ArtifactInputs, Probe, argument_span, check, check_success, clean_environment,
    current_check_dependencies, dependencies, isolated_environment, run_child, toolchain,
)


PROFILE = """
    use culprit_model::Profile;
    pub fn exercise(profile: &Profile) {
        CALL;
    }
"""
ADMITTED_OWNER = """
    use culprit_model::Roster;
    use culprit_postgres_portable::{ID, PROFILE};
    pub fn exercise() {
        let roster = Roster::new([&PROFILE], &[&ID]).unwrap();
        let admitted_postgres = roster.resolve(&ID).unwrap();
        CALL;
    }
"""
ENGINE_MANIFEST = ROOT / "crates/culprit-portable-roster/engines.toml"
CORE_DEFAULTS = {"default", "all-engines", *(owner["tag"] for owner in tomllib.loads(ENGINE_MANIFEST.read_text())["engines"])}
CALLS = {
    name: f'let _ = culprit_model::sql::{name}("SELECT 1", OWNER)'
    for name in ("reads_only_for_grammar", "read_only_statement_for_grammar", "check_for_grammar")
}
CALLS["capability_label"] = "let _ = culprit_model::Capability::EstimatedPlans.label_for_in(OWNER)"
CORE_PROBES = tuple(
    Probe(name, PROFILE.replace("CALL", call.replace("OWNER", "/*arg*/profile/*end*/")),
          expected="Engine", found="&Profile")
    for name, call in CALLS.items()
)
ADMITTED_CALLS = ADMITTED_OWNER.replace("CALL", ";\n".join(call.replace("OWNER", "admitted_postgres") for call in CALLS.values()))


RETIRED_ENGINE_PROBES = tuple(
    Probe(name, f"pub fn exercise(_id: culprit_model::EngineId) {{ let _ = {expression}; }}", code="E0599")
    for name, expression in (
        ("bare engine profile", "_id./*arg*/spec/*end*/()"),
        ("bare engine grammar", "_id./*arg*/grammar/*end*/()"),
        ("bare engine list", "culprit_model::Engine::/*arg*/ALL/*end*/"),
        ("legacy access constructor", "culprit_model::engine_access::EngineAccess::/*arg*/for_legacy_entry/*end*/"),
        ("saved check context", "culprit_model::CheckEngines::/*arg*/Saved/*end*/"),
    )
)
RETIRED_PLAN_PROBE = Probe(
    "saved plan policy",
    "pub fn exercise(plan: &culprit_model::plan::PortablePlan) { let _ = culprit_plans::insights::PlanInput::/*arg*/Saved/*end*/(plan); }",
    code="E0599",
)

# Rust checks the checked adapters and the generic wire entry points with the same
# artifacts. Each marked argument is replaced separately so a failure in one
# validation cannot hide the loss of another.
PLAN_OPERATIONS = """
    use culprit_core::analysis::plan_runs::WorkloadPlan;
    use culprit_core::{QueryStat, Snapshot, ResolvedSnapshot};
    use culprit_portable_roster::PlanView;
    use culprit_model::plan::PortablePlan;
    use culprit_portable_roster::BuiltinPlan as Plan;
    use culprit_model::plan::{ExportFormat, ExportOptions, PlanRunContext};
    use culprit_plans::{CompareCatalogs, PlanDiff, export::export_diff_in};
    pub fn exercise(view: PlanView<'_>, snapshot: ResolvedSnapshot<'_>, row: &QueryStat,
                    checked: &Plan, portable: &PortablePlan, saved_snapshot: &Snapshot,
                    runs: &PlanRunContext, catalogs: CompareCatalogs<'_>, diff: &PlanDiff,
                    options: &ExportOptions, roster: &culprit_model::Roster) {
        let scope = culprit_core::analysis::plan_presentation::scope(roster);
        let _ = scope.open(OPEN);
        let _ = scope.open_pair(LEFT, RIGHT);
        let _ = WorkloadPlan::open(VIEW, SNAPSHOT, ROW);
        let _ = export_diff_in((checked, "A"), (checked, "B"), CATALOGS, ExportFormat::Html, options, "sample", scope);
        let _ = culprit_core::analysis::plan_catalog::compare_catalog_in(CATALOG_PLAN, CATALOG_SNAPSHOT);
        let _ = culprit_plans::export::shares_note_in(
            scope.open(checked).unwrap(), Some(MEASUREMENT));
    }
"""
CHECKED_PLAN_OPERANDS = {
    "OPEN": ("checked", "portable"),
    "LEFT": ("checked", "portable"),
    "RIGHT": ("checked", "portable"),
    "VIEW": ("view", "checked"),
    "SNAPSHOT": ("snapshot", "saved_snapshot"),
    "ROW": ("row", "runs"),
    "CATALOGS": ("catalogs", "diff"),
    "CATALOG_PLAN": ("view", "checked"),
    "CATALOG_SNAPSHOT": ("snapshot", "saved_snapshot"),
    "MEASUREMENT": ("runs", "row"),
}


def plan_operation(rejected=None):
    def operand(match):
        name = match[0]
        admitted, invalid = CHECKED_PLAN_OPERANDS[name]
        return f"/*arg*/{invalid}/*end*/" if name == rejected else admitted

    return re.sub(r"\b(?:" + "|".join(CHECKED_PLAN_OPERANDS) + r")\b", operand, PLAN_OPERATIONS)


class SignatureProbeTests(unittest.TestCase):
    def test_probes_share_the_lock_of_the_packages_that_they_share(self):
        with TemporaryDirectory() as ambient, TemporaryDirectory() as private:
            with patch.dict(os.environ, {"CARGO_HOME": ambient}):
                own = isolated_environment(Path(private).resolve())["CARGO_HOME"]
            with open(f"{own}/.package-cache", "a") as held, open(f"{ambient}/.package-cache", "a") as other:
                fcntl.flock(held, fcntl.LOCK_EX)
                self.assertRaises(BlockingIOError, fcntl.flock, other, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_exact_argument(self):
        check(Probe("span in utf-8 source", 'fn receive(_: u32) {}\nfn probe() { receive(/*arg*/"é"/*end*/); }'))

    def test_expected_and_found_types_are_part_of_the_match(self):
        source = 'fn receive(_: u32) {} fn probe() { receive(/*arg*/"sample"/*end*/); }'
        check(Probe("expected types", source, expected="u32", found="&str"))
        for wrong in (Probe("wrong expected", source, expected="u64"), Probe("wrong found", source, found="String")):
            with self.subTest(probe=wrong.name), self.assertRaisesRegex(AssertionError, "expected only E0308"):
                check(wrong)

    def test_matching_type_is_a_probe_failure(self):
        with self.assertRaisesRegex(AssertionError, "expected only E0308"):
            check(Probe("unexpected success", "fn receive(_: u32) {} fn probe() { receive(/*arg*/1/*end*/); }"))

    def test_other_errors_are_probe_failures(self):
        for source in (
            "fn probe() { missing(/*arg*/1/*end*/); }",
            'fn receive(_: u32) {} fn probe() { let _: u32 = "other"; receive(/*arg*/1/*end*/); }',
            'fn receive(_: u32) {} fn probe() { receive(/*arg*/"sample"/*end*/); unknown(); }',
        ):
            with self.subTest(source=source), self.assertRaisesRegex(AssertionError, "expected only E0308"):
                check(Probe("unrelated error", source))

    def test_signal_exit_does_not_certify_an_expected_diagnostic(self):
        probe = Probe("compiler stopped", 'fn probe() { receive(/*arg*/"sample"/*end*/); }')
        start, end = argument_span(probe.source)
        path = Path("probe.rs")
        diagnostic = json.dumps({
            "level": "error", "message": "mismatched types", "code": {"code": "E0308"},
            "spans": [{"is_primary": True, "file_name": str(path), "byte_start": start, "byte_end": end}],
        })
        with patch("signature_probes.compile_source", return_value=(path, subprocess.CompletedProcess([], 1, "", diagnostic))):
            check(probe)
        with patch("signature_probes.compile_source", return_value=(path, subprocess.CompletedProcess([], -9, "", diagnostic))):
            with self.assertRaisesRegex(AssertionError, "marked argument .*exit -9"):
                check(probe)
        with patch("signature_probes.compile_source", return_value=(path, subprocess.CompletedProcess([], 1, "", "plain compiler error"))):
            with self.assertRaisesRegex(AssertionError, "plain compiler error"):
                check(probe)

    @unittest.skipUnless(os.name == "posix", "process group control")
    def test_deadline_keeps_output_and_reaps_the_child_group(self):
        with TemporaryDirectory() as temporary:
            heartbeat = Path(temporary) / "heartbeat"
            for descendant in (False, True):
                writer = (
                    "from pathlib import Path; import time\n"
                    f"path = Path({str(heartbeat)!r})\n"
                    "print('probe diagnostic', flush=True)\n"
                    "while True:\n"
                    "    path.write_text(str(time.monotonic_ns()))\n"
                    "    time.sleep(0.01)\n"
                )
                program = (
                    f"import subprocess; subprocess.Popen([{sys.executable!r}, '-c', {writer!r}]).wait()"
                    if descendant else writer
                )
                with self.subTest(descendant=descendant), self.assertRaisesRegex(TimeoutError, "probe diagnostic"):
                    run_child([sys.executable, "-c", program], timeout=1)
                stopped_at = heartbeat.read_text()
                time.sleep(0.06)
                self.assertEqual(heartbeat.read_text(), stopped_at)
        self.assertFalse(Path(temporary).exists())

    @unittest.skipUnless(os.name == "posix", "executable wrapper fixture")
    def test_private_host_build_ignores_overrides_and_checks_fresh_signatures(self):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            parent = folder / "checkout-parent"
            root = parent / "checkout"
            root.mkdir(parents=True)
            manifest = root / "Cargo.toml"
            manifest.write_text(
                '[package]\nname = "probe_fixture"\nversion = "0.1.0"\nedition = "2024"\n'
                '[workspace]\nmembers = ["dep"]\n[dependencies]\ncompanion = { path = "dep" }\n',
                encoding="utf-8",
            )
            (root / "Cargo.lock").write_text(
                'version = 4\n\n[[package]]\nname = "companion"\nversion = "0.1.0"\n\n'
                '[[package]]\nname = "probe_fixture"\nversion = "0.1.0"\ndependencies = ["companion"]\n',
                encoding="utf-8",
            )
            foreign = folder / "foreign"
            for package, value in ((root / "dep", "owned"), (foreign, "foreign")):
                (package / "src").mkdir(parents=True)
                (package / "Cargo.toml").write_text(
                    '[package]\nname = "companion"\nversion = "0.1.0"\nedition = "2024"\n', encoding="utf-8"
                )
                (package / "src/lib.rs").write_text(f'pub const ORIGIN: &str = "{value}";\n', encoding="utf-8")
            (root / "src").mkdir()
            source = root / "src/lib.rs"
            narrow = "pub fn receive(_: u32      ) {}\n"
            wide = "pub fn receive(_: impl Copy) {}\n"
            self.assertEqual(len(narrow), len(wide))
            support = (
                'pub const CONFIG: &str = env!("PROBE_CONFIG");\n'
                'const _: () = assert!(companion::ORIGIN.as_bytes()[0] == b\'o\');\n'
            )
            (root / ".cargo").mkdir()
            (root / ".cargo/config.toml").write_text('[env]\nPROBE_CONFIG = "admitted"\n', encoding="utf-8")
            source.write_text(narrow + support, encoding="utf-8")
            stamp = source.stat()
            tools = toolchain()
            env = clean_environment()
            env.update(RUSTC=str(tools.rustc), CARGO_BUILD_JOBS="4", CARGO_PROFILE_DEV_DEBUG="0")
            warm_cache = folder / "warm"
            warmed = run_child([tools.cargo, "check", "--locked", "--target", tools.host, "--target-dir", warm_cache],
                               cwd=root, env=env)
            self.assertEqual(warmed.returncode, 0, warmed.stderr)
            self.assertTrue(list(warm_cache.rglob("libprobe_fixture*.rmeta")))

            marker = folder / "wrapper-called"
            wrapper = folder / "wrapper"
            wrapper.write_text(f'#!/bin/sh\ntouch "{marker}"\nexit 1\n', encoding="utf-8")
            wrapper.chmod(0o700)
            cargo_home = folder / "ambient-home"
            cargo_home.mkdir()
            paths_override = f"paths = [{json.dumps(str(foreign))}]\n"
            (cargo_home / "config.toml").write_text(paths_override, encoding="utf-8")
            (parent / ".cargo").mkdir()
            (parent / ".cargo/config.toml").write_text(paths_override, encoding="utf-8")
            probe = Probe("narrow", 'pub fn test() { probe_fixture::receive(/*arg*/"sample"/*end*/); }')
            overrides = {
                "RUSTC": str(wrapper), "RUSTC_WRAPPER": str(wrapper), "RUSTC_WORKSPACE_WRAPPER": str(wrapper),
                "RUSTFLAGS": "--unsupported-flag", "CARGO_ENCODED_RUSTFLAGS": "--unsupported-flag",
                "CARGO_HOME": str(cargo_home), "CARGO_BUILD_TARGET": "nonexistent-target",
                "CARGO_TARGET_DIR": str(warm_cache), "CARGO_BUILD_BUILD_DIR": str(warm_cache),
            }
            with patch.dict(os.environ, overrides):
                for name, signature, accepts in [("probes-🧪", narrow, True), ("probes-{workspace-root}", wide, False)]:
                    source.write_text(signature + support, encoding="utf-8")
                    os.utime(source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
                    self.assertEqual(source.stat().st_size, stamp.st_size)
                    self.assertEqual(source.stat().st_mtime_ns, stamp.st_mtime_ns)
                    target_parent = folder / name
                    target_parent.mkdir()
                    with current_check_dependencies(manifest, "probe_fixture", set(), root=root,
                                                    temporary_parent=target_parent) as build:
                        self.assertTrue(build.directory.is_relative_to(target_parent.resolve()))
                        self.assertTrue((build.directory / "build").is_dir())
                        self.assertTrue((build.directory / "target").is_dir())
                        if accepts:
                            check(probe, build)
                        else:
                            with self.assertRaisesRegex(AssertionError, "exit 0"):
                                check(probe, build)
                    self.assertFalse(build.directory.exists())
                    self.assertEqual(list(target_parent.iterdir()), [])
                with self.assertRaisesRegex(RuntimeError, "configuration above the probe directory"):
                    with current_check_dependencies(manifest, "probe_fixture", set(), root=root, temporary_parent=parent):
                        self.fail("ancestor configuration was admitted")
            self.assertFalse(marker.exists())

    def test_artifact_log_checks_completed_build_target_features_and_artifact(self):
        with TemporaryDirectory() as temporary:
            log = Path(temporary) / "log.jsonl"
            library = Path(temporary) / "libculprit_core.rmeta"
            features = {"default", "locales"}
            with self.assertRaisesRegex(ValueError, "missing Cargo artifact log"):
                dependencies(log, "culprit_core")
            log.touch()
            with self.assertRaisesRegex(ValueError, "no successful Cargo build"):
                dependencies(log, "culprit_core")
            artifact = {
                "reason": "compiler-artifact", "target": {"name": "culprit_core", "kind": ["lib"]},
                "profile": {"test": False, "opt_level": "0", "debug_assertions": True},
                "features": sorted(features), "filenames": [str(library)],
            }
            finished = {"reason": "build-finished", "success": True}

            def write(event):
                log.write_text(f"{json.dumps(event)}\n{json.dumps(finished)}\n")

            for incompatible in (
                dict(artifact, profile=dict(artifact["profile"], opt_level="3")),
                dict(artifact, features=["locales"]),
                dict(artifact, target=dict(artifact["target"], kind=["bin"])),
            ):
                write(incompatible)
                with self.assertRaisesRegex(ValueError, "required dev check and features"):
                    dependencies(log, "culprit_core", features=features)

            write(artifact)
            with self.assertRaisesRegex(ValueError, "missing culprit_core artifact"):
                dependencies(log, "culprit_core", features=features)
            library.touch()
            manifest = Path(temporary) / "core" / "Cargo.toml"
            with self.assertRaisesRegex(ValueError, "artifact is not from"):
                dependencies(log, "culprit_core", features=features, manifest=manifest)
            write(dict(artifact, manifest_path=str(manifest)))
            with self.assertRaisesRegex(ValueError, "artifact is not from"):
                dependencies(log, "culprit_core", features=features, manifest=manifest.with_name("Other.toml"))
            self.assertIn(
                f"culprit_core={library.resolve()}",
                dependencies(log, "culprit_core", features=features, manifest=manifest),
            )
            os.utime(log, (1, 1))
            self.assertIn(f"culprit_core={library.resolve()}", dependencies(log, "culprit_core", features=features))

            # A caller cannot supply this or any other artifact log to the standing test.
            result = run_child([sys.executable, "-B", __file__, "--artifacts", str(log)])
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("unrecognized arguments: --artifacts", result.stderr)

            inputs = ArtifactInputs(
                ((Path(temporary) / "private").resolve(),), {manifest.resolve()}, Path(temporary) / "cargo-home"
            )
            artifact["target"]["src_path"] = str(manifest.parent / "src/lib.rs")
            artifact["package_id"] = "path+file:///fixture"
            write(dict(artifact, manifest_path=str(manifest)))
            with self.assertRaisesRegex(ValueError, "artifact outside the private build"):
                dependencies(log, "culprit_core", inputs=inputs)
            write(dict(artifact, manifest_path=str(manifest.with_name("Other.toml"))))
            with self.assertRaisesRegex(ValueError, "unadmitted package input"):
                dependencies(log, "culprit_core", inputs=inputs)

    def test_plans_signature_inventory(self):
        placeholders = re.findall(r"\b[A-Z_]{3,}\b", PLAN_OPERATIONS)
        self.assertCountEqual(placeholders, CHECKED_PLAN_OPERANDS.keys())

    def test_workload_constructor_checks_each_bound_operand(self):
        for name in ("VIEW", "SNAPSHOT", "ROW"):
            self.assertEqual(len(re.findall(r"/\*arg\*/", plan_operation(name))), 1)

    def test_external_signatures_of_core_and_plans(self):
        with current_check_dependencies(
            "crates/culprit-core/Cargo.toml", "culprit_core", CORE_DEFAULTS,
            additional=(
                ("culprit_plans", "crates/culprit-plans/Cargo.toml"),
                ("culprit_portable_roster", "crates/culprit-portable-roster/Cargo.toml"),
                ("culprit_model", "crates/culprit-model/Cargo.toml"),
                ("culprit_postgres_portable", "crates/engines/postgres/portable/Cargo.toml"),
            ),
        ) as build:
            check_success("admitted public API", ADMITTED_CALLS, build)
            check_success("admitted plan operations", plan_operation(), build)
            for probe in (*CORE_PROBES, *RETIRED_ENGINE_PROBES, RETIRED_PLAN_PROBE):
                with self.subTest(probe=probe.name):
                    check(probe, build)
            for name in CHECKED_PLAN_OPERANDS:
                with self.subTest(operand=name):
                    check(Probe(f"plan operation {name}", plan_operation(name)), build)


if __name__ == "__main__":
    unittest.main()
