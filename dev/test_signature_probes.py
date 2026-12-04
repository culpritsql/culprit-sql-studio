"""Exercise the probe matcher and check public signatures in a normal Core build."""

import json
import os
import re
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from signature_probes import (
    ROOT, ArtifactInputs, Probe, argument_span, check, check_success, clean_environment,
    current_check_dependencies, dependencies, run_child, toolchain,
)


PROFILE = """
    use culprit_core::{Engine, Profile, builtin_roster};
    pub fn exercise() {
        let roster = builtin_roster();
        let admitted_postgres = roster.require(&Engine::Postgres).unwrap();
        let sqlite = roster.require(&Engine::Sqlite).unwrap();
        let postgres = admitted_postgres.spec();
        let profile = Profile {
            connection: sqlite.spec().connection,
            products: postgres.products,
            plan: postgres.plan,
            grammar: postgres.grammar,
            wire_sql_syntax: postgres.wire_sql_syntax,
            catalog: postgres.catalog,
            capabilities: postgres.capabilities,
            reporting: postgres.reporting,
            archive_placeholder_sources: postgres.archive_placeholder_sources,
        };
        CALL;
    }
"""
CALLS = {
    name: f'let _ = culprit_core::sql::{name}("SELECT 1", OWNER)'
    for name in ("reads_only_for_grammar", "read_only_statement_for_grammar", "check_for_grammar")
}
CALLS["capability_label"] = "let _ = culprit_core::Capability::Showplan.label_for_in(OWNER)"
CORE_PROBES = tuple(
    Probe(name, PROFILE.replace("CALL", call.replace("OWNER", "/*arg*/&profile/*end*/")),
          expected="ResolvedEngine", found="&Profile")
    for name, call in CALLS.items()
)
ADMITTED_CALLS = PROFILE.replace("CALL", ";\n".join(call.replace("OWNER", "admitted_postgres") for call in CALLS.values()))


RETIRED_ENGINE_PROBES = tuple(
    Probe(name, f"pub fn exercise() {{ let _ = {expression}; }}", code="E0599")
    for name, expression in (
        ("bare engine profile", "culprit_core::Engine::Postgres./*arg*/spec/*end*/()"),
        ("bare engine grammar", "culprit_core::Engine::Postgres./*arg*/grammar/*end*/()"),
        ("bare engine list", "culprit_core::Engine::/*arg*/ALL/*end*/"),
        ("legacy access constructor", "culprit_core::EngineAccess::/*arg*/for_legacy_entry/*end*/"),
        ("saved check context", "culprit_core::CheckEngines::/*arg*/Saved/*end*/"),
    )
)
RETIRED_PLAN_PROBE = Probe(
    "saved plan policy",
    "pub fn exercise(plan: &culprit_core::Plan) { let _ = culprit_plans::insights::PlanInput::/*arg*/Saved/*end*/(plan); }",
    code="E0599",
)
ADMITTED_PLAN_INPUT = """
    pub fn exercise(view: culprit_core::engines::PlanView<'_>) {
        let _ = culprit_plans::insights::PlanInput::Resolved(view);
    }
"""


# Every public plan/snapshot scoped entry is inventoried. Transitional saved APIs remain visible
# only for current lane callers, which is tracked explicitly here and at each declaration.
PLAN_ENTRIES = {
    "lib.rs": {"compare_plans_in": "", "redact_plan_in": ""},
    "view/current_type_schema.rs": {"explain_in": "view::plan_type_schema_in"},
    "view/mod.rs": {
        "hottest_step_in": "", "present_progress_plan_in": "", "plan_view_resolved": "", "with_insights_in": "",
        "with_prepared_insights": None,
    },
    "export/shares.rs": {
        "no_share_reason_in": "", "finding_no_share_reason_in": "", "shares_note_in": "",
        "workload_finding_no_share_reason_in": "",
    },
    "export/mod.rs": {
        "export_plan_in": "", "export_diff_in": "", "format_plan_tree_in": "",
        "plan_native_in": "", "prepared_in": "", "plan_engine_label_in": "", "share_in": "", "top_costs_in": "",
    },
    "export/html.rs": {"plan_html_in": "export::plan_html_in"},
    "export/markdown.rs": {"plan_markdown_in": "export::plan_markdown_in"},
    "export/svg.rs": {"diagram_in": ""},
    "insights/catalog/snapshot.rs": {"mark_plan_in": "insights::mark_plan_in",
                                    "mark_report_plan_in": "insights::mark_report_plan_in",
                                    "mark_snapshot_in": "insights::mark_snapshot_in",
                                    "mark_snapshot_keys_in": "insights::mark_snapshot_keys_in"},
    "insights/catalog.rs": {"mark_query_in": None},
    "insights/parameters.rs": {"retained_parameter_mechanism_in": "insights::retained_parameter_mechanism_in"},
    "insights/statistics.rs": {"stale_index_statistics_in": "insights::stale_index_statistics_in"},
    "insights/conversions.rs": {"conversion_evidence_in": None},
    "insights/mod.rs": {
        "annotate_in": "", "insight_set_in": "", "cheap_plan_runs_in": "",
        "coverage_note_in": None, "insights_in": None,
        "whole_read_matters_in": None, "runs_cheaply_in": None, "has_insight_in": None, "working_step_in": None,
    },
    "plan_diff.rs": {"plan_diff_for_views": "", "verify_hypothetical_index_in": None},
    "plan_compare.rs": {"compare_native_pair_in": ""},
}


# Transitional entries are pinned to their actual saved input, even if their documentation changes.
# Promoting one to a checked API requires removing it here and probing the checked operands.
SAVED_PLAN_OPERANDS = {
    "with_prepared_insights": [(0, "PlanInput")],
    "mark_query_in": [(0, "Plan")],
    "conversion_evidence_in": [(0, "PlanInput")],
    "coverage_note_in": [(0, "PlanInput")],
    "insights_in": [(0, "PlanInput")],
    "whole_read_matters_in": [(0, "PlanInput")],
    "runs_cheaply_in": [(0, "PlanInput")],
    "has_insight_in": [(0, "PlanInput")],
    "working_step_in": [(0, "PlanInput")],
    "verify_hypothetical_index_in": [(0, "Plan"), (1, "Plan"), (2, "Roster")],
    "PlanRoster::open": [(1, "Plan")],
    "PlanRoster::open_pair": [(1, "Plan"), (2, "Plan")],
    "NativeRuntimeInputPair::from_native": [(0, "Plan"), (1, "Plan")],
}

PLAN_CONSTRUCTORS = {
    ("insights/runs.rs", "WorkloadPlan::open"): "insights::WorkloadPlan::open",
    ("plan_compare.rs", "CompareCatalog::from_snapshot"): "CompareCatalog::from_snapshot",
    ("admission.rs", "PlanRoster::open"): None,
    ("admission.rs", "PlanRoster::open_pair"): None,
    ("plan_compare.rs", "NativeRuntimeInputPair::from_native"): None,
}

# Other methods receive proof via self, take text, or assemble already bound catalog evidence.
REVIEWED_PLAN_METHODS = {
    ("insights/mod.rs", "AdmittedInsights", "insights"),
    ("insights/mod.rs", "AdmittedInsights", "stated_share"),
    ("admission.rs", "PlanRoster", "parse"),
    ("admission.rs", "PlanRoster", "parse_retained"),
    ("admission.rs", "PlanRoster", "decode_portable"),
    ("plan_compare.rs", "CompareCatalogs", "new"),
}


# Single-plan entries default to a PlanView in argument zero. Pin the other
# positions explicitly so a two-operand entry cannot silently lose one check.
PLAN_OPERANDS = {
    "WorkloadPlan::open": [(0, "PlanView"), (1, "ResolvedSnapshot")],
    "CompareCatalog::from_snapshot": [(0, "PlanView"), (1, "ResolvedSnapshot")],
    "compare_plans_in": [(0, "PlanView"), (2, "PlanView")],
    "export_diff_in": [(0, "PlanView"), (1, "PlanView")],
    "plan_diff_for_views": [(0, "PlanView"), (2, "PlanView")],
    "cheap_plan_runs_in": [(0, "PlanView"), (1, "WorkloadPlan")],
    "compare_native_pair_in": [(1, "PlanView"), (2, "PlanView")],
    "finding_no_share_reason_in": [(0, "PlanView"), (2, "WorkloadPlan")],
    "no_share_reason_in": [(0, "PlanView"), (2, "WorkloadPlan")],
    "shares_note_in": [(0, "PlanView"), (1, "WorkloadPlan")],
    "with_insights_in": [(0, "PlanView"), (1, "WorkloadPlan")],
    "workload_finding_no_share_reason_in": [(0, "WorkloadPlan")],
    "mark_plan_in": [(0, "PlanView"), (1, "ResolvedSnapshot")],
    "mark_report_plan_in": [(0, "PlanView"), (1, "ResolvedSnapshot")],
    "mark_snapshot_in": [(0, "ResolvedSnapshot")],
    "mark_snapshot_keys_in": [(0, "ResolvedSnapshot")],
}


def scoped_signatures():
    source = ROOT / "crates/culprit-plans/src"
    extra_names = {"explain_in", "plan_view_resolved", "plan_diff_for_views", "with_prepared_insights"}
    for path in source.rglob("*.rs"):
        text = path.read_text()
        for match in re.finditer(r"^pub fn (\w+)\s*(?:<[^>]+>)?\((.*?)\)\s*(?:->.*?\{|\{)", text, re.M | re.S):
            name, signature = match.groups()
            if (name.endswith("_in") or name in extra_names) and re.search(
                r"\b(?:PlanView|AdmittedPlanView|PlanInput|Plan|ResolvedSnapshot|Snapshot|WorkloadPlan)\b", signature
            ):
                yield path.relative_to(source).as_posix(), name, signature, text[:match.start()]



def associated_signatures():
    source = ROOT / "crates/culprit-plans/src"
    checked = r"\b(?:PlanView|AdmittedPlanView|PlanInput|Plan|ResolvedSnapshot|Snapshot|WorkloadPlan)\b"
    for path in source.rglob("*.rs"):
        text = path.read_text()
        relative = path.relative_to(source).as_posix()
        for impl in re.finditer(r"^impl(?:<[^>]+>)?\s+(\w+)(?:<[^>]+>)?\s*\{(.*?)^\}", text, re.M | re.S):
            owner, body = impl.groups()
            for match in re.finditer(r"^    pub fn (\w+)(?:<[^>]+>)?\((.*?)\)\s*(?:->.*?\{|\{)", body, re.M | re.S):
                name, signature = match.groups()
                qualified = f"{owner}::{name}"
                if (relative, qualified) in PLAN_CONSTRUCTORS or (
                    re.search(checked, signature) and (relative, owner, name) not in REVIEWED_PLAN_METHODS
                ):
                    yield relative, qualified, signature


def plan_operand_types(signature, kinds):
    operands = []
    for index, argument in enumerate(arguments(signature)):
        _, separator, operand_type = argument.partition(":")
        if separator:
            for kind in kinds:
                if re.search(rf"\b{kind}\b", operand_type):
                    operands.append((index, kind))
    return operands


def old_export_signature_probe():
    source = """
        use culprit_core::{Roster, engines::PlanView, export::{ExportFormat, ExportOptions}};
        use culprit_plans::{CompareCatalogs, PlanDiff, export::export_diff_in};
        pub fn exercise(a: PlanView<'_>, b: PlanView<'_>, catalogs: CompareCatalogs<'_>,
                        diff: &PlanDiff, options: &ExportOptions, roster: &Roster) {
            let _ = export_diff_in((a, "A"), (b, "B"), EVIDENCE, ExportFormat::Html, options, "sample", roster);
        }
    """
    return source.replace("EVIDENCE", "catalogs"), Probe(
        "export_diff_in rejects a caller-supplied difference in its former slot",
        source.replace("EVIDENCE", "/*arg*/diff/*end*/"), expected="CompareCatalogs<'_>", found="&PlanDiff",
    )

def arguments(signature):
    depth, start = 0, 0
    for i, char in enumerate(signature):
        if char in "<[(":
            depth += 1
        elif char in ">])":
            depth -= 1
        elif char == "," and depth == 0:
            yield signature[start:i].strip()
            start = i + 1
    if signature[start:].strip():
        yield signature[start:].strip()


def plan_probes(path, name, signature, target):
    if not target:
        prefix = path.removesuffix("/mod.rs").removesuffix(".rs").replace("/", "::")
        target = name if prefix in {"lib", "plan_diff"} else f"{prefix}::{name}"
        if path == "export/shares.rs":
            target = f"export::{name}"
    operands = []
    bound = []
    for argument in arguments(signature):
        kind = argument.split(":", 1)[1]
        if "PlanView" in kind:
            value, wrong = "view", "plan"
            operand = "({}, \"sample\")" if kind.strip().startswith("(") else "{}"
        elif "ResolvedSnapshot" in kind:
            value, wrong, operand = "snapshot", "saved_snapshot", "{}"
        elif "WorkloadPlan" in kind:
            value, wrong = "workload", "raw_runs"
            operand = "Some({})" if "Option" in kind else "{}"
        else:
            operands.append("loop {}")
            continue
        bound.append((len(operands), operand, wrong))
        operands.append(operand.format(value))
    actual = plan_operand_types(signature, ("PlanView", "AdmittedPlanView", "ResolvedSnapshot", "WorkloadPlan"))
    actual = [(index, "PlanView" if kind == "AdmittedPlanView" else kind) for index, kind in actual]
    expected = PLAN_OPERANDS.get(name, [(0, "PlanView")])
    if actual != expected:
        raise AssertionError(f"{path}:{name} needs checked operands {expected}, found {actual}")


    def rust(args):
        return f'''
            use culprit_core::{{Plan, Snapshot, ResolvedSnapshot, engines::PlanView}};
            use culprit_plans::insights::{{WorkloadPlan, PlanRunContext}};
            pub fn exercise(view: PlanView<'_>, snapshot: ResolvedSnapshot<'_>,
                            workload: &WorkloadPlan<'_>, plan: &Plan, saved_snapshot: &Snapshot, raw_runs: &PlanRunContext) {{
                let _ = culprit_plans::{target}({", ".join(args)});
            }}
        '''

    for index, operand, wrong in bound:
        negative = operands[:]
        negative[index] = operand.format(f"/*arg*/{wrong}/*end*/")
        yield rust(operands), Probe(f"{target} argument {index + 1}", rust(negative))


class SignatureProbeTests(unittest.TestCase):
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

    def test_core_external_signatures(self):
        with current_check_dependencies(
            "crates/culprit-core/Cargo.toml", "culprit_core", {"default", "locales", "telemetry"}
        ) as args:
            check_success("admitted public API", ADMITTED_CALLS, args)
            for probe in (*CORE_PROBES, *RETIRED_ENGINE_PROBES):
                with self.subTest(probe=probe.name):
                    check(probe, args)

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
            features = {"default", "locales", "telemetry"}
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
                dict(artifact, features=["telemetry"]),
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
        actual = {(path, name): args for path, name, args, _ in scoped_signatures()}
        actual.update({(path, name): args for path, name, args in associated_signatures()})
        expected = {(path, name): target for path, entries in PLAN_ENTRIES.items() for name, target in entries.items()}
        expected.update(PLAN_CONSTRUCTORS)
        self.assertEqual(set(actual), set(expected))
        self.assertEqual({name for (_, name), target in expected.items() if target is None}, set(SAVED_PLAN_OPERANDS))
        for (path, name), target in expected.items():
            signature = actual[path, name]
            if target is None:
                self.assertEqual(plan_operand_types(signature, ("Plan", "PlanInput", "Snapshot", "Roster")),
                                 SAVED_PLAN_OPERANDS[name], f"{path}:{name}")
            else:
                self.assertTrue(list(plan_probes(path, name, signature, target)))

    def test_workload_constructor_checks_each_bound_operand(self):
        signature = next(signature for _, name, signature in associated_signatures() if name == "WorkloadPlan::open")
        target = PLAN_CONSTRUCTORS["insights/runs.rs", "WorkloadPlan::open"]
        probes = list(plan_probes("insights/runs.rs", "WorkloadPlan::open", signature, target))
        self.assertEqual([probe.name for _, probe in probes],
                         [f"{target} argument 1", f"{target} argument 2"])
        changed = signature.replace("ResolvedSnapshot<'a>", "&Snapshot")
        with self.assertRaisesRegex(AssertionError, "needs checked operands"):
            list(plan_probes("insights/runs.rs", "WorkloadPlan::open", changed, target))

    def test_plans_external_signatures(self):
        actual = {(path, name): args for path, name, args, _ in scoped_signatures()}
        actual.update({(path, name): args for path, name, args in associated_signatures()})
        expected = {(path, name): target for path, entries in PLAN_ENTRIES.items() for name, target in entries.items()}
        expected.update(PLAN_CONSTRUCTORS)
        probes = [
            pair
            for (path, name), target in expected.items() if target is not None
            for pair in plan_probes(path, name, actual[path, name], target)
        ]
        with current_check_dependencies(
            "crates/culprit-plans/Cargo.toml", "culprit_plans", {"default", "locales", "telemetry"},
            additional=(("culprit_core", "crates/culprit-core/Cargo.toml"),),
        ) as build:
            check_success(RETIRED_PLAN_PROBE.name, ADMITTED_PLAN_INPUT, build)
            check(RETIRED_PLAN_PROBE, build)
            for positive, negative in [*probes, old_export_signature_probe()]:
                with self.subTest(probe=negative.name):
                    check_success(negative.name, positive, build)
                    check(negative, build)


if __name__ == "__main__":
    unittest.main()
