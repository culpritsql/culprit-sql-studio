"""Exercise the probe matcher and check public signatures in a normal Core build."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from signature_probes import Probe, check, check_success, current_check_dependencies, dependencies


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
        args = current_check_dependencies("culprit-core", "culprit_core", {"default", "locales", "telemetry"})
        check_success("admitted public API", ADMITTED_CALLS, args)
        for probe in CORE_PROBES:
            with self.subTest(probe=probe.name):
                check(probe, args)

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
            os.utime(log, (1, 1))
            self.assertIn(f"culprit_core={library.resolve()}", dependencies(log, "culprit_core", features=features))

            # A caller cannot supply this or any other artifact log to the standing test.
            result = subprocess.run([sys.executable, "-B", __file__, "--artifacts", str(log)],
                                    text=True, capture_output=True, check=False)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("unrecognized arguments: --artifacts", result.stderr)


if __name__ == "__main__":
    unittest.main()
