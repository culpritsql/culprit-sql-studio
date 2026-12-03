"""Exercise the probe matcher and check public signatures in a normal Core build."""

import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from signature_probes import Probe, check, current_check_dependencies, dependencies


ARTIFACTS = None
PROFILE = """
    use culprit_core::{Engine, Profile, builtin_roster};
    pub fn exercise() {
        let roster = builtin_roster();
        let postgres = roster.require(&Engine::Postgres).unwrap();
        let sqlite = roster.require(&Engine::Sqlite).unwrap();
        let postgres = postgres.spec();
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
CORE_PROBES = tuple(
    Probe(name, PROFILE.replace("CALL", f'let _ = culprit_core::sql::{name}("SELECT 1", /*arg*/&profile/*end*/)'))
    for name in ("reads_only_for_grammar", "read_only_statement_for_grammar", "check_for_grammar")
) + (
    Probe("capability_label", PROFILE.replace(
        "CALL", "let _ = culprit_core::Capability::Showplan.label_for_in(/*arg*/&profile/*end*/)"
    )),
)


class SignatureProbeTests(unittest.TestCase):
    def test_exact_argument(self):
        check(Probe("span in utf-8 source", 'fn receive(_: u32) {}\nfn probe() { receive(/*arg*/"é"/*end*/); }'))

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
        args = (current_check_dependencies("culprit-core", "culprit_core", {"default", "locales", "telemetry"})
                if ARTIFACTS is None else dependencies(ARTIFACTS, "culprit_core"))
        for probe in CORE_PROBES:
            with self.subTest(probe=probe.name):
                check(probe, args)

    def test_artifact_log_must_be_present_current_and_from_the_expected_profile(self):
        with TemporaryDirectory() as temporary:
            log = Path(temporary) / "log.jsonl"
            with self.assertRaisesRegex(ValueError, "missing Cargo artifact log"):
                dependencies(log, "culprit_core", checked_since=1)
            log.touch()
            with self.assertRaisesRegex(ValueError, "stale Cargo artifact log"):
                dependencies(log, "culprit_core", checked_since=log.stat().st_mtime_ns + 1)
            with self.assertRaisesRegex(ValueError, "no successful Cargo build"):
                dependencies(log, "culprit_core")
            artifact = {
                "reason": "compiler-artifact", "target": {"name": "culprit_core"},
                "profile": {"test": False, "opt_level": "3", "debug_assertions": False},
                "features": ["default", "locales", "telemetry"],
                "filenames": [str(Path(temporary) / "libculprit_core.rmeta")],
            }
            finished = {"reason": "build-finished", "success": True}
            log.write_text(f"{json.dumps(artifact)}\n{json.dumps(finished)}\n")
            with self.assertRaisesRegex(ValueError, "required dev check and features"):
                dependencies(log, "culprit_core", features={"default", "locales", "telemetry"})


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--artifacts":
        ARTIFACTS = Path(sys.argv[2])
        del sys.argv[1:3]
    unittest.main()
