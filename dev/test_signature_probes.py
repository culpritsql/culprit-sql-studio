"""Run probe self-tests and optionally the external public-API tests for a Cargo build."""

from pathlib import Path
import sys
import unittest

from signature_probes import Probe, check, dependencies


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
        if ARTIFACTS is None:
            self.skipTest("pass --artifacts with Cargo's JSON output to check the built crate")
        args = dependencies(ARTIFACTS, "culprit_core")
        for probe in CORE_PROBES:
            with self.subTest(probe=probe.name):
                check(probe, args)


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--artifacts":
        ARTIFACTS = Path(sys.argv[2])
        del sys.argv[1:3]
    unittest.main()
