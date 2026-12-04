"""Source-only checks for the portable roster and its compatibility unions."""

from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

SCRIPT = Path(__file__).with_name("engine-roster.py").resolve()
SPEC = importlib.util.spec_from_file_location("engine_roster", SCRIPT)
roster = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = roster
SPEC.loader.exec_module(roster)

# SHA-256 of the tracked artifacts at 4b1d0660b.
G74_UNIONS = {
    "Engine.ts": "7d42df5cb7823c4e31de9ab87312406656c244c0618bb8b54ad0fe1626087276",
    "SqlSyntax.ts": "01ee060eb32ebaed676188c1aa201f4938791332df7df3a345f366339107e7c7",
    "DatabaseProduct.ts": "4ec38056c2002bfec79c643dc81a487ad6beb29e00f405295bd42c5fcabaa461",
}


class EngineRosterTests(unittest.TestCase):
    def setUp(self):
        self.source = roster.ROOT / roster.MANIFEST
        self.data = tomllib.loads(self.source.read_text(encoding="utf-8"))
        self.manifest = roster.parse_manifest(self.data)

    def test_generation_is_independent_of_manifest_row_order(self):
        rearranged = deepcopy(self.data)
        rearranged["engines"].reverse()
        reordered = roster.parse_manifest(rearranged)
        self.assertEqual(roster.generated_files(self.manifest), roster.generated_files(reordered))
        self.assertEqual(roster.typescript_preview(self.manifest), roster.typescript_preview(reordered))

    def test_duplicate_engine_tags_are_rejected(self):
        self.data["engines"].append(self.data["engines"][0].copy())
        with self.assertRaisesRegex(ValueError, "duplicate engine tag"):
            roster.parse_manifest(self.data)

    def test_duplicate_presentation_or_comparison_ranks_are_rejected(self):
        for field in ("presentation_rank", "comparison_rank"):
            with self.subTest(field=field):
                duplicates = deepcopy(self.data)
                duplicates["engines"][1][field] = duplicates["engines"][0][field]
                with self.assertRaisesRegex(ValueError, f"duplicate {field}"):
                    roster.parse_manifest(duplicates)

    def test_duplicate_product_tags_are_rejected(self):
        self.data["engines"][1]["products"].append(self.data["engines"][0]["products"][0])
        with self.assertRaisesRegex(ValueError, "duplicate product tag"):
            roster.parse_manifest(self.data)

    def test_rank_gaps_and_wrong_owner_paths_are_rejected(self):
        wrong_rank = deepcopy(self.data)
        wrong_rank["engines"][0]["presentation_rank"] = len(wrong_rank["engines"])
        with self.assertRaisesRegex(ValueError, "presentation_rank must be consecutive"):
            roster.parse_manifest(wrong_rank)
        self.data["engines"][0]["path"] = "crates/culprit-core"
        with self.assertRaisesRegex(ValueError, "package and path must identify"):
            roster.parse_manifest(self.data)

    def test_check_reports_missing_and_modified_files_without_writing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / roster.MANIFEST
            source.parent.mkdir(parents=True)
            source.write_bytes(self.source.read_bytes())
            app_binding = root / "app/src/gen/Engine.ts"
            app_binding.parent.mkdir(parents=True)
            app_binding.write_bytes(b"untouched")

            def command(mode):
                return subprocess.run(
                    [sys.executable, "-B", str(SCRIPT), mode, "--root", str(root)],
                    capture_output=True,
                    text=True,
                )

            missing = command("--check")
            self.assertEqual(missing.returncode, 1)
            self.assertIn("Cargo.toml", missing.stderr)
            self.assertIn("src/entries.rs", missing.stderr)
            self.assertFalse((root / roster.CRATE / "Cargo.toml").exists())
            result = command("--write")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(command("--check").returncode, 0)

            entries = root / roster.CRATE / "src/entries.rs"
            entries.write_bytes(b"stale")
            drift = command("--check")
            self.assertEqual(drift.returncode, 1)
            self.assertIn("src/entries.rs", drift.stderr)
            self.assertEqual(entries.read_bytes(), b"stale")
            self.assertEqual(command("--write").returncode, 0)
            self.assertEqual(command("--check").returncode, 0)
            self.assertEqual(app_binding.read_bytes(), b"untouched")

    def test_preview_is_byte_identical_to_g74_unions(self):
        preview = roster.typescript_preview(self.manifest)
        self.assertTrue(G74_UNIONS.keys() <= preview.keys())
        for name, digest in G74_UNIONS.items():
            with self.subTest(name=name):
                tracked = (roster.ROOT / "app/src/gen" / name).read_bytes()
                self.assertEqual(hashlib.sha256(tracked).hexdigest(), digest)
                self.assertEqual(preview[name], tracked)

    def test_plans_have_the_flat_versioned_schema_and_ordered_native_arms(self):
        preview = roster.typescript_preview(self.manifest)
        self.assertIn(b"PortablePlan & { plan_version: 1; native?: AnyNativePlan }", preview["Plan.ts"])
        self.assertEqual(preview["AnyNativePlan.ts"].splitlines()[-1],
                         b'export type AnyNativePlan = { "engine": "mssql", "facts": MssqlPlanFacts } | '
                         b'{ "engine": "yugabyte", "facts": YugabytePlanFacts } | '
                         b'{ "engine": "clickhouse", "facts": ClickHousePlanFacts };')
        ids = preview["PlanRule.ts"].splitlines()[-1].removeprefix(b"export type PlanRule = ").removesuffix(b";")
        self.assertEqual([rule.strip(b'"').decode() for rule in ids.split(b" | ")], list(self.manifest.plan_rules))
        self.assertEqual(len(self.manifest.plan_rules), 38)

    def test_rejects_repeated_rules_and_non_type_native_payloads(self):
        data = deepcopy(self.data)
        data["plan_rules"].append(data["plan_rules"][0])
        with self.assertRaisesRegex(ValueError, "duplicate plan rule ID"):
            roster.parse_manifest(data)
        self.data["engines"][0]["native_plan_facts"] = "../WrongPlanFacts"
        with self.assertRaisesRegex(ValueError, "must name a TypeScript plan facts type"):
            roster.parse_manifest(self.data)


if __name__ == "__main__":
    unittest.main()
