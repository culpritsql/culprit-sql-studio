"""Coverage grouping uses the same workspace paths as the dependency guide."""
from pathlib import Path
import tempfile
import unittest

from boundary_cargo import Workspace
from coverage_summary import Coverage, render, rust_by_package, ui_by_area


def measurement(path, hits, lines):
    return {
        "filename": str(path),
        "summary": {
            "lines": {"covered": hits, "count": lines},
            "functions": {"covered": int(hits > 0), "count": 1},
        },
    }


class PackageCoverage(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "Cargo.toml").write_text("""
[workspace]
members = ["crates/culprit-*", "crates/culprit-host/nested", "crates/engines/*/*"]
exclude = ["crates/engines/demo/excluded"]
""")
        for directory in ("culprit-host", "culprit-host/nested", "engines/demo/knowledge",
                          "engines/demo/provider", "engines/demo/excluded"):
            package = self.root / "crates" / directory
            package.mkdir(parents=True)
            (package / "Cargo.toml").write_text(f'[package]\nname = "{package.name}"\n')
        self.workspace = Workspace(self.root)

    def test_engines_get_distinct_rows_even_when_no_directory_starts_with_the_crate_prefix(self):
        reports = [
            measurement(self.root / "crates/engines/demo/knowledge/src/lib.rs", 5, 6),
            measurement("crates/engines/demo/knowledge/src/rules.rs", 1, 3),
            measurement("crates/engines/demo/provider/src/lib.rs", 2, 4),
        ]
        self.assertEqual(rust_by_package(reports, self.workspace), {
            "crates/engines/demo/knowledge": Coverage(6, 9, 2, 2, files=2),
            "crates/engines/demo/provider": Coverage(2, 4, 1, 1, files=1),
        })

    def test_nearest_member_wins_and_unassigned_files_stay_in_the_totals(self):
        reports = [
            measurement("crates/culprit-host/src/lib.rs", 2, 3),
            measurement("crates/culprit-host/nested/src/lib.rs", 3, 5),
            measurement("crates/engines/demo/excluded/src/lib.rs", 0, 7),
            measurement("crates/culprit-missing/src/lib.rs", 3, 8),
        ]
        by = rust_by_package(reports, self.workspace)
        self.assertEqual(by, {
            "crates/culprit-host": Coverage(2, 3, 1, 1, files=1),
            "crates/culprit-host/nested": Coverage(3, 5, 1, 1, files=1),
            "Unassigned (crates)": Coverage(3, 15, 1, 2, files=2),
        })
        self.assertEqual(sum(by.values(), Coverage()), Coverage(8, 23, 3, 4, files=4))
        self.assertIn("| **Backend** | **34.8%** of 23 | 75.0% | |", render(by, {}))


class UiCoverage(unittest.TestCase):
    def test_only_unloaded_modules_use_an_estimate_and_coverage_is_weighted_by_lines(self):
        with tempfile.TemporaryDirectory() as temporary:
            app = Path(temporary)
            (app / "src/views/empty.ts").mkdir(parents=True)
            for path in (
                "App.tsx", "views/Table.tsx", "views/util.ts", "views/util.test.ts",
                "gen/Plan.ts", "test/helpers.ts", "views/widget.d.ts", "views/data.tsv",
            ):
                source = app / "src" / path
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_text("// title\n\n/* detail */\nexport const value = 5;\n")

            lcov = (
                f"SF:{app}/src/App.tsx\nLH:2\nLF:4\nFNH:1\nFNF:2\nend_of_record\n"
                "SF:.\\src\\views\\Table.tsx\r\nLH:3\r\nLF:5\r\nFNH:1\r\nFNF:1\r\nend_of_record\r\n"
            )
            groups = ui_by_area(app, lcov)
            self.assertEqual(groups, {
                "app/src": Coverage(2, 4, 1, 2, files=1),
                "app/src/views": Coverage(3, 6, 1, 1, files=2, unloaded=1),
            })
            summary = render(None, groups)
            self.assertNotIn("Backend", summary)
            self.assertIn("| **UI** | **50.0%** of 10 | 66.7% in loaded files | |", summary)

    def test_missing_counts_cannot_be_reported_as_zero(self):
        with self.assertRaisesRegex(ValueError, "App.tsx lacks the LF coverage count"):
            ui_by_area(Path("app"), "SF:src/App.tsx\nLH:1\nend_of_record\n")


if __name__ == "__main__":
    unittest.main()
