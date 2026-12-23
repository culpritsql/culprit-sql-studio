"""The source check fails for a source that nothing lists."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("check_source_catalog", Path(__file__).with_name("check-source-catalog.py"))
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)

DECLARED = """
use culprit_model::Source;
pub const TABLES: Source = Source { name: "tables", reads: key!("tables"), delivers: &[] };
pub const WAITS: culprit_model::Source = Waits::READ.source;
"""


class SourceCatalogTests(unittest.TestCase):
    def problems(self, knowledge, provider=""):
        with tempfile.TemporaryDirectory() as root:
            for package, text in (("knowledge", knowledge), ("provider", provider)):
                source = Path(root, "crates/engines/example", package, "src/sources.rs")
                source.parent.mkdir(parents=True)
                source.write_text(text, encoding="utf-8")
            return list(CHECK.problems(Path(root)))

    def test_every_declared_source_is_listed(self):
        self.assertEqual(self.problems(DECLARED + "pub const ALL: &[Source] = &[TABLES, WAITS];"), [])
        [problem] = self.problems(DECLARED + "pub const ALL: &[Source] = &[TABLES];\n// WAITS")
        self.assertIn("sources.rs:4: WAITS isn't on the engine's list", problem)
        [problem] = self.problems(DECLARED + "pub const ALL: &[Source] = &[TABLES];\nconst SOME: &[Source] = &[WAITS];")
        self.assertIn("WAITS isn't", problem)

    def test_a_provider_declares_no_source_of_its_own(self):
        [problem] = self.problems(DECLARED + "pub const ALL: &[Source] = &[TABLES, WAITS];",
                                  "fn read() { failed(&Source { name: \"waits\", ..TABLES }) }")
        self.assertIn("Move this one", problem)

    def test_an_empty_search_is_no_pass(self):
        self.assertIn("reads the wrong files", self.problems("")[0])


if __name__ == "__main__":
    unittest.main()
