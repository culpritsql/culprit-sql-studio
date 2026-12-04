"""Exercise source declaration and catalog membership failures without invoking Cargo."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("check_source_catalog", Path(__file__).with_name("check-source-catalog.py"))
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)

PROVIDER = Path("crates/providers/culprit-example")
SOURCES = PROVIDER / "src/sources.rs"
COVERAGE = """
pub mod source_id {
    pub const UNUSED: &str = "unused";
    pub const QUERY_LOG: &str = culprit_model::Source::QUERY_LOG.name;
    pub const CURRENT_REQUEST_MEMORY: &str = culprit_model::Source::CURRENT_REQUEST_MEMORY.name;
    pub const SHARED_RESOURCE_DETAILS: &str = culprit_model::Source::SHARED_RESOURCE_DETAILS.name;
    pub const ALL: &[&str] = &[
        TABLES, QUERY_LOG, CURRENT_REQUEST_MEMORY, SHARED_RESOURCE_DETAILS,
        crate::telemetry::LATE_SOURCE,
    ];
}
"""
MODEL_COVERAGE = """
impl Source {
    pub const QUERY_LOG: Self = Self { name: "query log", reads: "any", delivers: &[] };
    pub const CURRENT_REQUEST_MEMORY: Self = Self { name: "current request memory", reads: "refusal", delivers: &[] };
    pub const SHARED_RESOURCE_DETAILS: Self = Self { name: "shared resource details", reads: "refusal", delivers: &[] };
}
"""


class SourceCatalogTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.write(CHECK.CORE_COVERAGE, COVERAGE)
        self.write(CHECK.MODEL_COVERAGE, MODEL_COVERAGE)
        self.write(PROVIDER / "Cargo.toml", '[package]\nname = "culprit-example"')

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def errors(self, sources):
        self.write(SOURCES, sources)
        return list(CHECK.check_sources(self.root))

    def test_group_union_and_core_owned_descriptors(self):
        self.assertEqual(self.errors("""
pub const ALL: &[Source] = &[self::TABLES, LATE, QUERY_LOG, CURRENT_REQUEST_MEMORY];
const TABLES: Source = Source { name: source_id::TABLES, reads: "tables", delivers: &[] };
const LATE: Source = source(telemetry::LATE_SOURCE, "late");
const QUERY_LOG: Source = Source::QUERY_LOG;
const CURRENT_REQUEST_MEMORY: Source = Source {
    reads: "native read", name: source_id::CURRENT_REQUEST_MEMORY, delivers: &[],
};
// const EXAMPLE: Source = Source::QUERY_LOG;
"""), [])

    def test_declared_constant_must_be_named_in_all(self):
        self.assertEqual(self.errors("""pub const ALL: &[Source] = &[TABLES /*, UNLISTED */];
const TABLES: Source = Source { name: source_id::TABLES, reads: "tables", delivers: &[] };
pub(crate) const UNLISTED: culprit_core::Source = Source::QUERY_LOG;
"""), [f"{SOURCES}:3: UNLISTED is missing from this provider's ALL"])

    def test_id_declaration_does_not_count_as_group_membership(self):
        self.assertEqual(self.errors("""pub const ALL: &[Source] = &[UNUSED];
const UNUSED: Source = source(source_id::UNUSED, "unused");
"""), [f"{SOURCES}:2: UNUSED uses source_id::UNUSED, which is missing from core's source catalog"])

    def test_local_alias_is_resolved_and_its_target_is_checked(self):
        sources = """pub const ALL: &[Source] = &[TABLES];
const TABLES: Source = Source { name: crate::collector::ID, reads: "tables", delivers: &[] };
"""
        alias_file = PROVIDER / "src/collector.rs"
        self.write(alias_file, "pub(crate) const ID: &str = culprit_core::source_id::TABLES;")
        self.assertEqual(self.errors(sources), [])
        self.write(alias_file, "pub(crate) const ID: &str = culprit_core::source_id::UNUSED;")
        self.assertEqual(self.errors(sources), [
            f"{SOURCES}:2: TABLES uses crate::collector::ID, which is missing from core's source catalog",
        ])

    def test_mysql_projection_checks_both_list_membership_and_source_id_uniqueness(self):
        declarations = CHECK.KNOWLEDGE / "mysql/knowledge/src/reads/sources.rs"
        provider = "pub use culprit_mysql_knowledge::reads::sources::{ALL, ONE, TWO};"
        owner = """
pub const ONE: Source = source("one", "first");
pub const TWO: Source = source("two", "second");
pub const ALL: &[Source] = &[ONE, TWO];
"""
        self.write(declarations, owner)
        self.write(CHECK.KNOWLEDGE / "mysql/knowledge/src/reads.rs", "")
        self.write(CHECK.KNOWLEDGE / "mysql/knowledge/src/jobs.rs", "")
        CHECK.mysql_inventory(self.root, provider)
        with self.assertRaisesRegex(ValueError, "must be listed in ALL"):
            CHECK.mysql_inventory(self.root, provider.replace(", TWO", ""))
        self.write(declarations, owner.replace('source("two",', 'source("one",'))
        with self.assertRaisesRegex(ValueError, "duplicate source IDs"):
            CHECK.mysql_inventory(self.root, provider)

    def test_sqlite_projection_rejects_an_owner_source_omitted_by_the_provider(self):
        self.write(CHECK.KNOWLEDGE / "sqlite/knowledge/src/reads.rs", """
pub const FIRST: &str = "first";
pub const SECOND: &str = "second";
pub const SOURCES: &[Source] = &[Source { name: FIRST }, Source { name: SECOND }];
""")
        provider = """
pub use culprit_sqlite_knowledge::reads::SOURCES as ALL;
pub const FIRST: Source = declared(reads::FIRST);
"""
        CHECK.sqlite_inventory(self.root, provider + "pub const SECOND: Source = declared(reads::SECOND);", {})
        with self.assertRaisesRegex(ValueError, "knowledge inventory disagree"):
            CHECK.sqlite_inventory(self.root, provider, {})

    def test_mssql_owner_id_comes_from_the_declared_source(self):
        declarations = CHECK.KNOWLEDGE / "mssql/knowledge/src/read_sources.rs"
        self.write(declarations, """
pub mod catalog {
    pub const TABLES: super::SourceDeclaration = source!("tables", label);
}
""")
        self.assertEqual(CHECK.mssql_owner_id(self.root, "read_sources::catalog::TABLES.id", ""), "tables")
        with self.assertRaisesRegex(ValueError, "missing SQL Server knowledge declaration"):
            CHECK.mssql_owner_id(self.root, "read_sources::catalog::UNKNOWN.id", "")


if __name__ == "__main__":
    unittest.main()
