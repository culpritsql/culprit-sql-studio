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
    pub const SHARED_RESOURCE_DETAILS: Self = Self { name: "shared-resource-details", reads: "refusal", delivers: &[] };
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

    def test_group_union_and_model_owned_descriptors(self):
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
"""), [f"{SOURCES}:2: UNUSED: uses source_id::UNUSED, which is missing from core's source catalog"])

    def test_local_alias_is_resolved_and_its_target_is_checked(self):
        sources = """pub const ALL: &[Source] = &[TABLES];
const TABLES: Source = Source { name: crate::collector::ID, reads: "tables", delivers: &[] };
"""
        alias_file = PROVIDER / "src/collector.rs"
        self.write(alias_file, "pub(crate) const ID: &str = culprit_core::source_id::TABLES;")
        self.assertEqual(self.errors(sources), [])
        self.write(alias_file, "pub(crate) const ID: &str = culprit_core::source_id::UNUSED;")
        self.assertEqual(self.errors(sources), [
            f"{SOURCES}:2: TABLES: uses crate::collector::ID, which is missing from core's source catalog",
        ])

    def owner_errors(self, engine, sources):
        provider = Path(f"crates/providers/culprit-{engine}")
        self.write(provider / "Cargo.toml", f'[package]\nname = "culprit-{engine}-provider"')
        self.write(provider / "src/sources.rs", sources)
        self.write(SOURCES, "pub const ALL: &[Source] = &[];")
        return list(CHECK.check_sources(self.root))

    def test_owner_reexport_checks_membership_in_the_declaring_crate(self):
        inventory = Path("crates/engines/mysql/knowledge/src/reads/sources.rs")
        declaration = 'pub const TABLES: Source = Source { name: "tables", reads: "tables", delivers: &[] };\n'
        sources = "pub use culprit_mysql_knowledge::reads::sources::{ALL, TABLES};"
        self.write(inventory, declaration + "pub const ALL: &[Source] = &[TABLES];")
        self.assertEqual(self.owner_errors("mysql", sources), [])
        self.write(inventory, declaration + "pub const ALL: &[Source] = &[];")
        self.assertEqual(self.owner_errors("mysql", sources), [f"{inventory}:1: TABLES is missing from this provider's ALL"])

    def test_owner_array_projection_checks_adapter_aliases(self):
        self.write(Path("crates/engines/sqlite/knowledge/src/reads.rs"), """
const TABLES: &str = "tables";
const OTHER: &str = "other";
pub const SOURCES: &[Source] = &[Source { name: TABLES, reads: "tables", delivers: &[] }];
""")
        sources = """pub use culprit_sqlite_knowledge::reads::SOURCES as ALL;
pub const TABLES: Source = declared(reads::TABLES);
"""
        self.assertEqual(self.owner_errors("sqlite", sources), [])
        self.assertEqual(self.owner_errors("sqlite", sources.replace("reads::TABLES", "reads::OTHER")), [
            "crates/providers/culprit-sqlite/src/sources.rs:2: TABLES is missing from this provider's ALL",
        ])

    def test_owner_read_declaration_resolves_the_projected_id(self):
        self.write(Path("crates/engines/mssql/knowledge/src/read_sources.rs"), """
pub mod catalog {
    pub const TABLES: super::SourceDeclaration = source!("tables", label);
}
""")
        sources = """pub const ALL: &[Source] = &[TABLES];
pub const TABLES: Source = Source { name: read_sources::catalog::TABLES.id, reads: label, delivers: &[] };
"""
        self.assertEqual(self.owner_errors("mssql", sources), [])
        self.assertEqual(self.owner_errors("mssql", sources.replace("TABLES.id", "UNKNOWN.id")), [
            "crates/providers/culprit-mssql/src/sources.rs:2: TABLES: cannot resolve owner source ID read_sources::catalog::UNKNOWN.id",
        ])

    def test_timescale_import_is_counted_as_a_declaration(self):
        self.write(Path("crates/engines/postgres/knowledge/src/timescale/jobs.rs"),
                   'pub const JOBS: Source = Source { name: "jobs", reads: label, delivers: &[] };')
        sources = """pub use culprit_postgres_knowledge::timescale::jobs::{JOBS};
pub const ALL: &[Source] = &[JOBS];
"""
        self.assertEqual(self.owner_errors("postgres", sources), [])
        self.assertEqual(self.owner_errors("postgres", sources.replace("&[JOBS]", "&[]")), [
            "crates/providers/culprit-postgres/src/sources.rs:1: JOBS is missing from this provider's ALL",
        ])

    def test_owner_read_projection_requires_every_macro_entry(self):
        reads = Path("crates/engines/clickhouse/knowledge/src/reads")
        self.write(reads / "source_id.rs", 'pub const TABLES: &str = "tables";')
        self.write(reads / "mod.rs", """
macro_rules! reads {
    ($($marker:ident: $name:ident, $key:literal;)*) => {
        pub const READS: &[Read] = &[$($marker::READ),+];
    };
}
reads! { Tables: TABLES, "key"; }
""")
        sources = """use culprit_clickhouse_knowledge::reads::{READS, Tables};
pub const TABLES: Source = Tables::READ.source;
pub const ALL: &[Source] = &{
    let mut sources = [TABLES; READS.len()];
    let mut index = 0;
    while index < READS.len() {
        sources[index] = READS[index].source;
        index += 1;
    }
    sources
};
"""
        self.assertEqual(self.owner_errors("clickhouse", sources), [])
        with self.assertRaisesRegex(ValueError, "expected ALL to project every owner READS entry"):
            self.owner_errors("clickhouse", sources.replace("index += 1", "index += 2"))
        self.write(reads / "source_id.rs", "")
        with self.assertRaisesRegex(ValueError, "source ID TABLES"):
            self.owner_errors("clickhouse", sources)


if __name__ == "__main__":
    unittest.main()
