"""Exercise source declaration and catalog membership failures without invoking Cargo."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("check_source_catalog", Path(__file__).with_name("check-source-catalog.py"))
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)

PROVIDER = Path("crates/engines/example/provider")
SOURCES = PROVIDER / "src/sources.rs"
COVERAGE = """
pub mod source_id {
    pub const UNUSED: &str = "unused";
    pub const TABLES: &str = "tables";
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
        self.write(Path("crates/culprit-core/src/telemetry/resources.rs"),
                   'pub const LATE_SOURCE: &str = "late";')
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
        provider = Path(f"crates/engines/{engine}/provider")
        self.write(provider / "Cargo.toml", f'[package]\nname = "culprit-{engine}-provider"')
        if engine == "mssql":
            self.write(Path("crates/engines/mssql/knowledge/src/sources.rs"), sources)
            sources = "pub use culprit_mssql_knowledge::sources::*;"
        self.write(provider / "src/sources.rs", sources)
        self.write(SOURCES, "pub const ALL: &[Source] = &[];")
        return list(CHECK.check_sources(self.root))

    def test_only_listed_imports_from_their_declaring_module_enter_the_catalog(self):
        self.write(CHECK.MODEL_COVERAGE, """
pub const DATA_SOURCE: &str = "tables";
pub mod sources {
    pub const DATA: &str = super::DATA_SOURCE;
    pub const UNLISTED: &str = "unlisted";
}
pub mod elsewhere { pub const DATA: &str = "wrong module"; }
""")
        self.write(Path("crates/engines/mssql/knowledge/src/catalog/capture.rs"),
                   'pub const OPERATIONS: &str = "index operations";')
        coverage = """
pub mod source_id {
    pub use culprit_model::coverage::sources::{DATA as TABLES, UNLISTED};
    use culprit_mssql::catalog::capture::OPERATIONS as NATIVE;
    pub const ALL: &[&str] = &[TABLES, NATIVE];
}
"""
        registered = CHECK.core_catalog(coverage)
        self.assertEqual(CHECK.shared_source_values(self.root, coverage, registered, {}),
                         {'"tables"', '"index operations"'})
        self.write(CHECK.MODEL_COVERAGE, 'pub mod sources { pub const UNLISTED: &str = "tables"; }')
        with self.assertRaisesRegex(ValueError, "cannot resolve source ID DATA"):
            CHECK.shared_source_values(self.root, coverage, registered, {})

    def test_shared_id_follows_the_registered_constant_to_its_owner(self):
        for crate in ("model", "protocol"):
            with self.subTest(crate=crate):
                path = Path(f"crates/culprit-{crate}/src/identity.rs")
                self.write(path, 'pub const SESSION_ID: &str = "sessions"; pub const UNUSED: &str = "unlisted";')
                coverage = f"mod source_id {{ pub const SESSIONS: &str = culprit_{crate}::identity::SESSION_ID; }}"
                registered = {"culprit_core::source_id::SESSIONS"}
                self.assertEqual(CHECK.shared_source_values(self.root, coverage, registered, {}), {'"sessions"'})
                self.write(path, 'pub const SESSION_ID: &str = "renamed";')
                self.assertEqual(CHECK.shared_source_values(self.root, coverage, registered, {}), {'"renamed"'})
                self.write(path, 'pub const UNUSED: &str = "sessions";')
                with self.assertRaisesRegex(ValueError, "cannot resolve source ID"):
                    CHECK.shared_source_values(self.root, coverage, registered, {})

    def test_core_source_catalog_resolves_native_names_public_aliases_and_descriptor_fields(self):
        knowledge = Path("crates/engines/clickhouse/knowledge/src")
        self.write(knowledge / "reads/source_id.rs", """
pub const TABLE: &str = "system.table_log";
pub const DETAIL: &str = "system.table_log.detail";
pub const UNUSED: &str = "system.unregistered";""")
        self.write(knowledge / "evidence.rs", "pub use detail::{ID as DETAIL_ID};")
        self.write(knowledge / "evidence/detail.rs", "pub use crate::reads::source_id::DETAIL as ID;")
        protocol = Path("crates/culprit-protocol/src")
        self.write(protocol / "lib.rs", "pub use subject::{INTAKE as INTAKE_ID};")
        self.write(protocol / "subject.rs", 'pub const INTAKE: &str = "intake";')
        owner = Path("crates/engines/mysql/knowledge/src")
        self.write(owner / "reads.rs", 'pub const JOBS: Source = Source { name: "scheduled-jobs", reads: label };')
        self.write(owner / "reads/evidence.rs", "pub const JOBS_ID: &str = super::JOBS.name;")
        self.write(owner / "reads/sources.rs", 'pub const MEMORY: Source = Source { name: "session memory" };')
        coverage = """
pub mod source_id {
    use culprit_clickhouse_knowledge::reads::source_id::{TABLE, UNUSED};
    use culprit_protocol::INTAKE_ID as INTAKE;
    pub const MEMORY: &str = culprit_mysql_knowledge::reads::sources::MEMORY.name;
    pub const ALL: &[&str] = &[
        TABLE, INTAKE, MEMORY,
        culprit_clickhouse_knowledge::evidence::DETAIL_ID,
        culprit_mysql_knowledge::reads::evidence::JOBS_ID,
    ];
}
"""
        values = CHECK.shared_source_values(self.root, coverage, CHECK.core_catalog(coverage), {})
        self.assertEqual(values, {'"intake"', '"system.table_log"', '"system.table_log.detail"',
                                  '"session memory"', '"scheduled-jobs"'})
        self.write(knowledge / "evidence/detail.rs", "use crate::reads::source_id::DETAIL as ID;")
        with self.assertRaisesRegex(ValueError, "cannot resolve source ID"):
            CHECK.shared_source_values(self.root, coverage, CHECK.core_catalog(coverage), {})

    def test_missing_and_circular_core_identities_are_errors(self):
        for reference in ["ABSENT", "culprit_unregistered::sources::ID"]:
            with self.subTest(reference=reference), self.assertRaisesRegex(ValueError, "cannot resolve source ID"):
                coverage = "mod source_id { const ALL: &[&str] = &[" + reference + "]; }"
                CHECK.shared_source_values(self.root, coverage, CHECK.core_catalog(coverage), {})
        owner = Path("crates/culprit-protocol/src")
        self.write(owner / "a.rs", "pub use crate::b::ID;")
        self.write(owner / "b.rs", "pub use crate::a::ID;")
        coverage = "mod source_id { const ALL: &[&str] = &[culprit_protocol::a::ID]; }"
        with self.assertRaisesRegex(ValueError, "circular source"):
            CHECK.shared_source_values(self.root, coverage, CHECK.core_catalog(coverage), {})

    def test_registry_rejects_names_that_compare_equal_in_coverage(self):
        coverage = """
mod source_id {
    const A: &str = "session memory";
    const B: &str = "Session_Memory";
    const ALL: &[&str] = &[A, B];
}
"""
        with self.assertRaisesRegex(ValueError, "duplicate source ID"):
            CHECK.shared_source_values(self.root, coverage, CHECK.core_catalog(coverage), {})

    def test_owner_reexport_checks_membership_in_the_declaring_crate(self):
        inventory = Path("crates/engines/mysql/knowledge/src/reads/sources.rs")
        declaration = 'pub const TABLES: Source = Source { name: "tables", reads: "tables", delivers: &[] };\n'
        sources = "pub use culprit_mysql_knowledge::reads::sources::{ALL, TABLES};"
        self.write(inventory, declaration + "pub const ALL: &[Source] = &[TABLES];")
        self.assertEqual(self.owner_errors("mysql", sources), [])
        self.write(inventory, declaration + "pub const ALL: &[Source] = &[];")
        self.assertEqual(self.owner_errors("mysql", sources), [f"{inventory}:1: TABLES is missing from this provider's ALL"])

    def test_core_inventory_can_reference_the_same_sql_server_owner_declaration_as_its_provider(self):
        source = "read_sources::resources::HISTORY.id"
        self.write(Path("crates/culprit-core/src/telemetry/resources.rs"),
                   f"pub const LATE_SOURCE: &str = culprit_mssql::{source};")
        self.write(Path("crates/engines/mssql/knowledge/src/read_sources.rs"), """
pub mod resources {
    pub const HISTORY: super::SourceDeclaration = source!("history", label);
}
""")
        self.assertEqual(self.owner_errors("mssql", f"""
use crate::read_sources;
pub const ALL: &[Source] = &[HISTORY];
pub const HISTORY: Source = Source {{ name: {source}, reads: label, delivers: &[] }};
"""), [])

    def test_direct_sql_server_owner_path_must_be_registered_in_the_core_list(self):
        module = "resources::processor"
        self.write(Path("crates/engines/mssql/knowledge/src/resources/processor.rs"), """
pub const NATIVE_ID: &str = "native-cpu-rows";
pub const OTHER: &str = "unregistered-rows";
""")
        registration = f"culprit_mssql::{module}::NATIVE_ID"
        self.write(CHECK.CORE_COVERAGE, COVERAGE.replace("crate::telemetry::LATE_SOURCE", registration))
        sources = f"""pub const ALL: &[Source] = &[CPU];
pub const CPU: Source = Source {{ name: crate::{module}::NATIVE_ID, reads: label, delivers: &[] }};"""
        self.assertEqual(self.owner_errors("mssql", sources), [])
        errors = self.owner_errors("mssql", sources.replace("::NATIVE_ID", "::OTHER"))
        self.assertEqual(len(errors), 1)
        self.assertIn("missing from core's source catalog", errors[0])

    def test_nested_sql_owner_constants_require_a_matching_registered_id(self):
        module = "resources::processor"
        self.write(Path("crates/engines/mssql/knowledge/src/resources/processor.rs"), """
pub const NATIVE_ID: &str = "native-cpu-rows";
pub const OTHER: &str = "unregistered-rows";
""")
        reference = f"crate::{module}::NATIVE_ID"
        sources = f"""pub const ALL: &[Source] = &[CPU];
pub const CPU: Source = Source {{ name: {reference}, reads: label, delivers: &[] }};"""
        telemetry = Path("crates/culprit-core/src/telemetry/resources.rs")
        for export in ["NATIVE_ID as LATE_SOURCE", "{OTHER, NATIVE_ID as LATE_SOURCE}"]:
            self.write(telemetry, f"pub use culprit_mssql::{module}::{export};")
            self.assertEqual(self.owner_errors("mssql", sources), [])
            errors = self.owner_errors("mssql", sources.replace("::NATIVE_ID", "::OTHER"))
            self.assertEqual(len(errors), 1)
            self.assertIn("is missing from core's source catalog", errors[0])

    def test_imported_sql_descriptors_resolve_their_declaring_module(self):
        module = Path("crates/engines/mssql/knowledge/src/operations/storage.rs")
        self.write(Path("crates/engines/mssql/knowledge/src/pressure/allocation.rs"),
                   'pub const FILES_ID: &str = "tables";')
        self.write(module, """pub const FILES: Source = Source {
    name: crate::pressure::allocation::FILES_ID, reads: label, delivers: &[],
};""")
        sources = """pub use crate::operations::storage::{FILES as TABLES};
pub const ALL: &[Source] = &[TABLES];"""
        self.assertEqual(self.owner_errors("mssql", sources), [])
        self.write(module, 'pub const OTHER: Source = Source { name: "tables", reads: label, delivers: &[] };')
        with self.assertRaisesRegex(ValueError, "re-export FILES has no owner Source declaration"):
            self.owner_errors("mssql", sources)

    def test_owner_reuses_a_model_source_name_with_its_own_label(self):
        source = "culprit_model::Source::CURRENT_REQUEST_MEMORY.name"
        sources = f"""pub const ALL: &[Source] = &[MEMORY];
pub const MEMORY: Source = Source {{ name: {source}, reads: label, delivers: &[] }};"""
        self.assertEqual(self.owner_errors("mssql", sources), [])
        errors = self.owner_errors("mssql", sources.replace("CURRENT_REQUEST_MEMORY", "UNKNOWN"))
        self.assertEqual(len(errors), 1)
        self.assertIn("is missing from core's source catalog", errors[0])

    def test_owner_reexport_rejects_missing_exports_and_duplicate_ids(self):
        inventory = Path("crates/engines/mysql/knowledge/src/reads/sources.rs")
        owner = """pub const FIRST: Source = source("one", label);
pub const SECOND: Source = source("two", label);
pub const ALL: &[Source] = &[FIRST, SECOND];
"""
        self.write(inventory, owner)
        sources = "pub use culprit_mysql_knowledge::reads::sources::{ALL, FIRST, SECOND};"
        self.assertEqual(self.owner_errors("mysql", sources), [])
        self.assertEqual(self.owner_errors("mysql", sources.replace(", SECOND", "")), [
            f"{inventory}: SECOND is listed in ALL but is not re-exported by the provider",
        ])
        self.write(inventory, owner.replace('source("two",', 'source("one",'))
        self.assertEqual(self.owner_errors("mysql", sources), [
            f'{inventory}:2: SECOND: duplicate source ID "one" in owner inventory',
        ])

    def test_list_rejects_an_undeclared_or_repeated_symbol(self):
        sources = """pub const FIRST: Source = source(source_id::TABLES, label);
pub const ALL: &[Source] = &[FIRST, SECOND];
"""
        self.assertEqual(self.errors(sources), [f"{SOURCES}: ALL names undeclared source SECOND"])
        with self.assertRaisesRegex(ValueError, "duplicate catalog constant"):
            self.errors(sources.replace("FIRST, SECOND", "FIRST, FIRST"))

    def test_direct_sqlite_inventory_checks_native_and_shared_declarations(self):
        inventory = Path("crates/engines/sqlite/knowledge/src/reads.rs")
        owner = """
const TABLES: &str = "tables";
pub const INVENTORY: Source = Source { name: TABLES, reads: "tables", delivers: &[] };
pub const SOURCES: &[Source] = &[INVENTORY, Source::QUERY_LOG];
"""
        self.write(inventory, owner)
        sources = "pub use culprit_sqlite_knowledge::reads::SOURCES as ALL;"
        self.assertEqual(self.owner_errors("sqlite", sources), [])
        path = "crates/engines/sqlite/provider/src/sources.rs"
        self.assertEqual(self.owner_errors("sqlite", sources + "\npub const EXTRA: Source = Source::QUERY_LOG;"), [
            f"{path}:2: EXTRA redeclares a source outside its owner",
        ])
        self.write(inventory, owner.replace("INVENTORY, Source::QUERY_LOG", "Source::QUERY_LOG"))
        self.assertEqual(self.owner_errors("sqlite", sources), [f"{path}: owner inventory SOURCES omits INVENTORY"])
        self.write(inventory, owner.replace('"tables";', '"query log";'))
        with self.assertRaisesRegex(ValueError, "duplicate source IDs"):
            self.owner_errors("sqlite", sources)

    def test_direct_catalog_reference_follows_the_parent_descriptor_name(self):
        owner = Path("crates/engines/postgres/knowledge/src/timescale")
        self.write(owner / "jobs.rs", 'pub const JOBS: Source = source("scheduled-jobs", label);')
        self.write(owner / "jobs/evidence/mod.rs", "pub const SCHEDULED: &str = super::JOBS.name;")
        reference = "culprit_postgres_knowledge::timescale::jobs::evidence::SCHEDULED"
        self.write(CHECK.CORE_COVERAGE, COVERAGE.replace("crate::telemetry::LATE_SOURCE", reference))
        inventory = "pub use crate::timescale::jobs::{JOBS};\npub const ALL: &[Source] = &[JOBS];"
        self.write(owner.parent / "scan_sources.rs", inventory)
        exports = "pub use culprit_postgres_knowledge::scan_sources::*;"
        self.assertEqual(self.owner_errors("postgres", exports), [])
        self.write(owner / "jobs/evidence/mod.rs", "pub const SCHEDULED: &str = super::UNKNOWN.name;")
        with self.assertRaisesRegex(ValueError, "missing parent source UNKNOWN"):
            self.owner_errors("postgres", exports)

    def test_native_declarations_resolve_shared_names_through_the_model(self):
        declarations = {
            "culprit_mssql::read_sources::catalog::TABLES.id": (
                "mssql/knowledge/src/read_sources.rs",
                "pub mod catalog { pub const TABLES: super::SourceDeclaration = source!(NAME, label); }",
            ),
            "culprit_mysql_knowledge::reads::sources::TABLES.name": (
                "mysql/knowledge/src/reads/sources.rs",
                "pub const TABLES: Source = Source { name: NAME, reads: label, delivers: &[] };",
            ),
            "culprit_sqlite_knowledge::reads::TABLES": (
                "sqlite/knowledge/src/reads.rs",
                "pub const TABLES: &str = NAME;",
            ),
            "culprit_postgres_knowledge::scan_sources::TABLES.name": (
                "postgres-family/knowledge/src/lib.rs",
                """macro_rules! reads {
    () => { impl FamilyRead { fn source(self) -> Source { match self { Self::$kind => Source { name: $name } } } } };
}
reads! { Tables(Row) => (NAME, label, &[]) }
""",
            ),
        }
        engines = Path("crates/engines")
        self.write(engines / "postgres/knowledge/src/scan_sources.rs",
                   "pub const TABLES: Source = FamilyRead::Tables.source();")
        source = "culprit_model::coverage::sources::TABLES"
        for path, (module, text) in declarations.items():
            with self.subTest(path=path):
                coverage = f"pub mod source_id {{ pub const TABLES: &str = {path}; pub const ALL: &[&str] = &[TABLES]; }}"
                registered = CHECK.core_catalog(coverage)
                self.write(engines / module, text.replace("NAME", source))
                for value in ("tables", "changed-name"):
                    self.write(CHECK.MODEL_COVERAGE, f'pub mod sources {{ pub const TABLES: &str = "{value}"; }}')
                    self.assertEqual(CHECK.shared_source_values(self.root, coverage, registered, {}), {f'"{value}"'})
                self.write(engines / module, text.replace("NAME", source + "_ABSENT"))
                with self.assertRaisesRegex(ValueError, "cannot resolve source ID"):
                    CHECK.shared_source_values(self.root, coverage, registered, {})

    def test_core_scan_ids_follow_the_selected_engine_and_the_observed_native_selector(self):
        for engine, read in (("postgres", "PostgresRead"), ("yugabyte", "DocdbRead")):
            with self.subTest(engine=engine):
                owner = Path(f"crates/engines/{engine}/knowledge/src")
                coverage = f"""
pub mod source_id {{
    pub const CATALOG: &str = culprit_{engine}_knowledge::scan_sources::CATALOG.name;
    pub const ALL: &[&str] = &[CATALOG];
}}
"""
                registered = CHECK.core_catalog(coverage)
                inventory = f"pub const CATALOG: Source = {read}::Tables.source();"
                self.write(owner / "scan_sources.rs", inventory)
                self.write(owner / "lib.rs", """
macro_rules! reads {
    () => { impl Owner { fn source(self) -> Source { match self { Self::$kind => Source { name: $name } } } } };
}
reads! { Tables(Row) => ("tables", label, &[]), Locks(Row) => ("locks", label, &[]) }
""".replace("Owner", read))
                self.assertEqual(CHECK.shared_source_values(self.root, coverage, registered, {}), {'"tables"'})
                self.write(owner / "scan_sources.rs", inventory.replace("Tables", "Locks"))
                self.assertEqual(CHECK.shared_source_values(self.root, coverage, registered, {}), {'"locks"'})
                self.write(owner / "scan_sources.rs", inventory.replace("Tables", "Absent"))
                with self.assertRaisesRegex(ValueError, "unknown source selector"):
                    CHECK.shared_source_values(self.root, coverage, registered, {})
                self.write(owner / "scan_sources.rs", inventory.replace(read, "OtherRead"))
                with self.assertRaisesRegex(ValueError, "unknown source selector owner"):
                    CHECK.shared_source_values(self.root, coverage, registered, {})

    def test_postgres_selectors_resolve_real_owner_sources_and_require_catalog_membership(self):
        owner = Path("crates/engines/postgres/knowledge/src")
        exports = "pub use culprit_postgres_knowledge::scan_sources::*;"
        inventory = "pub const TABLES: Source = PostgresRead::Tables.source();\npub const ALL: &[Source] = &[TABLES];"
        self.write(owner / "scan_sources.rs", inventory)
        self.write(owner / "catalog.rs", 'pub const TABLES: Source = source("tables", label);')
        self.write(owner / "lib.rs", """
macro_rules! reads {
    () => { impl PostgresRead { fn source(self) -> Source { match self { Self::$kind => Source { name: $name } } } } };
}
reads! { Tables(Row) => (catalog::TABLES.name, label, &[]) }
""")
        self.assertEqual(self.owner_errors("postgres", exports), [])
        self.write(owner / "catalog.rs", 'pub const TABLES: Source = source("unregistered", label);')
        self.assertIn("missing from core's source catalog", self.owner_errors("postgres", exports)[0])
        self.write(owner / "scan_sources.rs", inventory.replace("::Tables.source()", "::Unknown.source()"))
        self.assertIn("unknown source selector PostgresRead::Unknown", self.owner_errors("postgres", exports)[0])
        with self.assertRaisesRegex(ValueError, "complete PostgreSQL"):
            self.owner_errors("postgres", exports.replace("*", "TABLES"))

    def test_sqlite_grouped_public_export_preserves_the_owner_list(self):
        text = "pub use culprit_sqlite_knowledge::reads::{SOURCES as ALL, TABLES};"
        source = ("culprit_sqlite_knowledge", "reads", "SOURCES")
        self.assertTrue(CHECK.exports_source_list(text, source))
        self.assertFalse(CHECK.exports_source_list(text.removeprefix("pub "), source))
        self.assertFalse(CHECK.exports_source_list(text.replace("SOURCES as ALL", "TABLE as ALL"), source))

    def test_sql_server_driver_must_expose_the_entire_owner_catalog_without_replacement_entries(self):
        inventory = "pub const QUERY_LOG: Source = Source::QUERY_LOG; pub const ALL: &[Source] = &[QUERY_LOG];"
        self.assertEqual(self.owner_errors("mssql", inventory), [])
        path = Path("crates/engines/mssql/provider/src/sources.rs")
        for changed in [
            "pub use culprit_mssql_knowledge::sources::ALL;",
            "pub use culprit_mssql_knowledge::sources::*; pub const ALL: &[Source] = &[];",
            "pub use another::sources::*;",
        ]:
            self.write(path, changed)
            with self.assertRaisesRegex(ValueError, "complete SQL Server source inventory"):
                list(CHECK.check_sources(self.root))

    def test_owner_read_declaration_resolves_the_projected_id(self):
        declaration = Path("crates/engines/mssql/knowledge/src/read_sources.rs")
        owner = """
pub mod catalog {
    pub const TABLES: super::SourceDeclaration = source!("tables", label);
}
"""
        self.write(declaration, owner)
        sources = """use crate::read_sources;
pub const ALL: &[Source] = &[TABLES];
pub const TABLES: Source = Source { name: read_sources::catalog::TABLES.id, reads: label, delivers: &[] };
"""
        self.assertEqual(self.owner_errors("mssql", sources), [])
        self.assertEqual(self.owner_errors("mssql", sources.replace("TABLES.id", "UNKNOWN.id")), [
            "crates/engines/mssql/knowledge/src/sources.rs:3: TABLES: cannot resolve owner source ID read_sources::catalog::UNKNOWN.id",
        ])
        self.write(declaration, owner.replace('"tables"', '"unregistered"'))
        self.assertEqual(self.owner_errors("mssql", sources), [
            "crates/engines/mssql/knowledge/src/sources.rs:3: TABLES: uses read_sources::catalog::TABLES.id,"
            " which is missing from core's source catalog",
        ])

    def test_timescale_import_is_counted_as_a_declaration(self):
        self.write(Path("crates/engines/postgres/knowledge/src/timescale/jobs.rs"),
                   'pub const JOBS: Source = Source { name: "jobs", reads: label, delivers: &[] };')
        sources = """pub use culprit_postgres_knowledge::timescale::jobs::{JOBS};
pub const ALL: &[Source] = &[JOBS];
"""
        self.assertEqual(self.owner_errors("postgres", sources), [])
        self.assertEqual(self.owner_errors("postgres", sources.replace("&[JOBS]", "&[]")), [
            "crates/engines/postgres/provider/src/sources.rs:1: JOBS is missing from this provider's ALL",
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
        module = reads / "mod.rs"
        declaration = (self.root / module).read_text(encoding="utf-8")
        self.write(module, declaration.replace('"key"; }', '"key"; Other: TABLES, "other"; }'))
        with self.assertRaisesRegex(ValueError, "duplicate source IDs"):
            self.owner_errors("clickhouse", sources)
        self.write(module, declaration)
        self.write(reads / "source_id.rs", "")
        with self.assertRaisesRegex(ValueError, "source ID TABLES"):
            self.owner_errors("clickhouse", sources)


if __name__ == "__main__":
    unittest.main()
