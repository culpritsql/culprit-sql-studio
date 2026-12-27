"""Driver responsibilities must hold across modules, active features and native tests."""
from pathlib import Path
import tempfile
import unittest

from boundary_driver_reads import CANCEL_LOOKUP, CLICKHOUSE_CANCEL, PROVIDERS, verify_driver_reads
from boundary_rust import RustSources


class DriverReadTests(unittest.TestCase):
    def setUp(self):
        tree = tempfile.TemporaryDirectory()
        self.addCleanup(tree.cleanup)
        self.root = Path(tree.name).resolve()

    def write(self, engine, source, relative="src/lib.rs"):
        file = self.root / "crates/engines" / engine / "provider" / relative
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(source)
        return file

    def verify(self):
        verify_driver_reads(self.root, RustSources(self.root))

    def test_live_controls_cannot_move_into_replay_even_when_the_manifest_is_unchanged(self):
        for engine, name in (
            ("sqlite", "METADATA_TIMEOUT_MS"),
            ("postgres", "PROGRESS_STATEMENT_TIMEOUT_MS"),
            ("yugabyte", "PROGRESS_STATEMENT_TIMEOUT_MS"),
            ("mysql", "MAX_LIVE_QUERIES"),
            ("mssql", "QUERY_STORE_TIMEOUT_MS"),
            ("clickhouse", "LIVE_SQL_BYTES"),
        ):
            with self.subTest(engine=engine):
                self.write(engine, "mod execution;")
                self.write(engine, f"const {name}: u32 = 200;", "src/execution.rs")
                shared = self.root / "crates/engines" / engine / "knowledge/src"
                shared.mkdir(parents=True)
                (shared / "lib.rs").write_text("mod read;")
                module = shared / "read.rs"
                module.write_text(f"// const {name}: u32 = 9;\n#[cfg(test)] const {name}: u32 = 1;")
                self.verify()
                module.write_text(f"#[cfg(feature = \"capture\")] pub(crate) const {name}: u32 = 7;")
                with self.assertRaisesRegex(RuntimeError, f"live execution limit {name}"):
                    self.verify()
                module.write_text("")

    def test_strict_check_requires_the_live_control_in_a_built_provider_module(self):
        self.write("sqlite", "mod execution;")
        control = "const METADATA_TIMEOUT_MS: u32 = 200;"
        self.write("sqlite", control, "src/unreachable.rs")
        execution = self.write("sqlite", f"#[cfg(test)] {control}", "src/execution.rs")
        with self.assertRaisesRegex(RuntimeError, "sqlite provider is missing live execution limits: METADATA_TIMEOUT_MS"):
            verify_driver_reads(self.root, RustSources(self.root, strict=True))
        execution.write_text(control)
        verify_driver_reads(self.root, RustSources(self.root, strict=True))

    def refused(self, source, message):
        for engine in PROVIDERS:
            with self.subTest(engine=engine, source=source):
                file = self.write(engine, source)
                with self.assertRaisesRegex(RuntimeError, message):
                    self.verify()
                file.write_text("")

    def test_driver_dispatch_allows_dynamic_wire_fields_and_user_statements(self):
        for engine in PROVIDERS:
            self.write(engine, '''
                // SELECT * FROM typed_history
                #[cfg(test)] mod tests { const SQL: &str = "SELECT 1"; }
                pub fn decode(row: Row, i: usize) { row.get(i); }
                pub fn submit(sql: String) { session.execute(sql); }
            ''')
        self.verify()

    def test_inline_concatenated_and_escaped_sql_and_external_bodies_are_rejected(self):
        for sql in ('"SELECT 1"', 'r#"SELECT\\n* FROM sys.databases"#', r'"SE\x4cECT a"',
                    'concat!("SEL", "ECT *")', 'format!("SHOW {}", input)'):
            self.refused(f"fn read() {{ let sql = {sql}; }}", "read SQL")
        self.refused('const Q: &[u8] = include_bytes!("read.txt");', "declared read")

    def test_read_decisions_and_field_interpretation_cannot_move_into_a_driver(self):
        for code in ('row.native_text("version")', 'integer(row, "rows")', 'row.try_get::<i64>(0)',
                     'optional_integer(&row, "size")', 'row.get(r#"Bytes"#)'):
            self.refused("fn collect() { " + code + "; }", "column decoding")
        self.refused("use culprit_model::Coverage as Report;", "read policy")
        self.refused("fn grade_signal(metric: Signal) {}", "read policy")

    def test_feature_selected_library_modules_are_checked_across_path_boundaries(self):
        self.write("mssql", '[package]\nname="driver"\n[lib]\npath="driver.rs"\n', "Cargo.toml")
        self.write("mssql", '#[cfg(feature = "native")] #[path = "more.rs"] mod queries;', "driver.rs")
        self.write("mssql", 'const E: &str = "SELECT 1";', "more.rs")
        with self.assertRaisesRegex(RuntimeError, r"more\.rs:1: SQL Server read SQL"):
            self.verify()

    def test_session_exceptions_do_not_exempt_neighboring_reads(self):
        self.write("mysql", 'mod cancellation; fn plan() { row.text("explain"); }')
        mysql_source = f'const OWNED_STATEMENT: &str = "{CANCEL_LOOKUP}";'
        control = self.write("mysql", mysql_source, "src/cancellation.rs")
        self.write("sqlite", "mod read; mod execution;")
        sqlite_read = self.write(
            "sqlite",
            'const S: [&str; 2] = ["/* culprit */ PRAGMA query_only=1", "/* culprit */ PRAGMA trusted_schema=OFF"];',
            "src/read.rs",
        )
        self.write("sqlite", 'fn tx() { run("BEGIN DEFERRED"); run("ROLLBACK"); }', "src/execution.rs")
        self.write("clickhouse", "mod client;")
        ch_client = self.write("clickhouse", f'const STOP: &str = "{CLICKHOUSE_CANCEL}";', "src/client.rs")
        self.verify()

        control.write_text(mysql_source + '\nconst Q: &str = "SELECT NOW()";')
        with self.assertRaisesRegex(RuntimeError, r"cancellation\.rs:2: MySQL read SQL"):
            self.verify()
        control.write_text(mysql_source)

        sqlite_read.write_text(sqlite_read.read_text() + '\nconst Q: &str = "SELECT sqlite_version()";')
        with self.assertRaisesRegex(RuntimeError, r"read\.rs:2: SQLite read SQL"):
            self.verify()
        sqlite_read.write_text('const S: &str = "/* culprit */ PRAGMA query_only=1";')

        ch_client.write_text(ch_client.read_text() + '\nconst Q: &str = "SELECT version()";')
        with self.assertRaisesRegex(RuntimeError, r"client\.rs:2: ClickHouse read SQL"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
