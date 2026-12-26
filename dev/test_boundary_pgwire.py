"""Regression tests for the PostgreSQL family driver and shared transport cuts."""
from pathlib import Path
import tempfile
import unittest

from boundary_pgwire import PROVIDERS, WIRE, verify_pgwire_drivers
from boundary_rust import RustSources


class PgwireBoundaryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def write(self, package, source, relative="src/lib.rs"):
        path = self.root / package / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
        return path

    def check(self):
        verify_pgwire_drivers(self.root, RustSources(self.root))

    def refused(self, packages, cases):
        for package in packages:
            for source, reason in cases:
                with self.subTest(package=package, source=source):
                    path = self.write(package, source)
                    try:
                        with self.assertRaisesRegex(RuntimeError, reason):
                            self.check()
                    finally:
                        path.unlink()

    def test_driver_dispatch_and_wire_lifecycle_are_not_read_declarations(self):
        for package in PROVIDERS:
            self.write(package, r"""
                // SELECT 1 FROM pg_catalog.pg_class
                #[doc = "Use SELECT in an example only."]
                fn load() {
                    let capture = knowledge::declared_read(&mut session);
                    let rows = capture.decode(&batch.rows)?;
                    session.batch_execute("BEGIN READ ONLY; {CATALOG_PATH}");
                    session.batch_execute("ROLLBACK");
                    t!("provider.postgres.error.other_engine");
                }
                #[cfg(test)]
                mod tests { fn seed() { json!({"row":"SELECT * FROM pg_settings"}); } }
            """)
        for package in WIRE:
            self.write(package, r"""
                use tokio_postgres::Client;
                fn send(row: &Row, policy: &WirePolicy) {
                    let _ = row.try_get::<_, String>(position);
                    let _ = policy.statement_suffix;
                    t!("provider.pgwire.connect.closed");
                    assert!(settled, "settle every session with finish()");
                    batch("SET LOCAL search_path = pg_catalog, pg_temp");
                }
                #[cfg(test)]
                mod tests { const OWNER: EngineId = engine_ids::YUGABYTE; }
            """)
        self.check()

    def test_wire_cannot_choose_an_owner_extension_or_hint(self):
        self.refused(WIRE, (
            ('fn owner() { Engine::Postgres }', "wire policy"),
            ('use culprit_yugabyte_knowledge as native;', "wire policy"),
            ('fn owner() { EngineId::from_static("future") }', "wire policy"),
            ('const TIP: &str = "provider.postgres.error.no_plan";', "selected owner"),
            ('const DRIVERS: &[&str] = &["tokio-postgres"];', "selected owner"),
            ('const DECORATE: &str = "/*+ Set(yb_enable_optimizer_statistics on) */";', "selected owner"),
            ('fn setup() { execute("SELECT hypopg_reset()"); }', "selected owner"),
            ('fn observe() { row.text("schema"); }', "column selection"),
            ('fn observe() { row.try_get::<_, String>(1); }', "column selection"),
        ))

    def test_every_production_module_rejects_embedded_native_queries(self):
        self.refused(PROVIDERS + WIRE, (
            ('const SQL: &str = r#"SeLeCt id FROM private_table"#;', "native SQL"),
            ('fn read() { format!("/* culprit */ select\\n{columns} from {table}"); }', "native SQL"),
            ('fn read() { concat!("SEL", "ECT ", "clock_timestamp()"); }', "native SQL"),
            ('const SOURCE: &str = "pg_catalog.pg_locks";', "native SQL"),
            ('fn policy() { include_str!("../queries.sql"); }', "including files"),
        ))

    def test_provider_decoding_and_bypassing_knowledge_are_rejected(self):
        self.refused(PROVIDERS, (
            ('fn read() { db.query_one(sql).await?; }', "declared Knowledge read"),
            ('fn read() { QueryRead::query(reader, sql, 40); }', "declared Knowledge read"),
            ('fn read() { Row::from_fields([("n", row.text(key))]); }', "native decoding"),
            ('fn read() { row.get("latency"); }', "column selection"),
            ('fn read() { serde_json::from_value(row)?; }', "native decoding"),
            ('fn read() { json!({"observed": value}); }', "native decoding"),
            ('fn grade_signal(level: f64) { level > 0.8 }', "native decoding"),
        ))

    def test_only_the_lock_release_the_plan_column_and_the_names_of_drivers_are_allowed(self):
        package = WIRE[1]
        self.write(package, "mod trust; mod generic; mod drivers;")
        self.write(package, 'const DRIVERS: &[&str] = &["tokio-postgres", "postgres-types"];', "src/drivers.rs")
        self.write(package, 'fn end() { send("SELECT pg_catalog.pg_advisory_unlock_all()"); }', "src/trust.rs")
        self.write(package, 'fn plan() { row.text("QUERY PLAN"); }', "src/generic.rs")
        self.check()
        self.write(package, 'fn end() { send("SELECT pg_catalog.pg_advisory_unlock_all(); SELECT 1"); }', "src/trust.rs")
        with self.assertRaisesRegex(RuntimeError, r"src/trust\.rs:1: native SQL"):
            self.check()

    def test_follow_path_modules_but_leave_test_files_and_documentation_out(self):
        package = PROVIDERS[1]
        self.write(package, '#[cfg(test)] mod test_sql;\n#[path="../bridge.rs"] mod wire_bridge;')
        self.write(package, 'const SQL: &str = "SELECT 1";', "src/test_sql.rs")
        self.write(package, '/* SELECT */\nfn read() { owner::read(session) }', "bridge.rs")
        self.check()
        self.write(package, '// declared by path\nfn read() { json!({"row": 1}); }', "bridge.rs")
        with self.assertRaisesRegex(RuntimeError, r"provider/bridge\.rs:2: native decoding"):
            self.check()


if __name__ == "__main__":
    unittest.main()
