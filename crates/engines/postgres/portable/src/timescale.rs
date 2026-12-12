//! DDL for TimescaleDB-managed hypertables. Ordinary PostgreSQL tables keep the PostgreSQL dialect.

use crate::dialect::Postgres;
use culprit_model::dialect::{Dialect, EmptyIdentifier, IndexKeys, NewIndex, included, unique};

/// Table kind attached to plan nodes referencing a TimescaleDB managed chunk.
pub const CHUNK_TABLE_KIND: &str = "timescale-chunk";

/// Table kind preserved on plan nodes when TimescaleDB metadata could not resolve a hypertable or chunk.
pub const UNRESOLVED_TABLE_KIND: &str = "timescale-unresolved";

/// Node table kinds preserved across catalog enrichment on PostgreSQL / TimescaleDB plans.
pub const PRESERVED_TABLE_KINDS: &[&str] = &[UNRESOLVED_TABLE_KIND];

pub(crate) struct Timescale {
    pub per_chunk: bool,
}

impl Dialect for Timescale {
    fn quote(&self, ident: &str) -> Result<String, EmptyIdentifier> {
        Postgres.quote(ident)
    }

    fn create_index_with_keys(&self, index: &NewIndex, key_source: IndexKeys<'_>) -> Option<String> {
        let name = self.quote(index.name).ok()?;
        let keys = key_source.render(self, index, false).ok()?;
        let mut sql = format!("CREATE {}INDEX {name}\n    ON {} ({keys})", unique(index), index.target);
        let include = included(self, index).ok()?;
        if !include.is_empty() {
            sql.push_str(&format!("\n    INCLUDE ({})", include.join(", ")));
        }
        // CONCURRENTLY is unsupported on hypertables. Per-chunk transactions are supported for non-unique indexes.
        if self.per_chunk && !index.unique {
            sql.push_str("\n    WITH (timescaledb.transaction_per_chunk)");
        }
        if let Some(filter) = index.filter {
            sql.push_str(&format!("\n    WHERE {filter}"));
        }
        sql.push(';');
        Some(sql)
    }

    fn drop_index(&self, schema: &str, _table: &str, index: &str) -> String {
        match self.qualified(&[schema, index]) {
            Ok(name) => format!("DROP INDEX {name};"),
            Err(_) => String::new(),
        }
    }

    fn refresh_statistics(&self, target: &str) -> Option<String> {
        Postgres.refresh_statistics(target)
    }

    fn end_session(&self, session: &str) -> Option<String> {
        Postgres.end_session(session)
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::dialect::{NewIndex, Online};

    use crate::PROFILE;

    #[test]
    fn hypertable_index_policy_preserves_per_chunk_and_concurrency_rules() {
        let keys = vec!["device_id".into()];
        let index = NewIndex {
            target: "public.sensor_readings",
            unique: false,
            name: "sensor_device_idx",
            keys: &keys,
            include: &[],
            filter: Some("device_id > 0"),
            online: Online::Unknown,
        };
        let hypertable = PROFILE.table_dialect(Some("hypertable"));
        let sql = hypertable.create_index(&index).unwrap();
        assert!(!sql.contains("CONCURRENTLY"));
        assert!(sql.contains("WITH (timescaledb.transaction_per_chunk)\n    WHERE device_id > 0"));
        let unique = hypertable.create_index(&NewIndex { unique: true, ..index }).unwrap();
        assert!(!unique.contains("transaction_per_chunk") && unique.starts_with("CREATE UNIQUE INDEX"));
        assert!(PROFILE.table_dialect(None).create_index(&index).unwrap().contains("CONCURRENTLY"));
        let unresolved = PROFILE.table_dialect(Some("timescale-unresolved")).create_index(&index).unwrap();
        assert!(!unresolved.contains("CONCURRENTLY") && !unresolved.contains("transaction_per_chunk"));
        assert!(!hypertable.drop_index("public", "sensor_readings", "sensor_device_idx").contains("CONCURRENTLY"));
    }
}
