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
        let keys = key_source.render(false);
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

    fn create_index_advice(&self, index: &culprit_model::NewIndexSpec<'_>) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments::{self as frag, family as fam};
        use culprit_model::{AdviceIdentifierQuote::Engine, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(fam::CREATE_KW);
        if index.unique {
            b.fragment(fam::UNIQUE_KW);
        }
        b.fragment(fam::INDEX_KW)
            .schema_object(index.name, Engine)
            .fragment(fam::ON_NEWLINE)
            .relation(
                index.target,
                &frag::ADVICE_SYNTAX,
                &crate::profile::GRAMMAR,
                crate::PLAN_POLICY.plan.plan_ident_keep_parts,
                Engine,
            )
            .fragment(fam::SPACE_OPEN_PAREN)
            .index_keys(index.keys, false, &frag::ADVICE_SYNTAX, Engine)
            .fragment(fam::CLOSE_PAREN)
            .index_include(index.keys, index.include, &frag::ADVICE_SYNTAX, Engine);
        if self.per_chunk && !index.unique {
            b.fragment(frag::TIMESCALE_TX_PER_CHUNK);
        }
        if let Some(filter) = index.filter {
            b.fragment(fam::WHERE_NEWLINE).expression(filter);
        }
        b.fragment(fam::SEMICOLON);
        Some(b.build())
    }

    fn drop_index_advice(&self, schema: &str, _table: &str, index: &str) -> Option<culprit_model::AdviceSql> {
        use crate::advice_fragments::{self as frag, family as fam};
        use culprit_model::{AdviceIdentifierQuote::Engine, AdviceSql};
        let mut b = AdviceSql::builder();
        b.fragment(fam::DROP_INDEX)
            .qualified_relation(
                &[schema, index],
                &frag::ADVICE_SYNTAX,
                &crate::profile::GRAMMAR,
                crate::PLAN_POLICY.plan.plan_ident_keep_parts,
                Engine,
            )
            .fragment(fam::SEMICOLON);
        Some(b.build())
    }

    fn refresh_statistics_advice(&self, target: culprit_model::AdviceRelation<'_>) -> Option<culprit_model::AdviceSql> {
        Postgres.refresh_statistics_advice(target)
    }

    fn end_session_advice(&self, session: &str) -> Option<culprit_model::AdviceSql> {
        Postgres.end_session_advice(session)
    }

    fn advice_fragments(&self) -> culprit_model::AdviceFragmentSet {
        Postgres.advice_fragments()
    }

    fn advice_syntax(&self) -> Option<&'static culprit_model::AdviceSyntax> {
        Postgres.advice_syntax()
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::dialect::{Dialect, Online};
    use culprit_model::{AdviceDisclosure, AdviceIndexKeys, AdviceRelation, AdviceSql, NewIndexSpec};

    use crate::PROFILE;

    #[test]
    fn only_ordinary_tables_admit_concurrent_index_edits() {
        use culprit_model::OnlineIndexDdlKind;
        assert_eq!(PROFILE.online_index_ddl(), OnlineIndexDdlKind::Concurrently);
        for kind in ["hypertable", "timescale-chunk", "timescale-unresolved"] {
            assert_eq!(PROFILE.table_dialect(Some(kind)).online_index_ddl(), OnlineIndexDdlKind::None, "{kind}");
        }
    }

    #[test]
    fn hypertable_index_policy_preserves_per_chunk_and_concurrency_rules() {
        let keys = vec!["device_id".into()];
        let granted = |dialect: &dyn Dialect, sql: Option<AdviceSql>| {
            sql.unwrap().render(AdviceDisclosure::Granted, dialect, PROFILE.grammar()).unwrap()
        };
        let create = |kind, index: &NewIndexSpec| {
            let dialect = PROFILE.table_dialect(kind);
            granted(dialect, dialect.create_index_advice(index))
        };
        let index = NewIndexSpec {
            target: AdviceRelation::Qualified { schema: "public", table: "sensor_readings" },
            unique: false,
            name: "sensor_device_idx",
            keys: AdviceIndexKeys::Catalog(&keys),
            include: &[],
            filter: Some("device_id > 0"),
            online: Online::Unknown,
        };
        let sql = create(Some("hypertable"), &index);
        assert!(!sql.contains("CONCURRENTLY"));
        assert!(sql.contains("WITH (timescaledb.transaction_per_chunk)\n    WHERE device_id > 0"));
        let unique = create(Some("hypertable"), &NewIndexSpec { unique: true, ..index });
        assert!(!unique.contains("transaction_per_chunk") && unique.starts_with("CREATE UNIQUE INDEX"));
        assert!(create(None, &index).contains("CONCURRENTLY"));
        let unresolved = create(Some("timescale-unresolved"), &index);
        assert!(!unresolved.contains("CONCURRENTLY") && !unresolved.contains("transaction_per_chunk"));
        let hypertable = PROFILE.table_dialect(Some("hypertable"));
        let drop = hypertable.drop_index_advice("public", "sensor_readings", "sensor_device_idx");
        assert_eq!(granted(hypertable, drop), "DROP INDEX public.sensor_device_idx;");
    }
}
