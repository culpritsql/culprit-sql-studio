//! Catalog structure and estimates only. DocDB is not a PostgreSQL heap: no relpages, vacuum or physical-size calls.
use super::metadata::Metadata;
use super::*;
use culprit_core::MeasurementScope;
use culprit_pgwire_host::catalog::{self, KindExt};
use culprit_yugabyte_knowledge::family::catalog::DefinitionIdentity as _;
use culprit_yugabyte_knowledge::family::catalog::{DefinitionRead, DefinitionText};
use std::collections::BTreeMap;

pub(crate) const SETTINGS: &[&str] = &[
    "yb_enable_cbo",
    "yb_enable_optimizer_statistics",
    "yb_bnl_batch_size",
    "yb_fetch_row_limit",
    "yb_fetch_size_limit",
    "yb_enable_expression_pushdown",
    "yb_enable_scalar_array_pushdown",
    "yb_enable_index_aggregate_pushdown",
    "yb_enable_base_scans_cost_model",
    "yb_enable_global_views",
    "yb_enable_pg_locks",
    "yb_locks_min_txn_age",
    "yb_enable_pg_stat_statements_docdb_metrics",
    "yb_enable_pg_stat_statements_rpc_stats",
    "work_mem",
    "statement_timeout",
    "lock_timeout",
    "default_statistics_target",
    "idle_in_transaction_session_timeout",
    "default_transaction_read_only",
    "max_connections",
    "plan_cache_mode",
    "pg_stat_statements.max",
    "pg_stat_statements.track",
    "pg_stat_statements.track_planning",
    "track_activities",
];
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Tables,
    Indexes,
    Catalog(catalog::Kind),
    Settings,
}
impl Kind {
    pub(crate) fn dataset(self) -> SnapshotDataset {
        match self {
            Self::Tables => SnapshotDataset::Tables,
            Self::Indexes => SnapshotDataset::Indexes,
            Self::Catalog(kind) => kind.dataset(),
            Self::Settings => SnapshotDataset::Settings,
        }
    }
    pub(crate) fn source(self) -> &'static str {
        match self {
            Self::Tables => "pg_class",
            Self::Indexes => "pg_index",
            Self::Catalog(kind) => kind.source(),
            Self::Settings => "pg_settings",
        }
    }
    pub(crate) fn query(self, meta: &Metadata, limit: usize) -> String {
        match self {
            Self::Settings=>culprit_yugabyte_knowledge::family::settings::query(SETTINGS,limit),
            Self::Catalog(kind)=>DefinitionRead::new(kind,meta.probe.compatibility,DefinitionText::Withheld,limit).sql(),
            Self::Tables=>format!("SELECT c.oid::text AS native_id,
                n.nspname AS schema_name,c.relname AS name,c.relkind::text AS kind,
                EXISTS(SELECT 1 FROM pg_catalog.pg_index i WHERE i.indrelid=c.oid AND i.indisprimary) AS has_pk,
                (SELECT pn.nspname || '.' || p.relname FROM pg_catalog.pg_inherits inh
                        JOIN pg_catalog.pg_class p ON p.oid=inh.inhparent
                        JOIN pg_catalog.pg_namespace pn ON pn.oid=p.relnamespace WHERE inh.inhrelid=c.oid LIMIT 1) AS partition_of,
                c.relpersistence::text AS persistence,c.relowner::text AS owner_oid,
                c.reltuples::text AS row_estimate FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                WHERE c.relkind IN ('r','p','m') AND {USER_SCHEMA} LIMIT {limit}"),
            Self::Indexes=>format!("SELECT i.oid::text AS native_id,
                n.nspname AS schema_name,i.relname AS name,t.relname AS table_name,x.indrelid::text AS relation_oid,
                am.amname AS access_method,x.indisprimary AS \"primary\",x.indisunique AS \"unique\",
                x.indisready AS ready,x.indisvalid AS valid,
                x.indkey::text AS key_numbers,x.indnkeyatts::text AS key_count,x.indnatts::text AS attribute_count,
                x.indoption::text AS options,x.indclass::text AS native_opclasses,x.indcollation::text AS native_collations,
                (SELECT string_agg(concat_ws(' ',
                        CASE WHEN NOT opc.opcdefault THEN opc.opcname END,
                        CASE WHEN x.indcollation[k - 1] <> 0
                              AND x.indcollation[k - 1] IS DISTINCT FROM coalesce(
                                  (SELECT a.attcollation FROM pg_catalog.pg_attribute a WHERE a.attrelid = x.indrelid AND a.attnum = x.indkey[k - 1]),
                                  100)
                             THEN 'COLLATE ' || quote_ident(coll.collname) END), chr(31) ORDER BY k)
                     FROM generate_series(1, x.indnkeyatts) AS k
                     JOIN pg_catalog.pg_opclass opc ON opc.oid = x.indclass[k - 1]
                     LEFT JOIN pg_catalog.pg_collation coll ON coll.oid = x.indcollation[k - 1]) AS key_opclasses,
                (SELECT pn.nspname || '.' || p.relname FROM pg_catalog.pg_inherits inh
                        JOIN pg_catalog.pg_class p ON p.oid=inh.inhparent
                        JOIN pg_catalog.pg_namespace pn ON pn.oid=p.relnamespace WHERE inh.inhrelid=i.oid LIMIT 1) AS partition_of,
                md5(x.indexprs::text) AS expression_md5,md5(x.indpred::text) AS predicate_md5
                FROM pg_catalog.pg_index x JOIN pg_catalog.pg_class i ON i.oid=x.indexrelid
                JOIN pg_catalog.pg_class t ON t.oid=x.indrelid JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
                JOIN pg_catalog.pg_am am ON am.oid=i.relam WHERE {USER_SCHEMA} LIMIT {limit}"),
        }
    }
    pub(crate) fn decode(self, row: &Row, meta: &Metadata, limit: usize) -> Result<TelemetryRecord> {
        if matches!(self, Self::Settings) {
            let mut setting = culprit_pgwire_host::settings::decode_native(
                row,
                SETTINGS.iter().copied(),
                MeasurementScope::Node,
                culprit_yugabyte_knowledge::family::settings::scope,
            )?;
            setting.namespace = format!("pg_catalog.pg_settings@{}", meta.node);
            return Ok(TelemetryRecord::Setting(setting));
        }
        let mut definition = match self {
            Self::Catalog(kind) => {
                let read = DefinitionRead::new(kind, meta.probe.compatibility, DefinitionText::Withheld, limit);
                NativeCatalogDefinition::from_family_catalog(kind, read.decode(row)?, &meta.probe.oid.to_string())?
            }
            Self::Tables | Self::Indexes => NativeCatalogDefinition {
                identity: NativeIdentity::new(text(row, "native_id")?)
                    .qualified("database_oid", meta.probe.oid.to_string()),
                object_type: if matches!(self, Self::Tables) { "docdb-table" } else { "docdb-index" }.into(),
                properties: relation_properties(self, row)?,
                definition: None,
                predicate: None,
            },
            _ => unreachable!(),
        };
        definition.identity.qualifiers.insert("node".into(), meta.node.clone());
        if matches!(self, Self::Tables | Self::Indexes | Self::Catalog(catalog::Kind::Statistics)) {
            let mut counters = vec![];
            if matches!(self, Self::Tables)
                && let Some(estimate) = crate::row::Columns(row).finite("row_estimate")?
                && estimate >= 0.0
            {
                counters.push(NativeCounterSample {
                    value: MeasurementValue::Real(estimate),
                    ..NativeCounterSample::gauge(
                        "estimated-rows",
                        0,
                        CounterUnit::Count,
                        MeasurementScope::Node,
                        "pg_class",
                        "reltuples",
                    )
                });
            }
            let measurements = NativeCounterSet {
                ratios: Vec::new(),
                ratio_gaps: Vec::new(),
                identity: definition.identity.clone(),
                scope: MeasurementScope::Node,
                counters,
                properties: BTreeMap::from([("object_type".into(), definition.object_type.clone())]),
            };
            let key = definition.key()?;
            Ok(TelemetryRecord::Operational(culprit_core::Observation::sample(
                self.source(),
                key,
                culprit_core::ObservationBody::CatalogCounters(Box::new(NativeCatalogCounters {
                    catalog: definition,
                    counters: measurements,
                })),
            )))
        } else {
            Ok(TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
                self.source().into(),
                ObjectDefinitionFact::NativeCatalog(Box::new(definition)),
            )?))
        }
    }
}
use culprit_yugabyte_knowledge::family::catalog::USER_SCHEMA;

fn relation_properties(kind: Kind, row: &Row) -> Result<BTreeMap<String, String>> {
    let c = crate::row::Columns(row);
    let mut properties = BTreeMap::new();
    let (required, optional, flags, numbers): (&[&str], &[&str], &[&str], &[&str]) = match kind {
        Kind::Tables => {
            (&["schema_name", "name", "kind", "persistence"], &["partition_of"], &["has_pk"], &["owner_oid"])
        }
        Kind::Indexes => (
            &["schema_name", "name", "table_name", "access_method"],
            &["key_opclasses", "partition_of", "expression_md5", "predicate_md5"],
            &["primary", "unique", "ready", "valid"],
            &["relation_oid", "key_count", "attribute_count"],
        ),
        _ => return Err(invalid()),
    };
    for name in required {
        properties.insert((*name).to_owned(), c.text(name)?.to_owned());
    }
    for name in optional {
        if let Some(value) = c.value(name)? {
            properties.insert((*name).to_owned(), value.to_owned());
        }
    }
    for name in flags {
        properties.insert((*name).to_owned(), c.flag(name)?.to_string());
    }
    for name in numbers {
        properties.insert((*name).to_owned(), c.required::<u32>(name)?.to_string());
    }
    if matches!(kind, Kind::Indexes) {
        for name in ["key_numbers", "options", "native_opclasses", "native_collations"] {
            // Fixed-type native vectors, including their original textual spelling.
            let value = c.value(name)?.ok_or_else(invalid)?;
            if !value.split_ascii_whitespace().all(|element| element.parse::<i64>().is_ok()) {
                return Err(invalid());
            }
            properties.insert(name.to_owned(), value.to_owned());
        }
    }
    Ok(properties)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_table_properties_preserve_false_and_omit_only_explicit_null() {
        let row = Row::from_fields([
            ("schema_name".into(), Some("shop".into())),
            ("name".into(), Some("orders".into())),
            ("kind".into(), Some("r".into())),
            ("persistence".into(), Some("p".into())),
            ("partition_of".into(), None),
            ("has_pk".into(), Some("f".into())),
            ("owner_oid".into(), Some("42".into())),
        ]);
        let properties = relation_properties(Kind::Tables, &row).unwrap();
        assert_eq!(properties["has_pk"], "false");
        assert_eq!(properties["owner_oid"], "42");
        assert!(!properties.contains_key("partition_of"));
        assert!(relation_properties(Kind::Tables, &Row::from_fields([])).is_err());
    }
}
