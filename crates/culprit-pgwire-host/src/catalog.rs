//! Native catalog metadata has one query/decoder per relation. User expressions are an explicit read policy.
use crate::{
    helpers::{flag, invalid, one, text},
    read::QueryRead,
};
use culprit_core::{
    ColumnInfo, ConstraintIssue, ConstraintKind, ForeignKey, Result, dialect::GrammarProfile, telemetry::*,
};
use culprit_pgwire::rows::Row;
use serde_json::Value;
use std::collections::BTreeMap;

pub use culprit_protocol::CatalogDefinitionKind as Kind;

pub trait KindExt {
    fn dataset(self) -> SnapshotDataset;
    fn source(self) -> &'static str;
    fn object_type(self) -> &'static str;
}

impl KindExt for Kind {
    fn dataset(self) -> SnapshotDataset {
        match self {
            Self::Columns => SnapshotDataset::Columns,
            Self::ForeignKeys => SnapshotDataset::ForeignKeys,
            Self::Checks | Self::UnvalidatedChecks | Self::UnvalidatedConstraints => SnapshotDataset::CheckConstraints,
            Self::Objects => SnapshotDataset::Objects,
            Self::Triggers => SnapshotDataset::Triggers,
            Self::Partitions => SnapshotDataset::Partitions,
            Self::Statistics => SnapshotDataset::Statistics,
        }
    }
    fn source(self) -> &'static str {
        match self {
            Self::Columns => "pg_attribute",
            Self::ForeignKeys | Self::Checks | Self::UnvalidatedChecks | Self::UnvalidatedConstraints => {
                "pg_constraint"
            }
            Self::Objects | Self::Partitions => "pg_class",
            Self::Triggers => "pg_trigger",
            Self::Statistics => "pg_stats",
        }
    }
    fn object_type(self) -> &'static str {
        match self {
            Self::Columns => "column",
            Self::ForeignKeys => "foreign-key",
            Self::Checks | Self::UnvalidatedChecks => "check-constraint",
            Self::UnvalidatedConstraints => "constraint",
            Self::Objects => "relation",
            Self::Triggers => "trigger",
            Self::Partitions => "partition",
            Self::Statistics => "column-statistics",
        }
    }
}
pub struct CatalogReading {
    pub definition: NativeCatalogDefinition,
    row: Row,
}
pub fn decode(
    kind: Kind,
    row: Row,
    database_oid: Option<&str>,
    max_sql_bytes: usize,
    grammar: &GrammarProfile,
) -> Result<CatalogReading> {
    let values: BTreeMap<String, Value> = serde_json::from_str(&text(&row, "native_values")?).map_err(|_| invalid())?;
    let mut properties = BTreeMap::new();
    for (name, value) in values {
        if !value.is_null() {
            let value = match value {
                Value::String(value) => value,
                other => serde_json::to_string(&other).map_err(|_| invalid())?,
            };
            properties.insert(name, value);
        }
    }
    let mut identity = NativeIdentity::new(text(&row, "native_id")?);
    let definition = row.value("definition").ok_or_else(invalid)?;
    let has_definition = flag(&row, "has_definition")?;
    if let Some(database_oid) = database_oid {
        identity = identity.qualified("database_oid", database_oid);
    }
    let definition = match definition {
        Some(sql) => Some(CatalogExpression::sql_for_grammar(sql, grammar, max_sql_bytes)),
        None if has_definition => Some(CatalogExpression {
            native_sha256: None,
            payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        }),
        None => None,
    };
    let definition = NativeCatalogDefinition {
        identity,
        object_type: kind.object_type().into(),
        properties,
        definition,
        predicate: None,
    };
    if !definition.is_valid() {
        return Err(invalid());
    }
    Ok(CatalogReading { definition, row })
}
pub fn column(reading: CatalogReading) -> Result<ColumnInfo> {
    let default = reading.row.text("definition");
    culprit_core::catalog_projection::pg_catalog_column(&reading.definition, default).ok_or_else(invalid)
}
pub fn foreign_key(reading: CatalogReading) -> Result<ForeignKey> {
    culprit_core::catalog_projection::pg_catalog_foreign_key(&reading.definition).ok_or_else(invalid)
}
pub fn constraint(reading: CatalogReading) -> Option<ConstraintIssue> {
    culprit_core::catalog_projection::pg_catalog_constraint_issue(&reading.definition, ConstraintKind::Check, true)
}

pub async fn statistics_visible<R: QueryRead>(reader: &mut R, sql: &str) -> Result<bool> {
    flag(&one(reader, sql).await?, "visible")
}
