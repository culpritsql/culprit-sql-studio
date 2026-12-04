//! Native catalog metadata has one query/decoder per relation. User expressions are an explicit read policy.
use crate::{
    helpers::{flag, invalid, one, text},
    read::QueryRead,
    rows::Row,
};
use culprit_core::{
    ColumnInfo, ConstraintIssue, ConstraintKind, ForeignKey, Result, dialect::GrammarProfile, telemetry::*,
};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
pub enum Kind {
    Columns,
    ForeignKeys,
    Checks,
    UnvalidatedChecks,
    UnvalidatedConstraints,
    Objects,
    Triggers,
    Partitions,
    Statistics,
}
impl Kind {
    pub fn dataset(self) -> SnapshotDataset {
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
    pub fn source(self) -> &'static str {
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
    pub fn object_type(self) -> &'static str {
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
pub use culprit_postgres_family_portable::read_sql::catalog::USER_SCHEMA;
use culprit_postgres_family_portable::read_sql::catalog::{CatalogRow, DefinitionKind, definitions};

pub fn query(kind: Kind, version: u32, deparse: bool, limit: usize) -> String {
    let kind = match kind {
        Kind::Columns => DefinitionKind::Columns,
        Kind::ForeignKeys => DefinitionKind::ForeignKeys,
        Kind::Checks => DefinitionKind::Checks,
        Kind::UnvalidatedChecks => DefinitionKind::UnvalidatedChecks,
        Kind::UnvalidatedConstraints => DefinitionKind::UnvalidatedConstraints,
        Kind::Objects => DefinitionKind::Objects,
        Kind::Triggers => DefinitionKind::Triggers,
        Kind::Partitions => DefinitionKind::Partitions,
        Kind::Statistics => DefinitionKind::Statistics,
    };
    definitions(kind, version, deparse, u32::try_from(limit).unwrap_or(u32::MAX))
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
    let native = CatalogRow {
        native_id: text(&row, "native_id")?,
        properties,
        definition: row.value("definition").ok_or_else(invalid)?.map(str::to_owned),
        has_definition: flag(&row, "has_definition")?,
    };
    let mut identity = NativeIdentity::new(native.native_id);
    if let Some(database_oid) = database_oid {
        identity = identity.qualified("database_oid", database_oid);
    }
    let definition = match native.definition {
        Some(sql) => Some(CatalogExpression::sql_for_grammar(&sql, grammar, max_sql_bytes)),
        None if native.has_definition => Some(CatalogExpression {
            native_sha256: None,
            payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        }),
        None => None,
    };
    let definition = NativeCatalogDefinition {
        identity,
        object_type: kind.object_type().into(),
        properties: native.properties,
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

pub async fn statistics_visible<R: QueryRead>(reader: &mut R) -> Result<bool> {
    let row=one(reader,&format!("SELECT NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE c.relkind IN ('r','p','m') AND {USER_SCHEMA}
        AND (NOT pg_catalog.has_table_privilege(c.oid,'SELECT') OR pg_catalog.row_security_active(c.oid))) AS visible")).await?;
    flag(&row, "visible")
}
