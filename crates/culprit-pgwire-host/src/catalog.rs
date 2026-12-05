//! Native catalog metadata has one query/decoder per relation. User expressions are an explicit read policy.
use crate::{
    helpers::{flag, invalid, one, text},
    read::QueryRead,
};
use culprit_core::{Result, dialect::GrammarProfile, telemetry::*};
use culprit_pgwire::rows::Row;
use serde_json::Value;
use std::collections::BTreeMap;

pub use culprit_protocol::CatalogDefinitionKind as Kind;

pub trait KindExt {
    fn dataset(self) -> SnapshotDataset;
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
}
pub struct CatalogReading {
    pub definition: NativeCatalogDefinition,
    row: Row,
}
pub fn decode(
    object_type: &str,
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
    let definition =
        NativeCatalogDefinition { identity, object_type: object_type.into(), properties, definition, predicate: None };
    if !definition.is_valid() {
        return Err(invalid());
    }
    Ok(CatalogReading { definition, row })
}
impl CatalogReading {
    /// The caller may use the original definition only on an authorized live scan.
    pub fn scan_definition(&self) -> Option<String> {
        self.row.text("definition")
    }
}

pub async fn statistics_visible<R: QueryRead>(reader: &mut R, sql: &str) -> Result<bool> {
    flag(&one(reader, sql).await?, "visible")
}
