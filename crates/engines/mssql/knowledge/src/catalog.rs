//! SQL Server catalog identity, reusable across the scan and bounded catalog capture.
pub mod capture;
pub mod changes;
pub mod check_constraints;
pub mod columns;
pub mod database_properties;
pub mod defaults;
pub mod expression;
pub mod foreign_keys;
pub mod index_operations;
pub mod indexes;
pub mod missing_indexes;
pub mod objects;
pub mod partitions;
pub mod projection;
pub mod reads;
pub mod relational_projection;
pub mod settings;
pub mod statistics;
pub mod tables;
pub mod triggers;
pub mod visibility;

fn valid_counter(value: &str) -> bool {
    culprit_model::Counter::from_native_decimal(value).is_some()
}

pub mod sql;

use culprit_model::Result;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::{CollectionStop, EngineTypes};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::row::{NativeRow, integer, invalid_data, text};

/// Availability of a selected native catalog projection, independent of presence, configuration or health.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MssqlCatalogAvailability {
    Available,
    Unsupported,
    PermissionDenied,
    Unknown,
}

pub const EDITIONS: &[i64] = &[2, 3, 4, 5, 8];

/// The native database ordinal is valid only inside the separately qualified connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = culprit_mssql_portable::ID)]
pub struct CatalogScope {
    database_id: u32,
}

impl CatalogScope {
    pub fn from_database_id(database_id: u32) -> Self {
        Self { database_id }
    }

    pub fn require_database(&self, observed: u32) -> Result<()> {
        if self.database_id != observed {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }
}

/// Native identity part shared by each object-bearing catalog read.
pub struct CatalogIdentityRead;

impl EngineTypes for CatalogIdentityRead {
    type Row = MssqlObjectIdentity;
    type Scope = CatalogScope;
    type Target = ();
    type Dataset = ();
}

pub fn object_identity(row: &NativeRow, object: &str, clock: &str) -> Result<MssqlObjectIdentity> {
    let narrow = |column| u32::try_from(integer(row, column)?).map_err(|_| invalid_data());
    Ok(MssqlObjectIdentity {
        database_id: narrow("database_id")?,
        object_id: narrow(object)?,
        created_without_offset: text(row, clock)?,
    })
}

pub const EDITOR_CATALOG: culprit_protocol::editor::EditorCatalogQueries =
    culprit_protocol::editor::EditorCatalogQueries {
        columns: "/* culprit */ SELECT c.TABLE_SCHEMA, c.TABLE_NAME, t.TABLE_TYPE, c.COLUMN_NAME, c.DATA_TYPE
               FROM INFORMATION_SCHEMA.COLUMNS c
               JOIN INFORMATION_SCHEMA.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
              ORDER BY c.TABLE_SCHEMA, c.TABLE_NAME, c.ORDINAL_POSITION",
        databases: "/* culprit */ SELECT name FROM sys.databases WHERE state = 0 ORDER BY name",
        supplemental: None,
    };

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::Val;

    #[test]
    fn native_catalog_identity_retains_an_offset_free_clock_and_rejects_foreign_database() {
        let clock = "2026-01-01T10:00:00.001";
        let row = NativeRow::of(&[
            ("database_id", Val::Int(7)),
            ("parent_id", Val::Int(29)),
            ("creation", Val::Text(clock.into())),
        ]);
        let identity = object_identity(&row, "parent_id", "creation").unwrap();
        assert_eq!(
            (identity.database_id, identity.object_id, identity.created_without_offset.as_str()),
            (7, 29, clock)
        );
        assert!(object_identity(&row, "object_id", "creation").is_err());
        assert!(CatalogScope::from_database_id(7).require_database(identity.database_id).is_ok());
        let error = CatalogScope::from_database_id(8).require_database(identity.database_id).unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    }
}
