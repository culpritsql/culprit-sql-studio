//! Install the owner-projected catalog into the concrete snapshot, retaining native extensions.
use crate::telemetry::{MssqlIndexSnapshot, MssqlTableSnapshot, SettingObservation};
use crate::{IndexStat, MeasurementScope, Setting, TableStat};
pub use culprit_mssql::catalog::projection::MssqlIndexPresentation;

use culprit_mssql::catalog::projection::{ProjectedIndex, ProjectedTable};

impl From<ProjectedTable> for TableStat {
    fn from(table: ProjectedTable) -> Self {
        Self { mssql: Some(table.native), ..table.row.into() }
    }
}

impl TableStat {
    pub fn from_mssql_catalog(row: MssqlTableSnapshot) -> Option<Self> {
        row.into_table_stat().map(Self::from)
    }
}

impl From<ProjectedIndex> for IndexStat {
    fn from(index: ProjectedIndex) -> Self {
        Self { mssql: index.native, ..index.row.into() }
    }
}

impl IndexStat {
    pub fn from_mssql_catalog(row: MssqlIndexSnapshot, presentation: MssqlIndexPresentation) -> Option<Self> {
        row.into_index_stat(presentation).map(Self::from)
    }
}

impl SettingObservation {
    /// SQL Server native settings distinguish configured and effective server values.
    pub fn to_mssql_setting(&self) -> Option<Setting> {
        let value = self;
        let observed = if value.namespace == "sys.configurations" {
            value.value_in_use.as_ref()?
        } else {
            value.value.as_ref()?
        };
        Some(Setting {
            name: if value.namespace == "sys.database_query_store_options" {
                format!("query_store_options.{}", value.name)
            } else {
                value.name.clone()
            },
            value: observed.clone(),
            default_value: value.default_value.clone(),
            scope: match value.scope {
                MeasurementScope::Database => "database",
                MeasurementScope::Server => "server",
                _ => return None,
            }
            .into(),
        })
    }
}
