//! Install the owner-projected catalog into the concrete snapshot, retaining native extensions.
use crate::telemetry::{SettingNature, SettingObservation};
use crate::{IndexStat, TableStat};
use culprit_model::catalog::Setting;
use culprit_mssql::catalog::projection::MssqlIndexPresentation;
use culprit_mssql::catalog::settings::SettingsCatalog;
use culprit_mssql::catalog::{indexes::MssqlIndexSnapshot, tables::MssqlTableSnapshot};

use culprit_mssql::catalog::projection::{CatalogRows, ProjectedIndex, ProjectedTable};

impl crate::SnapshotNative {
    /// Keep each native catalog companion at the position of its original portable row.
    pub fn record_mssql_catalog(&mut self, base: &mut culprit_model::SnapshotBaseFields, catalog: CatalogRows) {
        self.tables.clear();
        base.tables = catalog
            .tables
            .into_iter()
            .enumerate()
            .map(|(position, table)| {
                self.tables.insert(
                    position,
                    crate::TableNative {
                        schema: table.row.schema.clone(),
                        name: table.row.name.clone(),
                        mssql: Some(table.native),
                        hypertable: None,
                        docdb: None,
                    },
                );
                table.row
            })
            .collect();

        self.indexes.clear();
        base.indexes = catalog
            .indexes
            .into_iter()
            .enumerate()
            .map(|(position, index)| {
                if index.native.is_some() || index.contention.is_some() {
                    self.indexes.insert(
                        position,
                        crate::IndexNative {
                            schema: index.row.schema.clone(),
                            table: index.row.table.clone(),
                            name: index.row.name.clone(),
                            mssql: index.native,
                            contention: index.contention,
                            docdb: None,
                        },
                    );
                }
                index.row
            })
            .collect();
        base.columns = catalog.columns;
        base.foreign_keys = catalog.foreign_keys;
        base.statistics = catalog.statistics;
        base.missing_indexes = catalog.missing_indexes;
        base.constraints = catalog.constraints;
    }
}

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
        Self { mssql: index.native, contention: index.contention, ..index.row.into() }
    }
}

impl IndexStat {
    pub fn from_mssql_catalog(row: MssqlIndexSnapshot, presentation: MssqlIndexPresentation) -> Option<Self> {
        row.into_index_stat(presentation).map(Self::from)
    }
}

impl SettingObservation {
    pub(crate) fn mssql_settings_catalog(&self) -> Option<SettingsCatalog> {
        if !self.is_valid() || self.nature == SettingNature::Unknown {
            return None;
        }
        SettingsCatalog::recorded(&self.source, &self.namespace, self.scope)
    }

    /// SQL Server native settings distinguish configured and effective server values.
    pub fn to_mssql_setting(&self) -> Option<Setting> {
        self.mssql_settings_catalog()?.application(
            &self.name,
            self.value.as_deref(),
            self.value_in_use.as_deref(),
            self.default_value.as_deref(),
        )
    }
}
