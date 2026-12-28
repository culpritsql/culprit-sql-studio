//! What MySQL and MariaDB read back from the saved captures of their catalog.

use crate::{catalog::TableEngines, facts::MysqlFact};
use culprit_model::{
    GenericSection, Result,
    catalog::{IndexStat, TableStat},
};
use culprit_protocol::{
    DatasetFields,
    saved_catalog::{CatalogRead, CatalogSources, ChangedInBetween, ProjectedCatalogOf, SavedCatalog, TableOption},
    synthesis_catalog::{CatalogPolicy, ListedTable, coverage::CatalogCoverage},
};

impl<Observed, Read, Focus> SavedCatalog for MysqlFact<Observed, Read, Focus> {
    /// Neither the captures nor `information_schema` have a number that a new database or table of the same name doesn't get.
    const POLICY: CatalogPolicy = CatalogPolicy {
        requires_local_owner_without_incarnation: false,
        shares_cluster_catalog: false,
        numbers: None,
        listed_table: ListedTable::Of(crate::catalog::listed_table),
    };
    const SOURCES: CatalogSources = CatalogSources::Shared;
    const HISTORY: Option<culprit_protocol::saved_catalog::CompareCatalog<Self>> = None;
    type Table = TableStat;
    type Index = IndexStat;
    /// The clustered key of a table depends on its storage engine, which only the capture of the tables names.
    type Reading = TableEngines;

    /// No capture of its own lists partitions.
    fn has_every_partition(_: &CatalogRead<'_, Self>) -> bool {
        true
    }

    /// Its captures don't say when a table changed last.
    fn changed_in_between(_: &[CatalogRead<'_, Self>]) -> ChangedInBetween {
        ChangedInBetween::Nothing
    }

    /// The names in it are those of one database. A capture of a whole server doesn't say which.
    fn project(reading: &mut TableEngines, read: &CatalogRead<'_, Self>) -> Result<Option<ProjectedCatalogOf<Self>>> {
        Ok(read.target.database().map(|database| reading.project_dataset(&database.database, read)))
    }

    /// It names each constraint, but not whether the server still enforces it. So nothing says that they all hold.
    fn finish<Dataset: PartialEq>(
        _: TableEngines,
        _: &mut CatalogCoverage<DatasetFields<Dataset>>,
        _: bool,
    ) -> Vec<TableOption> {
        Vec::new()
    }

    /// The reports have a place of their own for each of its captures.
    fn section(_: &CatalogRead<'_, Self>) -> Result<Option<GenericSection>> {
        Ok(None)
    }
}
