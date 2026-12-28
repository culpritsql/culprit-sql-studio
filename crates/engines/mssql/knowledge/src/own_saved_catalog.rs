//! What SQL Server reads back from the saved captures of its catalog.

mod history;

use crate::{
    catalog::projection::{ProjectedIndex, ProjectedTable},
    facts::MssqlFact,
    synthesis::catalog_projection::RetainedCatalog,
};
use culprit_model::{GenericSection, Result};
use culprit_protocol::{
    DatasetFields,
    saved_catalog::{CatalogRead, CatalogSources, ChangedInBetween, ProjectedCatalogOf, SavedCatalog, TableOption},
    synthesis_catalog::{CatalogPolicy, ListedTable, coverage::CatalogCoverage},
};

impl<Request, Source, Row> SavedCatalog for MssqlFact<Request, Source, Row> {
    /// The epoch of a local capture holds the GUID of the database and of its recovery fork, so a database that was dropped
    /// and created again never matches. Each row brings its own numbers, and `changed_in_between` compares them.
    const POLICY: CatalogPolicy = CatalogPolicy {
        requires_local_owner_without_incarnation: true,
        shares_cluster_catalog: false,
        numbers: None,
        listed_table: ListedTable::InOwnFacts,
    };
    const SOURCES: CatalogSources = CatalogSources::AsRead;
    const HISTORY: Option<culprit_protocol::saved_catalog::CompareCatalog<Self>> = Some(history::compare);
    type Table = ProjectedTable;
    type Index = ProjectedIndex;
    type Reading = RetainedCatalog;

    fn has_every_partition(partitions: &CatalogRead<'_, Self>) -> bool {
        Self::complete_partitions(partitions.own())
    }

    /// Each row says when its object changed last, so two captures show whether somebody changed it in between.
    fn changed_in_between(reads: &[CatalogRead<'_, Self>]) -> ChangedInBetween {
        Self::compare_captures(reads)
    }

    fn project(
        reading: &mut RetainedCatalog,
        read: &CatalogRead<'_, Self>,
    ) -> Result<Option<ProjectedCatalogOf<Self>>> {
        Ok(Some(reading.project(read.dataset, read.used, read.own())))
    }

    fn finish<Dataset: PartialEq>(
        reading: RetainedCatalog,
        coverage: &mut CatalogCoverage<DatasetFields<Dataset>>,
        all_trusted: bool,
    ) -> Vec<TableOption> {
        let assessed = coverage.has_constraint_inputs();
        RetainedCatalog::record_constraint_coverage(coverage, assessed, all_trusted);
        reading.table_options().collect()
    }

    /// The reports have a place of their own for each of its captures.
    fn section(_: &CatalogRead<'_, Self>) -> Result<Option<GenericSection>> {
        Ok(None)
    }
}
