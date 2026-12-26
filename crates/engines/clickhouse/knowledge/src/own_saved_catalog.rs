//! ClickHouse has no saved captures of its catalog yet, so nothing is read back from one.

use crate::evidence::ClickhouseFact;
use culprit_model::{
    GenericSection, Result,
    catalog::{IndexStat, TableStat},
};
use culprit_protocol::{
    DatasetFields,
    saved_catalog::{CatalogRead, CatalogSources, ProjectedCatalogOf, SavedCatalog, TableOption},
    synthesis_catalog::{CatalogPolicy, coverage::CatalogCoverage},
};

impl SavedCatalog for ClickhouseFact {
    const POLICY: CatalogPolicy =
        CatalogPolicy { requires_local_owner_without_incarnation: false, shares_cluster_catalog: false, numbers: None };
    const SOURCES: CatalogSources = CatalogSources::Shared;
    type Table = TableStat;
    type Index = IndexStat;
    type Reading = ();

    fn has_every_partition(_: &CatalogRead<'_, Self>) -> bool {
        false
    }

    fn saw_the_same_tables(_: &[CatalogRead<'_, Self>]) -> bool {
        true
    }

    fn project((): &mut (), _: &CatalogRead<'_, Self>) -> Result<Option<ProjectedCatalogOf<Self>>> {
        Ok(None)
    }

    fn finish<Dataset: PartialEq>(
        (): (),
        _: &mut CatalogCoverage<DatasetFields<Dataset>>,
        _: bool,
    ) -> Vec<TableOption> {
        Vec::new()
    }

    fn section(_: &CatalogRead<'_, Self>) -> Result<Option<GenericSection>> {
        Ok(None)
    }
}
