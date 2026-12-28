//! What YugabyteDB reads back from the saved captures of its catalog.

use crate::{
    catalog_scan::archive::{Archive, RecordedIndex},
    evidence::YugabyteFact,
};
use culprit_model::{GenericSection, Result, catalog::TableStat};
use culprit_protocol::{
    DatasetFields,
    saved_catalog::{CatalogRead, CatalogSources, ChangedInBetween, ProjectedCatalogOf, SavedCatalog, TableOption},
    synthesis_catalog::{CatalogPolicy, ListedTable, coverage::CatalogCoverage},
};

impl<Read> SavedCatalog for YugabyteFact<Read> {
    const POLICY: CatalogPolicy = CatalogPolicy {
        requires_local_owner_without_incarnation: false,
        shares_cluster_catalog: true,
        numbers: Some(crate::family::retained_catalog::numbers),
        listed_table: ListedTable::Never,
    };
    const SOURCES: CatalogSources = CatalogSources::Shared;
    const HISTORY: Option<culprit_protocol::saved_catalog::CompareCatalog<Self>> = None;
    type Table = TableStat;
    type Index = RecordedIndex;
    type Reading = Archive;

    /// A partition is a table of its own here, so no capture has to list them all.
    fn has_every_partition(_: &CatalogRead<'_, Self>) -> bool {
        true
    }

    /// Its captures don't say when a table changed last. The numbers of its tables are compared for `POLICY`.
    fn changed_in_between(_: &[CatalogRead<'_, Self>]) -> ChangedInBetween {
        ChangedInBetween::Nothing
    }

    fn project(reading: &mut Archive, read: &CatalogRead<'_, Self>) -> Result<Option<ProjectedCatalogOf<Self>>> {
        Ok(Some(reading.project_dataset(read)))
    }

    fn finish<Dataset: PartialEq>(
        _: Archive,
        coverage: &mut CatalogCoverage<DatasetFields<Dataset>>,
        all_trusted: bool,
    ) -> Vec<TableOption> {
        coverage.record_constraint_issues(all_trusted);
        Vec::new()
    }

    /// The reports have a place of their own for each of its captures.
    fn section(_: &CatalogRead<'_, Self>) -> Result<Option<GenericSection>> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{SourceState, coverage::sources};

    #[test]
    fn both_captures_of_the_constraints_together_say_whether_the_server_trusts_them_all() {
        let mut coverage = CatalogCoverage::<DatasetFields<()>>::default();
        for (input, dataset) in [(0, DatasetFields::ForeignKeys), (1, DatasetFields::CheckConstraints)] {
            let mut before = Vec::new();
            coverage.apply_to(&mut before);
            assert!(before.iter().all(|row| row.source != sources::CONSTRAINTS));
            coverage.record_declared(dataset, input, true, true);
        }
        assert!(YugabyteFact::<()>::finish(Archive::default(), &mut coverage, true).is_empty());
        let mut after = Vec::new();
        coverage.apply_to(&mut after);
        let trusted = after.iter().find(|row| row.source == sources::CONSTRAINTS).unwrap();
        assert_eq!(trusted.state, SourceState::Empty);
    }
}
