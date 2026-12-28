//! What SQLite reads back from the saved captures of a file's catalog.

use crate::{
    evidence::SqliteFact,
    reads::Read,
    retained_catalog::{self, RecordedRow},
};
use culprit_model::{
    GenericSection, Result,
    catalog::{IndexStat, TableStat},
};
use culprit_protocol::{
    DatasetFields,
    saved_catalog::{
        CatalogRead, CatalogSources, ChangedInBetween, ProjectedCatalogOf, SavedCatalog, SavedCatalogRow, TableOption,
    },
    synthesis_catalog::{CatalogPolicy, ListedTable, coverage::CatalogCoverage},
};

/// The declared read that this capture came from. `None` if another source brought it.
fn declared(read: &CatalogRead<'_, SqliteFact>) -> Option<&'static Read> {
    let [coverage] = read.sources else { return None };
    Read::from_snapshot(&read.dataset).filter(|declared| coverage.source == declared.source)
}

impl SavedCatalog for SqliteFact {
    /// The name of a file isn't enough, but its reads name the file by its content as well.
    const POLICY: CatalogPolicy = CatalogPolicy {
        requires_local_owner_without_incarnation: false,
        shares_cluster_catalog: false,
        numbers: None,
        listed_table: ListedTable::Never,
    };
    const SOURCES: CatalogSources = CatalogSources::AsRead;
    const HISTORY: Option<culprit_protocol::saved_catalog::CompareCatalog<Self>> = None;
    type Table = TableStat;
    type Index = IndexStat;
    type Reading = ();

    /// A table of SQLite has no partitions.
    fn has_every_partition(_: &CatalogRead<'_, Self>) -> bool {
        false
    }

    /// Its captures don't say when a table changed last.
    fn changed_in_between(_: &[CatalogRead<'_, Self>]) -> ChangedInBetween {
        ChangedInBetween::Nothing
    }

    fn project((): &mut (), read: &CatalogRead<'_, Self>) -> Result<Option<ProjectedCatalogOf<Self>>> {
        if declared(read).is_none() {
            return Ok(None);
        }
        let rows = read.rows.iter().map(|row| match (*row)? {
            SavedCatalogRow::Definition(definition) => Some(RecordedRow::from(definition)),
            SavedCatalogRow::Measured(point) => Some(RecordedRow::from(&point.catalog)),
            SavedCatalogRow::Counters(_) | SavedCatalogRow::Own(_) => None,
        });
        retained_catalog::project(&read.dataset, rows)
    }

    /// A file doesn't say whether its rows still fulfil a constraint. A scan checks that by itself.
    fn finish<Dataset: PartialEq>(
        (): (),
        _: &mut CatalogCoverage<DatasetFields<Dataset>>,
        _: bool,
    ) -> Vec<TableOption> {
        Vec::new()
    }

    fn section(read: &CatalogRead<'_, Self>) -> Result<Option<GenericSection>> {
        declared(read).map_or(Ok(None), |declared| declared.catalog_section(read))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{own_rows::tests::saved, reads::FileDataset};
    use culprit_protocol::saved_catalog::CatalogUse;

    #[test]
    fn only_a_declared_table_read_can_establish_an_empty_catalog() {
        let mut file = saved(FileDataset::Tables);
        file.snapshot.sources[0] = culprit_model::StateSourceCoverage::collected(file.source.clone(), 0);
        let mut read = CatalogRead {
            target: &file.target,
            used: CatalogUse::Judged,
            dataset: file.snapshot.dataset,
            observed_until: &file.snapshot.observed_until,
            sources: &file.snapshot.sources,
            rows: vec![],
            complete: true,
        };
        let empty = SqliteFact::project(&mut (), &read).unwrap().unwrap();
        assert!(empty.complete && empty.rows.is_empty());
        read.sources = &[];
        assert!(SqliteFact::project(&mut (), &read).unwrap().is_none());
        let other = saved(FileDataset::Settings);
        read.sources = &other.snapshot.sources;
        assert!(SqliteFact::project(&mut (), &read).unwrap().is_none());
    }
}
