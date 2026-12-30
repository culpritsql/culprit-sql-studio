//! Which rows a saved capture of SQLite may hold.

use crate::{
    evidence::SqliteFact,
    invalid,
    reads::{self, FileDataset, Read, SqliteDataset},
    selected::{accepts_catalog_counters, accepts_catalog_kind, accepts_counter_set, saved_setting},
};
use culprit_model::{MeasurementScope, Result};
use culprit_protocol::own_rows::{
    CatalogEntry, FactOwner, MemberReads, OwnRows, RowFits, RowSource, RowView, RowsOf, SharedBody, StoredRow,
};
use culprit_protocol::{
    CollectionSubject, RetainedPointFamily, SamplePayload, TelemetryStream,
    own_datasets::{OwnDatasets, ReadHeader},
    source_observation::CollectionSource,
};
use std::convert::Infallible;

impl FactOwner for SqliteFact {
    type Dataset = SqliteDataset;
    /// No case is ever opened about a file.
    type Question = Infallible;
    const MEMBER_READS: Option<MemberReads<SqliteDataset>> = None;
}

impl OwnDatasets for SqliteFact {
    fn streams(_: SqliteDataset) -> &'static [TelemetryStream] {
        &[TelemetryStream::OperationalSamples]
    }

    fn validate_plain_subject(_: SqliteDataset, subject: &CollectionSubject) -> Result<()> {
        subject.require_database()
    }

    fn permits_plain_capture(_: SqliteDataset) -> bool {
        true
    }

    fn retained_point_family(_: SqliteDataset) -> Option<RetainedPointFamily> {
        None
    }

    fn repeats_every(dataset: SqliteDataset) -> Option<u32> {
        dataset.read().repeats.seconds()
    }

    fn admits_incident_original(_: SqliteDataset) -> bool {
        false
    }

    fn names_spilled_statements(_: SqliteDataset) -> bool {
        false
    }

    fn holds_cached_statements(_: SqliteDataset) -> bool {
        false
    }

    /// A file has no other place than itself, and [`OwnRows::check_read`] looks at it.
    fn place_fits<Host: From<SqliteDataset> + PartialEq>(
        _: SqliteDataset,
        _: &impl CollectionSource,
        _: ReadHeader<'_, Host>,
    ) -> Option<bool> {
        None
    }
}

/// The declared read that this capture came from. `None` if its source isn't one of theirs. A capture that names such a
/// source, but isn't what the read brings, is refused.
fn declared<Row, Source>(source: &Source) -> Result<Option<&'static Read>>
where
    Source: RowSource<Row, NativeDataset: PartialEq + From<SqliteDataset>>,
{
    if !reads::has_source(source.source_name()) {
        return Ok(None);
    }
    let bare = source.bare_read().ok_or_else(invalid)?;
    let read = Read::from_snapshot(&bare.dataset).ok_or_else(invalid)?;
    let (target, partition) = source.target_partition();
    read.validate_scope(target, partition, source.source_name(), &bare.sources)?;
    Ok(Some(read))
}

fn accepts_shared_row(dataset: FileDataset, row: Option<SharedBody<'_>>) -> bool {
    match row {
        Some(SharedBody::Counters(point)) => accepts_counter_set(dataset, point),
        Some(SharedBody::Catalog(point)) => {
            accepts_catalog_counters(dataset, &point.catalog.object_type, point.counters.counters.len())
        }
        Some(SharedBody::Gauge(_) | SharedBody::RuntimeDistribution(_) | SharedBody::Setting(_)) | None => false,
    }
}

impl<Source, Row> OwnRows<Source, Row> for SqliteFact
where
    Source: RowSource<Row, NativeDataset: PartialEq + From<SqliteDataset>>,
    Row: StoredRow,
{
    fn reserves(source: &str) -> bool {
        reads::has_source(source)
    }

    fn check_read(source: &Source, _: Option<&Self>) -> Result<()> {
        declared(source).map(drop)
    }

    /// SQLite's reads record no scope.
    fn scope_holds(&self, _: &Source, _: RowView<'_, Self, Row>) -> Result<bool> {
        Ok(false)
    }

    fn row_fits(source: &Source, _: RowsOf<'_, Self>, row: RowView<'_, Self, Row>) -> Result<RowFits> {
        let Some(read) = declared(source)? else {
            // What SQLite measures about its file stands in a scan, not in rows of a capture.
            return Ok(row.judge_own(|_| false));
        };
        let (fits, scope) = match row.own {
            Some(own) => (read.dataset.holds(own), own.sample_scope()),
            None => (accepts_shared_row(read.dataset, row.row.shared_body()), MeasurementScope::Database),
        };
        Ok((fits && row.row.sample().scope == scope).into())
    }

    fn entry_fits(source: &Source, entry: CatalogEntry<'_>) -> Result<RowFits> {
        let Some(read) = declared(source)? else { return Ok(RowFits::NoRule) };
        Ok(match entry {
            CatalogEntry::Setting(row) => read.dataset == FileDataset::Settings && saved_setting(row).is_some(),
            CatalogEntry::Definition(definition) => {
                definition.is_some_and(|definition| accepts_catalog_kind(read.dataset, &definition.object_type))
            }
        }
        .into())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        ID,
        file::{FilePragma, PragmaRow, SqliteFileHealth},
        selected::{counter_set, gauge},
    };
    use culprit_model::{
        Counter, DatabaseIdentity, NativeIdentity, SourceContinuity, StateSourceCoverage,
        catalog::NativeCatalogDefinition,
        native_counters::{CounterUnit, NativeCounterSet},
    };
    use culprit_protocol::{
        ObservedSample, SourcePartition, StateSnapshotDescription,
        own_rows::test_support::{SavedRead, SavedRow},
        settings::SettingObservation,
    };

    type File = SavedRead<SqliteDataset>;

    pub(crate) fn saved(dataset: FileDataset) -> File {
        let mut database = DatabaseIdentity::file(ID, "orders", "/fixture/orders.db".into());
        database.incarnation = Some("generation-1".into());
        let read = dataset.read();
        SavedRead {
            target: database.into(),
            partition: SourcePartition::Target,
            source: read.source.into(),
            snapshot: StateSnapshotDescription {
                dataset: dataset.recorded(),
                observed_from: "2026-03-01T10:00:00Z".into(),
                observed_until: "2026-03-01T10:00:01Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(read.source.into(), 1)],
            },
            continuity: SourceContinuity::Unverified,
            bare: true,
        }
    }

    fn check(read: &File) -> Result<()> {
        <SqliteFact as OwnRows<File, SavedRow>>::check_read(read, None)
    }

    fn fits(read: &File, entry: CatalogEntry<'_>) -> RowFits {
        <SqliteFact as OwnRows<File, SavedRow>>::entry_fits(read, entry).unwrap()
    }

    #[test]
    fn a_capture_with_the_name_of_a_declared_read_is_one_or_is_refused() {
        let whole = saved(FileDataset::Settings);
        assert!(check(&whole).is_ok());
        let more = SavedRead { bare: false, ..whole.clone() };
        assert!(check(&more).is_err(), "it recorded something that no read of a file does");
        let member = SourcePartition::InstanceLocal { member: None, epoch: None };
        assert!(check(&SavedRead { partition: member, ..whole.clone() }).is_err());
        let mut other = whole.clone();
        other.snapshot.sources = saved(FileDataset::Statistics).snapshot.sources;
        assert!(check(&other).is_err());
        assert!(check(&SavedRead { source: "another-source".into(), ..more }).is_ok(), "the host judges that one");
    }

    #[test]
    fn a_declared_read_holds_only_settings_and_definitions_of_its_own_dataset() {
        let pragma = SettingObservation::from(PragmaRow { pragma: FilePragma::JournalMode, raw: "wal".into() });
        let column = NativeCatalogDefinition {
            identity: NativeIdentity::new("id"),
            object_type: "column".into(),
            properties: Default::default(),
            definition: None,
            predicate: None,
            digests: Default::default(),
        };
        let setting = CatalogEntry::Setting(&pragma);
        let definition = CatalogEntry::Definition(Some(&column));
        for (dataset, of_a_setting, of_a_column) in [
            (FileDataset::Settings, RowFits::Yes, RowFits::No),
            (FileDataset::Columns, RowFits::No, RowFits::Yes),
            (FileDataset::ForeignKeys, RowFits::No, RowFits::No),
        ] {
            let read = saved(dataset);
            assert_eq!((fits(&read, setting), fits(&read, definition)), (of_a_setting, of_a_column), "{dataset:?}");
            assert_eq!(fits(&read, CatalogEntry::Definition(None)), RowFits::No, "{dataset:?}");
        }
        let elsewhere = SavedRead { source: "another-source".into(), ..saved(FileDataset::Settings) };
        assert_eq!(fits(&elsewhere, definition), RowFits::NoRule);
    }

    /// A row of the host that holds counters.
    struct Counted(SavedRow, NativeCounterSet);

    impl StoredRow for Counted {
        fn sample(&self) -> ObservedSample<'_> {
            self.0.sample()
        }
        fn is_valid(&self) -> bool {
            true
        }
        fn shared_body(&self) -> Option<SharedBody<'_>> {
            Some(SharedBody::Counters(&self.1))
        }
    }

    #[test]
    fn a_declared_read_holds_its_counters_for_the_whole_file_and_nothing_that_belongs_to_a_scan() {
        let read = saved(FileDataset::Operational);
        let pages = gauge("page_count", Counter::new(3), CounterUnit::Count, &read.source, "page_count");
        let pages = counter_set(NativeIdentity::new("page_count"), vec![pages]);
        let health = SqliteFact::FileHealth(Box::new(SqliteFileHealth { wal_bytes: Some(0.0), before: None }));
        let fits = |own, scope| {
            let saved = SavedRow { source: read.source.as_str().into(), key: "0".into(), scope, identity: None };
            let row = Counted(saved, pages.clone());
            SqliteFact::row_fits(&read, RowsOf::Dataset(read.snapshot.dataset), RowView { own, row: &row }).unwrap()
        };
        assert_eq!(fits(None, MeasurementScope::Database), RowFits::Yes);
        assert_eq!(fits(None, MeasurementScope::Server), RowFits::No);
        assert_eq!(fits(Some(&health), MeasurementScope::Database), RowFits::No);
    }
}
