//! Interpret one catalog observation with its original source, database and native keys.
use crate::facts::{
    MssqlFact,
    snapshot::{FactIn, OwnSource, SnapshotSample},
};
use crate::{
    dataset::is_about_the_database,
    read_sources::catalog::{INDEXES, TABLES},
};

use super::{
    indexes::{
        MssqlIndexSnapshot,
        configuration_report::{self as configuration, IndexConfigurationReport, invalid},
        consistent_index_rows,
        indexed_views_report::{self as indexed_views, IndexedViewsReport},
    },
    tables::{
        MssqlTableSnapshot, TableCatalogOriginal, TableFullTextReport, TableTemporalReport, full_text_report,
        temporal_report,
    },
};
use culprit_model::{
    ErrorCode, Result, SourceOutcome, StateSourceCoverage, coverage::read_outcome, i18n::Message, locate_error,
};
use culprit_mssql_portable::reports::catalog::MssqlIndexParentKind;
use culprit_protocol::{
    CollectionStop, DatasetFields, NativeReadContext, ObservedSample, StateSnapshotDescription,
    captured_snapshot::CapturedSnapshotRead, own_rows::HostRow, saved_report::OwnRead,
};
use std::collections::BTreeSet;

pub mod scan;

pub enum CatalogObservation<'a> {
    Table(ObservedSample<'a>, &'a MssqlTableSnapshot),
    Index(ObservedSample<'a>, &'a MssqlIndexSnapshot),
}

/// Recorded coverage is authoritative. A supplied archive outcome is a claim
/// to verify. Capture-specific wording is rendered only by the native owner.
pub enum CatalogSource<'a> {
    Recorded,
    Archive(&'a SourceOutcome),
    Capture { partial: fn() -> Message, error: fn(ErrorCode) -> Message },
}

impl CatalogSource<'_> {
    fn resolve(self, coverage: &StateSourceCoverage, count: usize, complete: bool) -> Result<SourceOutcome> {
        let mut outcome = read_outcome(coverage, count, complete)?;
        match self {
            Self::Recorded => {}
            Self::Archive(claim) => {
                if outcome.source != claim.source
                    || outcome.state != claim.state
                    || claim.reason.as_ref().is_some_and(|reason| {
                        reason.source().is_none()
                            || reason.source() != outcome.reason.as_ref().and_then(|expected| expected.source())
                            || !reason.source_matches_text()
                    })
                {
                    return Err(locate_error!(invalid()));
                }
            }
            Self::Capture { partial, error } => {
                let missing = coverage.state.has_read_gap(complete && count == coverage.records as usize);
                let recorded = || coverage.failure_message(error).or_else(|| coverage.unread_counts_message());
                let reason = if missing { Some(partial()) } else { recorded() };
                outcome.reason = reason.map(culprit_model::LocalizedText::new);
            }
        }
        Ok(outcome)
    }
}

enum CatalogRows<'a> {
    Tables(Vec<(&'a str, &'a MssqlTableSnapshot)>),
    Indexes(Vec<(&'a str, &'a MssqlIndexSnapshot)>),
}

pub struct CatalogOriginal<'a> {
    context: NativeReadContext,
    native_rows: u32,
    read_complete: bool,
    source: SourceOutcome,
    rows: CatalogRows<'a>,
}

impl<'a> CatalogOriginal<'a> {
    pub fn from_rows<Source: OwnSource + 'a>(
        description: &Source,
        rows: impl ExactSizeIterator<Item = &'a Source::Row>,
        source: CatalogSource<'_>,
        read_complete: bool,
    ) -> Result<Self>
    where
        Source::Row: 'a,
    {
        let snapshot =
            description.operational_header().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        let rows = rows.map(|row| match row.native_fact() {
            Some(MssqlFact::MssqlTable(table)) => Ok(CatalogObservation::Table(row.sample_identity(), table)),
            Some(MssqlFact::MssqlIndex(index)) => Ok(CatalogObservation::Index(row.sample_identity(), index)),
            _ => Err(locate_error!(CollectionStop::InvalidPage.error())),
        });
        Self::bind(snapshot, description.operational_context()?, source, read_complete, rows)
    }

    pub fn from_capture<Source: OwnSource + 'a>(
        read: &'a CapturedSnapshotRead<Source, Source::Row>,
        source: CatalogSource<'_>,
    ) -> Result<Self> {
        if !read.is_valid() {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        Self::from_rows(&read.description, read.observations.iter(), source, read.read_complete)
    }

    /// One saved read. `source` words how it ended.
    pub fn from_read<Row: HostRow>(read: &OwnRead<'a, FactIn<Row>>, source: CatalogSource<'_>) -> Result<Self> {
        let rows = read.rows.iter().map(|row| match row.own()? {
            MssqlFact::MssqlTable(table) => Ok(CatalogObservation::Table(row.sample, table)),
            MssqlFact::MssqlIndex(index) => Ok(CatalogObservation::Index(row.sample, index)),
            _ => Err(locate_error!(CollectionStop::InvalidPage.error())),
        });
        Self::bind(&read.header(), read.context.clone(), source, read.is_complete(), rows)
    }

    pub fn bind<D>(
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
        context: NativeReadContext,
        source: CatalogSource<'_>,
        read_complete: bool,
        observations: impl ExactSizeIterator<Item = Result<CatalogObservation<'a>>>,
    ) -> Result<Self> {
        let [coverage] = snapshot.sources.as_slice() else { return Err(locate_error!(invalid())) };
        let count = observations.len();
        if !context.is_valid()
            || !snapshot.is_valid()
            || context.observed_from != snapshot.observed_from
            || context.observed_until != snapshot.observed_until
            || context.target.database().is_none()
            || !is_about_the_database(&context.target, &context.partition)
            || count > coverage.records as usize
            || read_complete && count != coverage.records as usize
        {
            return Err(locate_error!(invalid()));
        }
        let source = source.resolve(coverage, count, read_complete)?;
        let rows = match &snapshot.dataset {
            DatasetFields::Tables if coverage.source == TABLES.id => CatalogRows::Tables(tables(observations)?),
            DatasetFields::Indexes if coverage.source == INDEXES.id => CatalogRows::Indexes(indexes(observations)?),
            _ => return Err(locate_error!(invalid())),
        };
        Ok(Self { context, native_rows: coverage.records, source, read_complete, rows })
    }

    pub fn full_text(self) -> Result<TableFullTextReport> {
        self.table_report(
            |table, key| full_text_report::entry(&table.schema, &table.name, Some(key), &table.full_text),
            full_text_report::report,
        )
    }

    pub fn temporal(self) -> Result<TableTemporalReport> {
        self.table_report(
            |table, key| temporal_report::entry(&table.schema, &table.name, Some(key), &table.temporal_configuration),
            temporal_report::report,
        )
    }

    fn table_report<E, R>(
        self,
        entry: impl Fn(&MssqlTableSnapshot, String) -> Result<E>,
        report: impl FnOnce(Vec<E>, Option<&SourceOutcome>, Option<TableCatalogOriginal<'_>>) -> R,
    ) -> Result<R> {
        let CatalogRows::Tables(rows) = self.rows else { return Err(locate_error!(invalid())) };
        let entries = rows.into_iter().map(|(key, table)| entry(table, key.to_owned())).collect::<Result<Vec<_>>>()?;
        let original = TableCatalogOriginal {
            context: &self.context,
            native_rows: self.native_rows,
            read_complete: self.read_complete,
        };
        Ok(report(entries, Some(&self.source), Some(original)))
    }

    pub fn indexed_views(self) -> Result<IndexedViewsReport> {
        let CatalogRows::Indexes(rows) = self.rows else { return Err(locate_error!(invalid())) };
        let count = rows.len();
        let indexes = rows
            .into_iter()
            .filter(|(_, index)| index.parent_kind == MssqlIndexParentKind::IndexedView)
            .map(|(key, index)| (index, Some(key)))
            .collect::<Vec<_>>();
        let mut report = indexed_views::render_entries(&indexes, self.source, Some(self.read_complete))?;
        report.context = Some(self.context);
        report.native_index_rows = Some(self.native_rows);
        report.observed_index_rows = count as u32;
        Ok(report)
    }

    pub fn configurations(self) -> Result<IndexConfigurationReport> {
        let mut configurations = Vec::new();
        let mut missing = 0;
        let mut add = |key, configuration| match configuration {
            Some(value) => configurations.push((value, Some(key))),
            None => missing += 1,
        };
        let (dataset, observed) = match self.rows {
            CatalogRows::Indexes(rows) => {
                let observed = rows.len();
                for (key, index) in rows {
                    add(key, index.configuration.as_deref());
                }
                (DatasetFields::Indexes, observed)
            }
            CatalogRows::Tables(rows) => {
                let observed = rows.len();
                for (key, table) in rows {
                    if table.is_heap != Some(false) {
                        add(key, table.heap_configuration.as_deref());
                    }
                }
                (DatasetFields::Tables, observed)
            }
        };
        let source = configuration::apply_missing_configurations(self.source, configurations.len(), missing);
        let mut report = configuration::render(dataset, &configurations, Some(&source), Some(self.read_complete))?;
        report.context = Some(self.context);
        report.native_rows = Some(self.native_rows);
        report.observed_rows = observed as u32;
        Ok(report)
    }
}

fn tables<'a>(
    observations: impl ExactSizeIterator<Item = Result<CatalogObservation<'a>>>,
) -> Result<Vec<(&'a str, &'a MssqlTableSnapshot)>> {
    let mut rows = Vec::with_capacity(observations.len());
    let mut keys = BTreeSet::new();
    let mut database = None;
    for row in observations {
        let CatalogObservation::Table(observed, table) = row? else { return Err(locate_error!(invalid())) };
        if !observed.is_plain_at(culprit_model::MeasurementScope::Database)
            || observed.source.as_str() != TABLES.id
            || !table.is_valid()
            || !table.identity.key().is_ok_and(|key| key == observed.key)
            || !keys.insert(observed.key)
            || database.replace(table.identity.database_id).is_some_and(|earlier| earlier != table.identity.database_id)
        {
            return Err(locate_error!(invalid()));
        }
        rows.push((observed.key, table));
    }
    Ok(rows)
}

fn indexes<'a>(
    observations: impl ExactSizeIterator<Item = Result<CatalogObservation<'a>>>,
) -> Result<Vec<(&'a str, &'a MssqlIndexSnapshot)>> {
    let mut rows = Vec::with_capacity(observations.len());
    for row in observations {
        let CatalogObservation::Index(observed, index) = row? else { return Err(locate_error!(invalid())) };
        if !observed.is_plain_at(culprit_model::MeasurementScope::Database) || observed.source.as_str() != INDEXES.id {
            return Err(locate_error!(invalid()));
        }
        rows.push((observed.key, index));
    }
    if !consistent_index_rows(rows.iter().map(|(key, index)| (*index, Some(*key)))) {
        return Err(locate_error!(invalid()));
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{SourceState, message};

    #[test]
    fn retained_gaps_preserve_denied_sources_and_qualify_readable_ones() {
        let indexes = INDEXES.id;
        let unavailable = StateSourceCoverage::unavailable(indexes.into(), ErrorCode::PermissionDenied, None);
        let point = StateSourceCoverage::collected(indexes.into(), 1);
        for (capture, expected) in [
            (configuration::CAPTURE, message!("view.index_configuration.partial")),
            (indexed_views::CAPTURE, message!("view.indexed_views.partial")),
        ] {
            let partial = capture.resolve(&point, 0, false).unwrap();
            assert_eq!(partial.state, SourceState::Partial);
            assert_eq!(partial.reason.as_ref().unwrap().source(), Some(&expected));
        }
        let denied = indexed_views::CAPTURE.resolve(&unavailable, 0, false).unwrap();
        assert_eq!(denied.state, SourceState::Unavailable);
        assert_eq!(
            denied.reason.as_ref().unwrap().source(),
            Some(&message!(
                "view.indexed_views.source_error",
                reason = culprit_model::i18n::MessageValue::keyword("permission")
            ))
        );
    }

    #[test]
    fn tables_of_two_databases_never_form_one_catalog() {
        use crate::catalog::reads::tables::{
            decode,
            fixture::{layout, row},
        };
        use crate::row::{Val, replace};

        let table = |database, object| {
            let ids = [
                ("database_id", Val::Int(database)),
                ("object_id", Val::Int(object)),
                ("full_text_object_id", Val::Int(object)),
            ];
            decode(&replace(&row(), &ids), &layout(true)).unwrap()
        };
        let accepted = |rows: [MssqlTableSnapshot; 2]| {
            let source = culprit_protocol::ObservedSourceId::from(TABLES.id);
            let keys = rows.each_ref().map(|table| table.identity.key().unwrap());
            let observations = rows.iter().zip(&keys).map(|(table, key)| {
                let sample = ObservedSample::plain(&source, key, culprit_model::MeasurementScope::Database);
                Ok(CatalogObservation::Table(sample, table))
            });
            tables(observations).is_ok()
        };
        assert!(accepted([table(5, 100), table(5, 101)]));
        assert!(!accepted([table(5, 100), table(6, 101)]));
        assert!(!accepted([table(5, 100), table(5, 100)]), "one table twice");
    }

    #[test]
    fn a_catalog_has_only_plain_rows_of_its_own_source() {
        use crate::catalog::reads::tables::{
            decode,
            fixture::{layout, row},
        };
        use culprit_model::MeasurementScope::{self, Database, Server};
        use culprit_protocol::ObservedSourceId;

        let table = decode(&row(), &layout(true)).unwrap();
        let index = crate::test_support::indexed_views::view();
        let keys = [table.identity.key().unwrap(), index.key().unwrap()];
        let accepted = |source: &str, scope: MeasurementScope| {
            let source = ObservedSourceId::from(source);
            let sample = |key| ObservedSample::plain(&source, key, scope);
            let of_tables = tables([Ok(CatalogObservation::Table(sample(&keys[0]), &table))].into_iter()).is_ok();
            let of_indexes = indexes([Ok(CatalogObservation::Index(sample(&keys[1]), &index))].into_iter()).is_ok();
            (of_tables, of_indexes)
        };
        assert_eq!(accepted(TABLES.id, Database), (true, false));
        assert_eq!(accepted(INDEXES.id, Database), (false, true));
        assert_eq!((accepted(TABLES.id, Server), accepted(INDEXES.id, Server)), ((false, false), (false, false)));
    }

    #[test]
    fn a_catalog_is_interpreted_only_for_its_own_database_and_source() {
        use crate::dataset::MssqlDataset;
        use culprit_model::{DatabaseIdentity, EngineId, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
        use culprit_protocol::SourcePartition;
        let bind = |engine: EngineId, partition, dataset: DatasetFields<MssqlDataset>, records, read_complete| {
            let context = NativeReadContext {
                target: DatabaseIdentity::server(engine, "app", "fixture.invalid", 1433, None).into(),
                partition,
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                database_writable: Some(true),
            };
            let coverage = StateSourceCoverage::collected(INDEXES.id.into(), records);
            let snapshot = StateSnapshotDescription::single_source(dataset, &context, coverage).unwrap();
            let none = std::iter::empty();
            CatalogOriginal::bind(&snapshot, context, CatalogSource::Recorded, read_complete, none).is_ok()
        };
        let whole = SourcePartition::Target;
        assert!(bind(crate::ID, whole.clone(), DatasetFields::Indexes, 0, true));
        assert!(bind(crate::ID, whole.clone(), DatasetFields::Indexes, 1, false));
        assert!(!bind(crate::ID, whole.clone(), DatasetFields::Indexes, 1, true), "the index is missing");
        assert!(!bind(EngineId::from_static("other-engine"), whole.clone(), DatasetFields::Indexes, 0, true));
        assert!(!bind(crate::ID, whole, DatasetFields::Tables, 0, true), "indexes, read as tables");
        let member = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("machine"),
            native: NativeIdentity::new("instance"),
        };
        let by = |member| SourcePartition::InstanceLocal { member, epoch: Some("start".into()) };
        assert!(bind(crate::ID, by(Some(member.clone())), DatasetFields::Indexes, 0, true), "a server of one's own");
        let pool = SharedResourceIdentity { kind: SharedResourceKind::Pool, ..member };
        assert!(!bind(crate::ID, by(Some(pool)), DatasetFields::Indexes, 0, true), "a pool has no indexes");
        assert!(!bind(crate::ID, by(None), DatasetFields::Indexes, 0, true), "nobody knows who answered");
    }
}
