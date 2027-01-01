//! A finished compilation inventory keeps native query lifetimes separate from the client's read bounds.
use super::{
    Compilation, MssqlQueryCompilation,
    baseline::{
        CompilationBaseline, CompilationCounterPoint, MAX_QUERY_COMPILATION_OBSERVATIONS, compilation_context_is_valid,
        native_context_fits_database, readable,
    },
    compilation_owner,
};
use crate::{
    facts::{
        MssqlFact,
        snapshot::{FactRow, OwnRow, SnapshotSample, original_rows},
    },
    query_store::identity::query_ids_of_target,
};
use culprit_model::{ObservationBounds, Result, ScanReference, SourceOutcome, SourceState, locate_error};
use culprit_protocol::{CollectionStop, NativeReadContext, QueryIdGeneration};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

/// A read of retained query compilation entries. Acquisition bounds do not replace the entries' native lifetimes.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model)]
pub struct CompilationSnapshot<Row> {
    pub source: String,
    /// Query Store's native logical database namespace and acquisition clocks, when the held reader acquired them.
    /// Client acquisition bounds below never establish this authority or a physical compiler-memory owner.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub context: Option<NativeReadContext>,
    pub observed_from: String,
    pub observed_until: String,
    pub observations: Vec<Row>,
}

pub trait CompilationSample: SnapshotSample {
    fn compilation(&self) -> Option<&MssqlQueryCompilation>;
}

/// A saved row whose compilation entry can receive its statement.
pub trait EditableCompilationSample: CompilationSample {
    fn compilation_mut(&mut self) -> Option<&mut MssqlQueryCompilation>;
}

impl<Row: FactRow> CompilationSample for Row {
    fn compilation(&self) -> Option<&MssqlQueryCompilation> {
        let MssqlFact::MssqlQueryCompilation(native) = self.native_fact()? else { return None };
        Some(native)
    }
}

impl<Row: OwnRow> EditableCompilationSample for Row {
    fn compilation_mut(&mut self) -> Option<&mut MssqlQueryCompilation> {
        let MssqlFact::MssqlQueryCompilation(native) = self.lend_mut()? else { return None };
        Some(native)
    }
}

impl<Row: CompilationSample> CompilationSnapshot<Row> {
    pub fn matches_database_namespace(&self, database: &culprit_model::identity::DatabaseIdentity) -> bool {
        database.incarnation.is_some()
            && self
                .context
                .as_ref()
                .and_then(|context| compilation_owner(context, &QueryIdGeneration::InTarget))
                .zip(culprit_protocol::database_resource_id(database).ok())
                .is_some_and(|(observed, current)| observed.database == current)
    }

    pub fn fits_database(&self, database: &culprit_model::identity::DatabaseIdentity) -> bool {
        self.context.as_ref().is_none_or(|context| native_context_fits_database(context, database))
    }
    /// Validate the read against its unmasked logical database before interpreting or sharing its rows.
    pub fn is_valid_for_database(&self, database: &culprit_model::identity::DatabaseIdentity) -> bool {
        self.is_valid() && self.fits_database(database)
    }

    /// What a later scan compares its counters with. A read whose scan doesn't say that it got an answer is no start, so
    /// that an older scan can give one. A read with a gap is one, and keeps saying that it has the gap.
    pub fn start(&self, sources: &[SourceOutcome], scan: &ScanReference) -> Option<CompilationBaseline> {
        let state = sources.iter().find(|source| *source.source == *self.source).map(|source| source.state);
        if !readable(state) || !self.is_valid_for_database(scan.database.as_ref()?) {
            return None;
        }
        let rows: Vec<_> = self.observations.iter().collect();
        CompilationBaseline::from_rows(&self.source, self.context.clone(), state, &rows, Some(scan.clone())).ok()
    }

    pub fn is_valid(&self) -> bool {
        valid_read_bounds(self.context.as_ref(), &self.observed_from, &self.observed_until, self.observations.len())
            && original_rows(&self.source, &self.observations, |row| row.compilation().is_some())
    }
}
impl<Row> CompilationSnapshot<Row> {
    /// The saved form of a finished read, with each query under the row that the caller makes of it.
    pub fn from_read(read: CompilationRead, bind: impl FnMut(CompilationPoint) -> Row) -> Self {
        Self {
            source: crate::read_sources::query_store::QUERY_COMPILATION.id.into(),
            context: read.context,
            observed_from: read.observed_from,
            observed_until: read.observed_until,
            observations: read.observations.into_iter().map(bind).collect(),
        }
    }
}

pub struct CompilationRead {
    pub context: Option<NativeReadContext>,
    pub observed_from: String,
    pub observed_until: String,
    pub observations: Vec<CompilationPoint>,
}

/// A query incarnation is keyed from the original native counters before report binding.
pub struct CompilationPoint {
    key: String,
    native: MssqlQueryCompilation,
}
impl CompilationPoint {
    pub fn new(native: MssqlQueryCompilation) -> Result<Self> {
        Ok(Self { key: native.key()?, native })
    }
    pub fn into_parts(self) -> (String, MssqlQueryCompilation) {
        (self.key, self.native)
    }
}

/// Which state of the database the query IDs of one read belong to. Each row says so. Without a row, only the target can.
pub(super) fn recorded_query_ids<'a>(
    context: Option<&NativeReadContext>,
    mut rows: impl Iterator<Item = &'a MssqlQueryCompilation>,
) -> Result<QueryIdGeneration> {
    let Some(first) = rows.next().map(|row| &row.query_ids) else {
        return Ok(
            context.map_or(QueryIdGeneration::Unknown { refusal: None }, |read| query_ids_of_target(&read.target))
        );
    };
    if rows.any(|row| row.query_ids != *first) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(first.clone())
}

pub fn valid_read_bounds(context: Option<&NativeReadContext>, from: &str, until: &str, rows: usize) -> bool {
    context.is_none_or(compilation_context_is_valid)
        && ObservationBounds::new(from, until).is_some()
        && rows <= MAX_QUERY_COMPILATION_OBSERVATIONS
}

impl CompilationRead {
    pub fn from_readings(
        compilations: &[Compilation],
        observed_from: String,
        observed_until: String,
        context: Option<NativeReadContext>,
    ) -> Result<Self> {
        if !valid_read_bounds(context.as_ref(), &observed_from, &observed_until, compilations.len()) {
            return Err(crate::row::invalid_data());
        }
        let query_ids = recorded_query_ids(context.as_ref(), std::iter::empty())?;
        let mut keys = BTreeSet::new();
        let mut observations = Vec::with_capacity(compilations.len());
        for compilation in compilations {
            let point = CompilationPoint::new(compilation.observation(&query_ids))?;
            if !keys.insert(point.key.clone()) {
                return Err(crate::row::invalid_data());
            }
            observations.push(point);
        }
        Ok(Self { context, observed_from, observed_until, observations })
    }
}

impl CompilationCounterPoint {
    pub fn from_row(row: &impl CompilationSample) -> Result<Self> {
        if !row.is_valid() {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let native = row.compilation().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        Ok(Self::from_compilation(row.sample_identity().key, native))
    }
}

impl CompilationBaseline {
    pub fn from_rows<Row: CompilationSample>(
        source: &str,
        context: Option<NativeReadContext>,
        source_state: Option<SourceState>,
        rows: &[&Row],
        reference: Option<ScanReference>,
    ) -> Result<Self> {
        if rows.len() > MAX_QUERY_COMPILATION_OBSERVATIONS
            || rows.iter().any(|row| row.sample_identity().source.as_str() != source)
        {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let query_ids = recorded_query_ids(context.as_ref(), rows.iter().filter_map(|row| row.compilation()))?;
        Self::from_points(
            source,
            context,
            source_state,
            query_ids,
            rows.iter().map(|row| CompilationCounterPoint::from_row(*row)),
            reference,
        )
    }

    pub fn captured_from_source<Source: crate::facts::snapshot::OwnSource>(
        source_name: &str,
        description: &Source,
        source_state: SourceState,
        rows: &[&Source::Row],
    ) -> Result<Self> {
        Self::from_rows(source_name, Some(description.operational_context()?), Some(source_state), rows, None)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{query_store::compilation::report::tests::sample, read_sources::query_store::QUERY_COMPILATION};
    use culprit_model::{DatabaseIdentity, MeasurementScope, SourceId};
    use culprit_protocol::{ObservedSample, ObservedSourceId, SourcePartition};

    /// What Query Store recorded about compiling one statement.
    pub(crate) struct Compiled {
        source: ObservedSourceId,
        key: String,
        native: MssqlQueryCompilation,
    }

    impl Compiled {
        pub(crate) fn new(native: MssqlQueryCompilation) -> Self {
            Self { source: QUERY_COMPILATION.id.into(), key: native.key().unwrap(), native }
        }
    }

    impl SnapshotSample for Compiled {
        type NativeFact = MssqlQueryCompilation;

        fn native_fact(&self) -> Option<&MssqlQueryCompilation> {
            Some(&self.native)
        }

        fn sample_identity(&self) -> ObservedSample<'_> {
            ObservedSample::plain(&self.source, &self.key, MeasurementScope::Database)
        }

        fn is_valid(&self) -> bool {
            self.native.is_valid()
        }
    }

    impl CompilationSample for Compiled {
        fn compilation(&self) -> Option<&MssqlQueryCompilation> {
            Some(&self.native)
        }
    }

    /// Two states of a database can give one ID to different queries, so the counters of both never stand in one read.
    #[test]
    fn a_read_belongs_to_one_state_of_its_database_and_without_rows_only_the_target_can_name_it() {
        let state = |name: &str| QueryIdGeneration::Known { id: name.into() };
        let of_rows = |states: &[&str]| {
            let row = |name: &&str| MssqlQueryCompilation { query_ids: state(name), ..sample(7) };
            recorded_query_ids(None, states.iter().map(row).collect::<Vec<_>>().iter())
        };
        assert_eq!(of_rows(&["now", "now"]).unwrap(), state("now"));
        let mixed = of_rows(&["now", "now", "before"]).unwrap_err();
        assert_eq!(CollectionStop::from_error(&mixed), CollectionStop::InvalidPage);

        let without_rows = |incarnation: Option<&str>| {
            let mut database = DatabaseIdentity::server(crate::ID, "shop", "sql.invalid", 1433, None);
            database.incarnation = incarnation.map(str::to_owned);
            let read = NativeReadContext {
                target: database.into(),
                partition: SourcePartition::Target,
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                database_writable: Some(true),
            };
            recorded_query_ids(Some(&read), std::iter::empty()).unwrap()
        };
        assert_eq!(without_rows(Some("a database in Azure")), QueryIdGeneration::InTarget);
        assert_eq!(without_rows(None), QueryIdGeneration::Unknown { refusal: None });
    }

    /// Two databases can have a query with the same number. The compilations of one would make the other look expensive.
    #[test]
    fn compilations_count_only_for_the_database_that_they_were_read_from() {
        let database = |incarnation: Option<&str>| DatabaseIdentity {
            incarnation: incarnation.map(str::to_owned),
            ..DatabaseIdentity::server(crate::ID, "shop", "sql.invalid", 1433, None)
        };
        let read = |target: Option<DatabaseIdentity>| CompilationSnapshot::<Compiled> {
            source: QUERY_COMPILATION.id.into(),
            context: target.map(|target| NativeReadContext {
                target: target.into(),
                partition: SourcePartition::Target,
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                database_writable: Some(true),
            }),
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            observations: vec![],
        };
        let of_the_shop = read(Some(database(Some("shop"))));
        assert!(of_the_shop.matches_database_namespace(&database(Some("shop"))));
        assert!(!of_the_shop.matches_database_namespace(&database(Some("restored"))));
        assert!(!of_the_shop.matches_database_namespace(&database(None)), "only its name is known");
        assert!(!read(None).matches_database_namespace(&database(Some("shop"))), "nobody knows who answered");
    }

    #[test]
    fn only_a_read_that_got_an_answer_is_where_a_later_scan_starts_to_count() {
        let read = CompilationSnapshot {
            source: QUERY_COMPILATION.id.into(),
            context: None,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            observations: vec![Compiled::new(sample(7))],
        };
        let database = Some(DatabaseIdentity::server(crate::ID, "shop", "sql.invalid", 1433, None));
        let scan = ScanReference { id: Some("scan-1".into()), taken_at: "2020-01-01T12:00:02Z".into(), database };
        let ended = |source, state| SourceOutcome { source: SourceId::from_static(source), state, reason: None };
        let start = |state| read.start(&[ended(QUERY_COMPILATION.id, state)], &scan);

        for state in [SourceState::Collected, SourceState::Partial] {
            let start = start(state).unwrap();
            assert_eq!(start.source_state, Some(state), "a later comparison has to know about the gap");
            assert_eq!(start.reference.as_ref(), Some(&scan));
            assert_eq!(start.points.iter().map(|point| point.compilations.get()).collect::<Vec<_>>(), [7]);
        }
        for state in [SourceState::Unavailable, SourceState::NotApplicable] {
            assert!(start(state).is_none(), "{state:?}");
        }
        assert!(start(SourceState::Empty).is_none(), "the scan says that there was no query, and here is one");
        assert!(read.start(&[], &scan).is_none(), "nobody knows how the read ended");
        let other = ended("another-read", SourceState::Collected);
        assert!(read.start(&[other], &scan).is_none(), "another read's outcome says nothing about this one");
        let unnamed = ScanReference { database: None, ..scan.clone() };
        assert!(read.start(&[ended(QUERY_COMPILATION.id, SourceState::Collected)], &unnamed).is_none());
    }
}
