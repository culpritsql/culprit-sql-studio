//! A finished compilation inventory keeps native query lifetimes separate from the client's read bounds.
use super::{
    Compilation, MssqlQueryCompilation,
    baseline::{
        CompilationBaseline, CompilationCounterPoint, MAX_QUERY_COMPILATION_OBSERVATIONS, compilation_context_is_valid,
    },
};
use super::{baseline::native_context_fits_database, compilation_namespace};
use crate::facts::{
    MssqlFact,
    snapshot::{OwnRow, SnapshotSample, original_rows},
};
use culprit_model::{ObservationBounds, Result, ScanReference, SourceState, locate_error};
use culprit_protocol::{CollectionStop, NativeReadContext};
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
    /// To add the statement to a saved row, which stays the same row with the same key.
    fn compilation_mut(&mut self) -> Option<&mut MssqlQueryCompilation>;
}

impl<Row: OwnRow> CompilationSample for Row {
    fn compilation(&self) -> Option<&MssqlQueryCompilation> {
        let MssqlFact::MssqlQueryCompilation(native) = self.native_fact()? else { return None };
        Some(native)
    }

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
                .and_then(compilation_namespace)
                .zip(culprit_protocol::database_resource_id(database).ok())
                .is_some_and(|(observed, current)| observed == current)
    }

    pub fn fits_database(&self, database: &culprit_model::identity::DatabaseIdentity) -> bool {
        self.context.as_ref().is_none_or(|context| native_context_fits_database(context, database))
    }
    /// Validate the read against its unmasked logical database before interpreting or sharing its rows.
    pub fn is_valid_for_database(&self, database: &culprit_model::identity::DatabaseIdentity) -> bool {
        self.is_valid() && self.fits_database(database)
    }

    /// What a later scan compares its counters with.
    pub fn baseline(&self, source_state: Option<SourceState>, scan: ScanReference) -> Result<CompilationBaseline> {
        let rows: Vec<_> = self.observations.iter().collect();
        CompilationBaseline::from_rows(&self.source, self.context.clone(), source_state, &rows, Some(scan))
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
        let mut keys = BTreeSet::new();
        let mut observations = Vec::with_capacity(compilations.len());
        for compilation in compilations {
            let point = CompilationPoint::new(compilation.observation())?;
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
        Self::from_points(
            source,
            context,
            source_state,
            rows.iter().map(|row| CompilationCounterPoint::from_row(*row)),
            reference,
        )
    }
}
