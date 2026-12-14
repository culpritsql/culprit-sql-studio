//! One stream of original query history. A partial selection keeps its declared
//! population, and each position is checked against its original row.
use super::{CapturedReadRef, CapturedRecordReference, CapturedSource};
use crate::{
    CollectionTarget, ExportedRecord, QueryHistoryDescription, ReferenceCoverage, SourcePartition, TelemetryStream,
    invalid_page,
};
use culprit_model::{
    Error, Result, locate_error,
    runtime_measurement::{RuntimeMeasurement, WaitMeasurement},
    time::ObservationBounds,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub mod definitions;
mod positions;
use positions::HistoryAdmission;

pub const MAX_CAPTURED_QUERY_HISTORY_ROWS: usize = 100_000;

/// A host supplies the original, unchanged source fields for structural admission.
pub struct HistoryScope<'a> {
    pub target: &'a CollectionTarget,
    pub partition: &'a SourcePartition,
    pub history: &'a QueryHistoryDescription,
}

impl<'a> HistoryScope<'a> {
    fn checked(source: &'a impl HistorySource) -> Result<Self> {
        let scope = source.history_scope().ok_or_else(|| locate_error!(invalid_page()))?;
        if !matches!(scope.target, CollectionTarget::Database(_))
            || scope.partition != &SourcePartition::Target
            || !scope.partition.is_qualified_for(scope.target)
            || !scope.history.is_valid()
        {
            return Err(locate_error!(invalid_page()));
        }
        Ok(scope)
    }
}

/// The source and declared population checked against the selected history stream.
pub struct HistorySelection<'a> {
    pub scope: HistoryScope<'a>,
    pub selected_rows: u32,
}

pub trait HistorySource: CapturedSource {
    fn history_scope(&self) -> Option<HistoryScope<'_>>;
}

/// The manifest reference stays attached to the original runtime observation.
pub struct ReferencedRuntime<'a, PageStatistics> {
    pub reference: CapturedRecordReference,
    pub runtime: &'a RuntimeMeasurement<PageStatistics>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model,id=culprit_model::EngineId)]
#[serde(bound(deserialize = "RuntimeMeasurement<PageStatistics>: Deserialize<'de>"))]
pub enum QueryHistoryFragment<PageStatistics> {
    Runtime(Box<RuntimeMeasurement<PageStatistics>>),
    Waits(Box<WaitMeasurement>),
}
impl<PageStatistics> QueryHistoryFragment<PageStatistics> {
    pub fn runtime(&self) -> Option<&RuntimeMeasurement<PageStatistics>> {
        match self {
            Self::Runtime(row) => Some(row),
            Self::Waits(_) => None,
        }
    }
    pub fn wait(&self) -> Option<&WaitMeasurement> {
        match self {
            Self::Waits(row) => Some(row),
            Self::Runtime(_) => None,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model,id=culprit_model::EngineId)]
#[serde(bound(deserialize = "RuntimeMeasurement<PageStatistics>: Deserialize<'de>"))]
pub struct CapturedQueryHistoryRow<PageStatistics> {
    pub reference: CapturedRecordReference,
    pub fragment: QueryHistoryFragment<PageStatistics>,
}

/// An archive/local owner authenticates immutable source, original membership and acquisition metadata first.
/// Structural replay binds those unchanged bytes; it grants no native read, current ownership or causal proof.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model,id=culprit_model::EngineId)]
#[serde(bound(deserialize = "Source: Deserialize<'de>, RuntimeMeasurement<PageStatistics>: Deserialize<'de>"))]
pub struct CapturedQueryHistoryRead<Source, PageStatistics> {
    pub description: Source,
    pub read: CapturedReadRef,
    pub reference_coverage: ReferenceCoverage,
    pub collected_from: String,
    pub collected_until: String,
    pub rows: Vec<CapturedQueryHistoryRow<PageStatistics>>,
    pub read_complete: bool,
}

impl<S: HistorySource, PageStatistics> CapturedQueryHistoryRead<S, PageStatistics> {
    /// Stop on the first invalid selector, envelope or position. The binding
    /// already compared each original export with its canonical reconstruction.
    pub fn from_exports(
        description: S,
        read: CapturedReadRef,
        reference_coverage: ReferenceCoverage,
        collected_bounds: (String, String),
        exports: impl IntoIterator<Item = Result<(ExportedRecord<S::Record>, u32)>>,
        read_complete: bool,
    ) -> Result<Self>
    where
        QueryHistoryFragment<PageStatistics>: TryFrom<S::Record, Error = Error>,
    {
        let (collected_from, collected_until) = collected_bounds;
        validate_bounds(&collected_from, &collected_until)?;
        let mut admission = HistoryAdmission::open(&read, &description, &reference_coverage, read_complete)?;
        let mut rows = Vec::new();
        for row in exports {
            let (row, ordinal) = row?;
            let reference = admission.admit(&row, ordinal)?;
            rows.push(CapturedQueryHistoryRow { reference, fragment: QueryHistoryFragment::try_from(row.record)? });
        }
        admission.finish()?;
        Ok(Self { description, read, reference_coverage, collected_from, collected_until, rows, read_complete })
    }

    pub fn stream(&self) -> Option<TelemetryStream> {
        self.read.history_stream().map(|selected| selected.stream)
    }
}

impl<S: HistorySource, PageStatistics> CapturedQueryHistoryRead<S, PageStatistics>
where
    for<'a> S::Record: From<&'a QueryHistoryFragment<PageStatistics>>,
{
    pub fn is_valid(&self) -> bool {
        self.stream().is_some_and(|stream| self.validate_stream(stream).is_ok())
    }

    pub fn validate_stream(&self, stream: TelemetryStream) -> Result<u32> {
        validate_bounds(&self.collected_from, &self.collected_until)?;
        self.read
            .validate_history(
                &self.description,
                stream,
                &self.reference_coverage,
                self.read_complete,
                &self.rows,
                |row| (&row.reference, (&row.fragment).into()),
            )
            .map(|selection| selection.selected_rows)
    }
}

fn validate_bounds(from: &str, until: &str) -> Result<()> {
    ObservationBounds::new(from, until).map(|_| ()).ok_or_else(|| locate_error!(invalid_page()))
}
