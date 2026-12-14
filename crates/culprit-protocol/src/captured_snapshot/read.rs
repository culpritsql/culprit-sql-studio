//! One retained original with typed members. A partial body can never rewrite
//! original source counts or bypass the independent check of captured positions.
use super::{CapturedSnapshotOrigin, CapturedSnapshotPosition, CapturedSource};
use crate::{
    DatasetFields, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, StateSnapshotDescription,
    capture_history::OperationalReceipt, invalid_page,
};
use culprit_model::{CaptureIdentity, Result, StateSourceCoverage};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The native source checks the actual member values and their population.
/// Where membership carries evidence, return it borrowed for the consumer.
pub trait CapturedPopulation<Row>: CapturedSource {
    type Members<'a>
    where
        Self: 'a,
        Row: 'a;

    fn validate_population<'a>(
        &'a self,
        rows: impl IntoIterator<Item = &'a Row>,
        complete: bool,
    ) -> Result<Self::Members<'a>>
    where
        Row: 'a;
}

/// Operational coverage is defined only for the operational sample stream.
pub trait OperationalSource<Row>: CapturedPopulation<Row> {
    type NativeDataset;
    fn operational_header(&self) -> Option<&StateSnapshotDescription<DatasetFields<Self::NativeDataset>>>;
    fn operational_context(&self) -> Result<NativeReadContext>;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api=culprit_model,id=culprit_model::EngineId)]
pub struct CapturedSnapshotRead<Source, Row> {
    pub origin: CapturedSnapshotOrigin,
    pub description: Source,
    pub observations: Vec<Row>,
    /// Completeness describes the retained body, independently of native visibility.
    pub read_complete: bool,
}

impl<Source: CapturedPopulation<Row>, Row: Clone> CapturedSnapshotRead<Source, Row>
where
    Source::Record: From<Row>,
{
    /// The caller authenticates the original files and positions before conversion.
    pub fn captured(
        description: Source,
        capture: DiagnosticCaptureRef,
        positions: Vec<CapturedSnapshotPosition>,
        observations: Vec<Row>,
        read_complete: bool,
    ) -> Result<Self> {
        let origin = CapturedSnapshotOrigin::captured(&description, capture, positions)?;
        let read = Self { origin, description, observations, read_complete };
        read.is_valid().then_some(read).ok_or_else(|| culprit_model::locate_error!(invalid_page()))
    }

    pub fn is_valid(&self) -> bool {
        self.verified_rows().is_ok()
    }

    pub fn verified_rows(&self) -> Result<Source::Members<'_>> {
        let rows = self.description.validate_population(&self.observations, self.read_complete)?;
        self.origin.validate(&self.description, self.records(), self.read_complete)?;
        Ok(rows)
    }

    pub fn captured_references(&self) -> Result<Vec<DiagnosticEvidenceRef>> {
        self.description.validate_population(&self.observations, self.read_complete)?;
        self.origin.references(&self.description, self.records(), self.read_complete)
    }

    fn records(&self) -> impl Iterator<Item = Source::Record> + '_ {
        self.observations.iter().cloned().map(Into::into)
    }
}

impl<Source: OperationalSource<Row>, Row> CapturedSnapshotRead<Source, Row> {
    pub fn context(&self) -> Result<NativeReadContext> {
        self.description.operational_context()
    }

    pub fn source_coverage(&self, name: &str) -> Option<&StateSourceCoverage> {
        self.description.operational_header()?.sources.iter().find(|entry| entry.source == name)
    }
}

impl<Source: OperationalSource<Row> + PartialEq, Row: Clone + PartialEq> OperationalReceipt
    for CapturedSnapshotRead<Source, Row>
where
    Source::Record: From<Row>,
{
    type NativeDataset = Source::NativeDataset;

    fn capture_identity(&self) -> &CaptureIdentity {
        &self.origin.capture.capture
    }

    fn is_valid(&self) -> bool {
        self.is_valid()
    }

    fn snapshot(&self) -> Option<&StateSnapshotDescription<DatasetFields<Self::NativeDataset>>> {
        self.description.operational_header()
    }
}
