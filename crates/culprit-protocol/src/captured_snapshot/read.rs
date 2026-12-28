//! One retained original with typed members. A partial body can never rewrite
//! original source counts or bypass the independent check of captured positions.
use super::{CapturedSnapshotOrigin, CapturedSnapshotPosition, CapturedSource};
use crate::{
    DatasetFields, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, StateSnapshotDescription,
    capture_history::OperationalReceipt, custody::canonical::CanonicalRecord, invalid_page,
    source_observation::StateRead,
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

/// What a capture says about itself, whatever rows follow.
pub trait HeaderSource {
    type NativeDataset: 'static;
    fn operational_header(&self) -> Option<&StateSnapshotDescription<DatasetFields<Self::NativeDataset>>>;
    /// What was read, also while pages are still to come. `None` if the capture isn't the state of something at one time.
    fn state_read(&self) -> Option<StateRead<'_, DatasetFields<Self::NativeDataset>>>;
    fn operational_context(&self) -> Result<NativeReadContext>;
    /// Where the read itself ran, if the capture recorded that apart from the place that its rows are about.
    fn execution_context(&self) -> Option<&NativeReadContext>;
    /// Query-history header if this capture is a query-history observation.
    fn query_history(&self) -> Option<&crate::QueryHistoryDescription> {
        None
    }
}

/// Operational coverage is defined only for the operational sample stream.
pub trait OperationalSource<Row>: CapturedPopulation<Row> + HeaderSource {}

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

/// An immutable population whose rows and original positions were checked together.
/// This proves structure only. Each caller still authenticates the files and admits
/// the engine in its own roster. Extracting a mutable or serializable read ends the proof.
#[derive(Debug)]
pub struct VerifiedSnapshotRead<Source, Row>(CapturedSnapshotRead<Source, Row>);

/// Borrow the exact rows checked against one source and completeness claim.
/// A population alone carries no receipt or authority to identify a capture.
pub struct VerifiedPopulation<'a, Source, Row> {
    source: &'a Source,
    rows: Vec<&'a Row>,
    read_complete: bool,
}

impl<'a, Source: CapturedPopulation<Row>, Row> VerifiedPopulation<'a, Source, Row> {
    pub fn bind(source: &'a Source, rows: impl IntoIterator<Item = &'a Row>, read_complete: bool) -> Result<Self> {
        let mut observations = Vec::new();
        source.validate_population(rows.into_iter().inspect(|row| observations.push(*row)), read_complete)?;
        Ok(Self { source, rows: observations, read_complete })
    }
}

impl<'a, Source, Row> VerifiedPopulation<'a, Source, Row> {
    fn from_read(read: &'a CapturedSnapshotRead<Source, Row>) -> Self {
        Self { source: &read.description, rows: read.observations.iter().collect(), read_complete: read.read_complete }
    }

    pub fn source(&self) -> &'a Source {
        self.source
    }

    pub fn is_read_complete(&self) -> bool {
        self.read_complete
    }

    pub fn into_rows(self) -> Vec<&'a Row> {
        self.rows
    }
}

impl<Source, Row> VerifiedSnapshotRead<Source, Row> {
    pub fn population(&self) -> VerifiedPopulation<'_, Source, Row> {
        VerifiedPopulation::from_read(&self.0)
    }

    pub fn as_read(&self) -> &CapturedSnapshotRead<Source, Row> {
        &self.0
    }

    pub fn into_read(self) -> CapturedSnapshotRead<Source, Row> {
        self.0
    }
}

impl<Source: CapturedPopulation<Row>, Row: Clone> VerifiedSnapshotRead<Source, Row>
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
        CapturedSnapshotRead { origin, description, observations, read_complete }.verify()
    }
}

impl<Source: CapturedPopulation<Row>, Row: Clone> CapturedSnapshotRead<Source, Row>
where
    Source::Record: From<Row>,
{
    pub fn verify(self) -> Result<VerifiedSnapshotRead<Source, Row>> {
        self.verified_rows().map_err(|_| culprit_model::locate_error!(invalid_page()))?;
        Ok(VerifiedSnapshotRead(self))
    }

    pub fn is_valid(&self) -> bool {
        self.verified_rows().is_ok()
    }

    pub fn verified_population(&self) -> Result<VerifiedPopulation<'_, Source, Row>> {
        self.verified_rows()?;
        Ok(VerifiedPopulation::from_read(self))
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

    /// Hide a field of the rows for a shared copy. `hide` tells which rows it changed.
    pub fn hide_for_sharing(&mut self, mut hide: impl FnMut(&mut Row) -> bool) -> Result<()> {
        let capture = &self.origin.capture.capture;
        for (row, position) in self.observations.iter_mut().zip(&mut self.origin.positions) {
            if hide(row) {
                let record: Source::Record = row.clone().into();
                let changed = CanonicalRecord::reconstruct(&self.description, capture, &record)?;
                position.payload_sha256 = changed.payload_sha256().into();
                self.origin.shared_copy = true;
            }
        }
        Ok(())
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
