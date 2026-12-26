//! Portable file framing and the native policies supplied by the capture host.
use culprit_model::{Engine, EngineId, EngineOwners, Result, Roster, error::ErrorDiagnostic};
use serde::{Serialize, de::DeserializeOwned};

use crate::{
    CollectedFile, CollectionManifest, CollectionStop, RetainedRecord, SavedInvestigation, SourceDomain,
    TelemetryStream,
};

pub trait CaptureFileDomain:
    SourceDomain<
        Request: Serialize,
        Description: EngineOwners<EngineId> + Serialize,
        Row: RetainedRecord<Source = Self::Description> + DeserializeOwned,
        ReadMetrics: Serialize,
    >
{
    type Investigation: SavedInvestigation<Self::Request>;

    fn streams(request: &Self::Request) -> &'static [TelemetryStream];
    fn is_snapshot(request: &Self::Request) -> bool;
    fn validate_investigation(request: &Self::Request, investigation: &Self::Investigation) -> bool;
    fn complete(description: &Self::Description, completion: Self::Completion) -> Result<Option<Self::Description>>;
    fn matches_file_counts(description: &Self::Description, files: &[CollectedFile]) -> bool;
    fn coverage_stop(description: &Self::Description) -> Option<CollectionStop>;
    fn incomplete_references(request: &Self::Request) -> CollectionStop;
    fn valid_read_metrics(metrics: &Self::ReadMetrics) -> bool;
}

pub type CaptureFileManifest<D> = CollectionManifest<
    <D as SourceDomain>::Request,
    <D as CaptureFileDomain>::Investigation,
    <D as SourceDomain>::Description,
    <D as SourceDomain>::ReadMetrics,
>;

/// A sealed artifact and its live diagnostic. Only the manifest goes to disk.
#[derive(Debug)]
pub struct CaptureArtifact<Manifest> {
    pub manifest: Manifest,
    pub diagnostic: Option<Box<ErrorDiagnostic>>,
}

pub trait CaptureFileAdmission<Description, Row>: Send + Sync {
    fn require(&self, id: &EngineId) -> Result<Engine>;

    fn check_description(&self, _: &Description) -> Result<()> {
        Ok(())
    }

    fn check_record(&self, _: &Description, _: &Row) -> Result<()> {
        Ok(())
    }
}

impl<Description, Row> CaptureFileAdmission<Description, Row> for Roster {
    fn require(&self, id: &EngineId) -> Result<Engine> {
        Roster::require(self, id)
    }
}
