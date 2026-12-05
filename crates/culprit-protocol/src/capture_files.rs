//! Portable file framing and the native policies supplied by the capture host.
use culprit_model::{EngineId, EngineOwners, ResolvedEngine, Result, Roster, error::ErrorDiagnostic};
use serde::{Serialize, de::DeserializeOwned};

use crate::{CollectedFile, CollectionBudget, CollectionManifest, CollectionStop, RetainedRecord, TelemetryStream};

pub trait CaptureFileDomain {
    type Request: Serialize;
    type Investigation: Serialize;
    type Description: EngineOwners<EngineId> + Serialize;
    type Row: RetainedRecord<Source = Self::Description> + DeserializeOwned;
    type ReadMetrics: Serialize;
    type Completion;

    fn budget(request: &Self::Request) -> &CollectionBudget;
    fn validate_request(request: &Self::Request) -> Result<()>;
    fn streams(request: &Self::Request) -> &'static [TelemetryStream];
    fn is_snapshot(request: &Self::Request) -> bool;
    fn describe(request: &Self::Request, description: &Self::Description) -> Result<()>;
    fn validate_investigation(request: &Self::Request, investigation: &Self::Investigation) -> bool;
    fn complete(description: &Self::Description, completion: Self::Completion) -> Result<Option<Self::Description>>;
    fn matches_file_counts(description: &Self::Description, files: &[CollectedFile]) -> bool;
    fn coverage_stop(description: &Self::Description) -> Option<CollectionStop>;
    fn incomplete_references(request: &Self::Request) -> CollectionStop;
    fn valid_read_metrics(metrics: &Self::ReadMetrics) -> bool;
}

pub type CaptureFileManifest<D> = CollectionManifest<
    <D as CaptureFileDomain>::Request,
    <D as CaptureFileDomain>::Investigation,
    <D as CaptureFileDomain>::Description,
    <D as CaptureFileDomain>::ReadMetrics,
>;

/// A sealed artifact and its live diagnostic. Only the manifest goes to disk.
#[derive(Debug)]
pub struct CaptureArtifact<Manifest> {
    pub manifest: Manifest,
    pub diagnostic: Option<Box<ErrorDiagnostic>>,
}

pub trait CaptureFileAdmission<Description, Row>: Send + Sync {
    fn require(&self, id: &EngineId) -> Result<ResolvedEngine>;

    fn check_description(&self, _: &Description) -> Result<()> {
        Ok(())
    }

    fn check_record(&self, _: &Description, _: &Row) -> Result<()> {
        Ok(())
    }
}

impl<Description, Row> CaptureFileAdmission<Description, Row> for Roster {
    fn require(&self, id: &EngineId) -> Result<ResolvedEngine> {
        Roster::require(self, id)
    }
}
