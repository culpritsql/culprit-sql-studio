//! One bounded canonical verification pass owns local lookup, file reads and provisional row retention.
use super::{Files, OutboxDelivery, artifacts, problem, valid_id};
use culprit_core::telemetry::*;
use culprit_model::locate_error;
use culprit_model::{Error, ErrorDetail, Result, limits::OperationHandle};
use culprit_read::cancellation::CollectionCancellation;
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

const DEFAULT_ROWS: u32 = 10_000;
const DEFAULT_BYTES: u64 = 8 * 1024 * 1024;
pub(super) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TIMEOUT: Duration = Duration::from_secs(300);

/// The immutable saved connection and its exact generation at collection admission.
#[derive(Clone, Copy, Debug)]
pub struct CaptureRoute<'a> {
    pub id: &'a str,
    pub generation: &'a str,
}
impl CaptureRoute<'_> {
    pub(super) fn validate(self) -> Result<()> {
        if self.id.is_empty()
            || self.id.len() > 64
            || self.id.starts_with('.')
            || !self.id.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
            || !valid_generation(self.generation)
        {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        Ok(())
    }
}

fn valid_generation(value: &str) -> bool {
    let Some((incarnation, counter)) = value.split_once('-') else { return false };
    incarnation.len() == 32
        && incarnation.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        && counter.len() == 16
        && counter.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        && u64::from_str_radix(counter, 16).is_ok_and(|value| value > 0)
}

/// A derived capture can have one owner without a single common generation.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CaptureBinding {
    pub id: String,
    pub generation: Option<String>,
}
impl From<CaptureRoute<'_>> for CaptureBinding {
    fn from(route: CaptureRoute<'_>) -> Self {
        Self { id: route.id.into(), generation: Some(route.generation.into()) }
    }
}

/// A trusted local lookup identifies a saved connection independently of the current revision.
#[derive(Clone, Copy, Debug)]
pub struct CompletedCaptureLookup<'a> {
    pub connection_id: &'a str,
    pub observation_id: &'a str,
}

/// An agent supplies the exact route that granted access. Aliases play no part in this comparison.
#[derive(Clone, Copy, Debug)]
pub struct ScopedCaptureLookup<'a> {
    pub route: CaptureRoute<'a>,
    pub observation_id: &'a str,
}

pub type CaptureReadAuthority = Arc<dyn Fn() -> Result<()> + Send + Sync>;

#[derive(Clone)]
pub struct CaptureLookup<'a> {
    owner: CaptureOwner<'a>,
    observation_id: &'a str,
    authority: Option<CaptureReadAuthority>,
}
#[derive(Clone, Copy, Debug)]
enum CaptureOwner<'a> {
    Local(&'a str),
    Scoped(CaptureRoute<'a>),
}
impl<'a> From<CompletedCaptureLookup<'a>> for CaptureLookup<'a> {
    fn from(lookup: CompletedCaptureLookup<'a>) -> Self {
        Self {
            owner: CaptureOwner::Local(lookup.connection_id),
            observation_id: lookup.observation_id,
            authority: None,
        }
    }
}
impl<'a> From<ScopedCaptureLookup<'a>> for CaptureLookup<'a> {
    fn from(lookup: ScopedCaptureLookup<'a>) -> Self {
        Self { owner: CaptureOwner::Scoped(lookup.route), observation_id: lookup.observation_id, authority: None }
    }
}
impl CaptureLookup<'_> {
    pub fn with_authority(mut self, authority: CaptureReadAuthority) -> Self {
        self.authority = Some(authority);
        self
    }

    fn binding(&self) -> (String, Option<String>) {
        match self.owner {
            CaptureOwner::Local(id) => (id.into(), None),
            CaptureOwner::Scoped(route) => (route.id.into(), Some(route.generation.into())),
        }
    }
}

/// Independent storage-read allowance. These limits never change native collection or cost qualification.
#[derive(Clone, Copy, Debug)]
pub struct CompletedCaptureBudget {
    pub max_rows: u32,
    /// Actual manifest/artifact bytes verified, including streams not retained by this analysis.
    pub max_bytes: u64,
    pub timeout: Duration,
}
impl Default for CompletedCaptureBudget {
    fn default() -> Self {
        Self { max_rows: DEFAULT_ROWS, max_bytes: DEFAULT_BYTES, timeout: DEFAULT_TIMEOUT }
    }
}
impl CompletedCaptureBudget {
    pub fn validate(self) -> Result<Self> {
        if !(1..=artifacts::MAX_CANONICAL_ROWS).contains(&self.max_rows)
            || !(1..=MAX_BYTES).contains(&self.max_bytes)
            || self.timeout.is_zero()
            || self.timeout > MAX_TIMEOUT
        {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        Ok(self)
    }
}

#[derive(Clone)]
pub(super) enum ReadControl {
    Collection { cancellation: CollectionCancellation, deadline: Instant },
    Operation { operation: OperationHandle, deadline: Instant },
}
impl ReadControl {
    pub(super) fn is_cancelled(&self) -> bool {
        match self {
            Self::Collection { cancellation, .. } => cancellation.is_cancelled(),
            Self::Operation { operation, .. } => operation.is_cancelled(),
        }
    }
    pub fn check(&self) -> Result<()> {
        match self {
            Self::Collection { cancellation, .. } if cancellation.is_cancelled() => {
                Err(locate_error!(CollectionStop::Cancelled.error()))
            }
            Self::Collection { deadline, .. } if Instant::now() >= *deadline => {
                Err(locate_error!(CollectionStop::TimedOut.error()))
            }
            Self::Operation { operation, .. } if operation.is_cancelled() => {
                Err(locate_error!(CollectionStop::Cancelled.error()))
            }
            Self::Operation { operation, deadline }
                if operation.remaining().is_zero() || Instant::now() >= *deadline =>
            {
                Err(locate_error!(CollectionStop::TimedOut.error()))
            }
            _ => Ok(()),
        }
    }

    pub(super) async fn stopped(&self) -> Error {
        match self {
            Self::Collection { cancellation, deadline } => tokio::select! {
                biased;
                _ = cancellation.cancelled() => locate_error!(CollectionStop::Cancelled.error()),
                _ = tokio::time::sleep_until(*deadline) => locate_error!(CollectionStop::TimedOut.error()),
            },
            Self::Operation { deadline, .. } => {
                tokio::time::sleep_until(*deadline).await;
                self.check().err().unwrap_or_else(|| locate_error!(CollectionStop::TimedOut.error()))
            }
        }
    }
}

pub(super) enum ReadRequest {
    Qualification { connection: String, attempt: DiagnosticAttemptReceipt, collection: TelemetryCollection },
    SourceOverhead { observation_id: String },
    Snapshot { attempt: DiagnosticAttemptReceipt, dataset: SnapshotDataset },
    SnapshotLookup { observation_id: String, datasets: Vec<SnapshotDataset> },
    QueryHistory { observation_id: String, selection: super::QueryHistoryReadKind },
    ResourceSamples { connection: Option<String>, observation_id: String, attempt: Option<DiagnosticAttemptReceipt> },
    DiagnosticsLookup { observation_id: String },
    ActivityLookup { observation_id: String },
    ActivityReference { reference: DiagnosticCaptureRef },
    SynthesisReference { reference: DiagnosticCaptureRef },
}
impl ReadRequest {
    pub(super) fn observation_id(&self) -> &str {
        match self {
            Self::Snapshot { attempt, .. } | Self::Qualification { attempt, .. } => &attempt.capture.observation_id,
            Self::SourceOverhead { observation_id, .. }
            | Self::SnapshotLookup { observation_id, .. }
            | Self::QueryHistory { observation_id, .. }
            | Self::ResourceSamples { observation_id, .. }
            | Self::DiagnosticsLookup { observation_id, .. }
            | Self::ActivityLookup { observation_id, .. } => observation_id,
            Self::ActivityReference { reference, .. } | Self::SynthesisReference { reference } => {
                &reference.capture.observation_id
            }
        }
    }

    fn retains(&self, stream: TelemetryStream) -> bool {
        match self {
            Self::SourceOverhead { .. } => false,
            Self::SynthesisReference { .. } => stream != TelemetryStream::DiagnosticCheckpoints,
            Self::DiagnosticsLookup { .. } => stream == TelemetryStream::OperationalSamples,
            Self::Qualification { .. } => true,
            Self::Snapshot { dataset, .. } => stream == dataset.stream(),
            Self::SnapshotLookup { datasets, .. } => datasets.iter().any(|dataset| stream == dataset.stream()),
            Self::ResourceSamples { .. } => stream == TelemetryStream::ResourceSamples,
            Self::QueryHistory { selection, .. } => selection.retains(stream),
            Self::ActivityLookup { .. } | Self::ActivityReference { .. } => {
                stream == TelemetryStream::ActivityObservations
            }
        }
    }
}

pub(super) struct CompletedCaptureRead {
    pub request: ReadRequest,
    pub control: ReadControl,
    pub budget: CompletedCaptureBudget,
    pub rows: artifacts::CanonicalRows,
    pub bytes_read: u64,
    selected_rows: u32,
    required_connection: Option<String>,
    owner: Option<(String, Option<String>)>,
    authority: Option<CaptureReadAuthority>,
}
impl CompletedCaptureRead {
    pub fn qualification(
        connection: &str,
        attempt: DiagnosticAttemptReceipt,
        collection: TelemetryCollection,
        budget: CompletedCaptureBudget,
        cancellation: CollectionCancellation,
    ) -> Result<Self> {
        validate_connection(connection)?;
        let budget = budget.validate()?;
        if !attempt.is_valid() || attempt.manifest_sha256.is_none() || collection.is_local_output() {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        let deadline = Instant::now()
            .checked_add(budget.timeout)
            .ok_or_else(|| locate_error!(CollectionStop::TimedOut.error()))?;
        let request = ReadRequest::Qualification { connection: connection.into(), attempt, collection };
        Ok(Self::new(request, ReadControl::Collection { cancellation, deadline }, budget))
    }
    pub fn source_overhead(
        lookup: CaptureLookup<'_>,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
    ) -> Result<Self> {
        Self::lookup(
            ReadRequest::SourceOverhead { observation_id: lookup.observation_id.into() },
            lookup,
            budget,
            operation,
        )
    }

    pub fn resource_samples(
        lookup: CaptureLookup<'_>,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
    ) -> Result<Self> {
        Self::lookup(
            ReadRequest::ResourceSamples {
                connection: None,
                observation_id: lookup.observation_id.into(),
                attempt: None,
            },
            lookup,
            budget,
            operation,
        )
    }
    pub fn resource_samples_attempt(
        connection: &str,
        attempt: DiagnosticAttemptReceipt,
        budget: CompletedCaptureBudget,
        cancellation: CollectionCancellation,
    ) -> Result<Self> {
        validate_connection(connection)?;
        let budget = budget.validate()?;
        if !attempt.is_valid() || attempt.manifest_sha256.is_none() {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        let deadline = Instant::now()
            .checked_add(budget.timeout)
            .ok_or_else(|| locate_error!(CollectionStop::TimedOut.error()))?;
        let request = ReadRequest::ResourceSamples {
            connection: Some(connection.into()),
            observation_id: attempt.capture.observation_id.clone(),
            attempt: Some(attempt),
        };
        Ok(Self::new(request, ReadControl::Collection { cancellation, deadline }, budget))
    }
    pub fn diagnostics_lookup(
        lookup: CaptureLookup<'_>,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
    ) -> Result<Self> {
        Self::lookup(
            ReadRequest::DiagnosticsLookup { observation_id: lookup.observation_id.into() },
            lookup,
            budget,
            operation,
        )
    }
    pub fn activity_lookup(
        lookup: CaptureLookup<'_>,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
    ) -> Result<Self> {
        Self::lookup(
            ReadRequest::ActivityLookup { observation_id: lookup.observation_id.into() },
            lookup,
            budget,
            operation,
        )
    }

    /// Select the exact prerequisite without replacing the original deadline or cumulative row/byte counters.
    pub fn select_activity_reference(&mut self, reference: DiagnosticCaptureRef) -> Result<()> {
        self.check()?;
        if !reference.is_valid() || !valid_id(&reference.capture.observation_id) {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        self.request = ReadRequest::ActivityReference { reference };
        Ok(())
    }
    pub fn synthesis_reference(
        reference: DiagnosticCaptureRef,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
    ) -> Result<Self> {
        let budget = budget.validate()?;
        validate_synthesis_reference(&reference)?;
        let deadline = Instant::now()
            .checked_add(budget.timeout.min(operation.remaining()))
            .ok_or_else(|| locate_error!(CollectionStop::TimedOut.error()))?;
        Ok(Self::new(
            ReadRequest::SynthesisReference { reference },
            ReadControl::Operation { operation, deadline },
            budget,
        ))
    }

    pub(super) fn synthesis_control(
        reference: DiagnosticCaptureRef,
        budget: CompletedCaptureBudget,
        control: ReadControl,
    ) -> Result<Self> {
        budget.validate()?;
        validate_synthesis_reference(&reference)?;
        control.check()?;
        Ok(Self::new(ReadRequest::SynthesisReference { reference }, control, budget))
    }

    /// Context selection keeps the original deadline and all charged rows and bytes.
    pub fn select_synthesis_reference(&mut self, reference: DiagnosticCaptureRef) -> Result<()> {
        self.check()?;
        validate_synthesis_reference(&reference)?;
        self.request = ReadRequest::SynthesisReference { reference };
        Ok(())
    }
    pub fn snapshot(
        attempt: DiagnosticAttemptReceipt,
        dataset: SnapshotDataset,
        budget: CompletedCaptureBudget,
        cancellation: CollectionCancellation,
    ) -> Result<Self> {
        let budget = budget.validate()?;
        if !attempt.is_valid() || attempt.manifest_sha256.is_none() {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        let deadline = Instant::now()
            .checked_add(budget.timeout)
            .ok_or_else(|| locate_error!(CollectionStop::TimedOut.error()))?;
        Ok(Self::new(
            ReadRequest::Snapshot { attempt, dataset },
            ReadControl::Collection { cancellation, deadline },
            budget,
        ))
    }

    pub fn query_history(
        lookup: CaptureLookup<'_>,
        selection: super::QueryHistoryReadKind,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
    ) -> Result<Self> {
        Self::lookup(
            ReadRequest::QueryHistory { observation_id: lookup.observation_id.into(), selection },
            lookup,
            budget,
            operation,
        )
    }

    pub fn snapshot_lookup(
        lookup: CaptureLookup<'_>,
        datasets: &[SnapshotDataset],
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
    ) -> Result<Self> {
        let Some(first) = datasets.first() else { return Err(locate_error!(DeliveryProblem::InvalidContract.error())) };
        if datasets
            .iter()
            .enumerate()
            .any(|(index, dataset)| dataset.streams() != first.streams() || datasets[..index].contains(dataset))
        {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        Self::lookup(
            ReadRequest::SnapshotLookup { observation_id: lookup.observation_id.into(), datasets: datasets.to_vec() },
            lookup,
            budget,
            operation,
        )
    }

    /// Tighten the existing absolute worker cutoff; queueing or a delayed caller cannot rebase it.
    pub fn until(mut self, cutoff: Instant) -> Result<Self> {
        let deadline = match &mut self.control {
            ReadControl::Collection { deadline, .. } | ReadControl::Operation { deadline, .. } => deadline,
        };
        *deadline = (*deadline).min(cutoff);
        self.check()?;
        Ok(self)
    }

    pub fn for_connection(mut self, connection: &str) -> Result<Self> {
        validate_connection(connection)?;
        self.required_connection = Some(connection.into());
        Ok(self)
    }

    fn lookup(
        request: ReadRequest,
        lookup: CaptureLookup<'_>,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
    ) -> Result<Self> {
        let budget = budget.validate()?;
        match lookup.owner {
            CaptureOwner::Local(id) => validate_connection(id)?,
            CaptureOwner::Scoped(route) => route.validate()?,
        }
        if !valid_id(lookup.observation_id) {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        let deadline = Instant::now()
            .checked_add(budget.timeout.min(operation.remaining()))
            .ok_or_else(|| locate_error!(CollectionStop::TimedOut.error()))?;
        let mut read = Self::new(request, ReadControl::Operation { operation, deadline }, budget);
        read.owner = Some(lookup.binding());
        read.authority = lookup.authority;
        Ok(read)
    }

    pub(super) fn require_owner(&self, journal: &super::journal::Journal) -> Result<()> {
        if let Some((id, revision)) = &self.owner {
            journal.capture_owner(self.request.observation_id(), id, revision.as_deref())?;
        }
        Ok(())
    }

    pub(super) fn is_owned(&self) -> bool {
        self.owner.is_some()
    }

    pub(super) fn is_scoped(&self) -> bool {
        self.owner.as_ref().is_some_and(|(_, generation)| generation.is_some())
    }

    pub(super) fn check_worker_authority(&self) -> Result<()> {
        self.check()?;
        if let Some(authority) = &self.authority {
            authority()?;
        }
        Ok(())
    }

    fn new(request: ReadRequest, control: ReadControl, budget: CompletedCaptureBudget) -> Self {
        Self {
            request,
            control,
            budget,
            rows: artifacts::CanonicalRows::new(budget.max_rows),
            bytes_read: 0,
            selected_rows: 0,
            required_connection: None,
            owner: None,
            authority: None,
        }
    }
}
impl artifacts::VerificationObserver for CompletedCaptureRead {
    fn check(&self) -> Result<()> {
        self.control.check()
    }
    fn caller_refused(&self, error: &Error) -> bool {
        if self.owner.as_ref().is_some_and(|(_, generation)| generation.is_some())
            && super::is_capture_binding_mismatch(error)
        {
            return true;
        }
        matches!(
            error.detail,
            Some(ErrorDetail::Delivery(
                DeliveryProblem::Capacity | DeliveryProblem::Conflict | DeliveryProblem::UnsupportedSchema
            )) | Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled | CollectionStop::TimedOut))
        )
    }
    fn allowance(&self, requested: usize) -> Result<usize> {
        self.check()?;
        let remaining = self.budget.max_bytes.checked_sub(self.bytes_read).ok_or_else(|| locate_error!(capacity()))?;
        Ok(requested.min(usize::try_from(remaining).unwrap_or(usize::MAX)))
    }
    fn charged(&mut self, bytes: usize) -> Result<()> {
        self.bytes_read = self.bytes_read.checked_add(bytes as u64).ok_or_else(|| locate_error!(capacity()))?;
        self.check()
    }
    fn manifest(&mut self, manifest: &CollectionManifest) -> Result<()> {
        self.check()?;
        let source = manifest.description.as_ref().ok_or_else(|| locate_error!(unsupported()))?;
        let rows = match &self.request {
            ReadRequest::SynthesisReference { .. } => {
                if source.observation.collection() == TelemetryCollection::DerivedDiagnosis {
                    return Err(locate_error!(unsupported()));
                }
                manifest
                    .files
                    .iter()
                    .filter(|file| self.request.retains(file.stream))
                    .try_fold(0u32, |sum, file| sum.checked_add(file.rows).ok_or_else(|| locate_error!(capacity())))?
            }
            ReadRequest::Qualification { collection, .. } => {
                if manifest.request.collection() != *collection || source.observation.collection() != *collection {
                    return Err(locate_error!(unsupported()));
                }
                manifest
                    .files
                    .iter()
                    .try_fold(0u32, |sum, file| sum.checked_add(file.rows).ok_or_else(|| locate_error!(capacity())))?
            }
            ReadRequest::SnapshotLookup { datasets, .. } => {
                source
                    .observation
                    .snapshot()
                    .filter(|header| datasets.contains(&header.dataset))
                    .ok_or_else(|| locate_error!(unsupported()))?
                    .records
            }
            ReadRequest::Snapshot { dataset, .. } => {
                source
                    .observation
                    .snapshot()
                    .filter(|header| header.dataset == *dataset)
                    .ok_or_else(|| locate_error!(unsupported()))?
                    .records
            }
            ReadRequest::ResourceSamples { .. } => {
                source.resource_sample_records().ok_or_else(|| locate_error!(unsupported()))?
            }
            ReadRequest::QueryHistory { .. } if source.query_history().is_some() => manifest
                .files
                .iter()
                .filter(|file| self.request.retains(file.stream))
                .try_fold(0u32, |sum, file| sum.checked_add(file.rows).ok_or_else(|| locate_error!(capacity())))?,
            ReadRequest::DiagnosticsLookup { .. } => match &source.observation {
                SourceObservation::Diagnostics(header) if header.is_valid() => header.records,
                _ => return Err(locate_error!(unsupported())),
            },
            ReadRequest::ActivityLookup { .. } | ReadRequest::ActivityReference { .. } => {
                source
                    .observation
                    .activity()
                    .filter(|frame| frame.is_valid())
                    .ok_or_else(|| locate_error!(unsupported()))?
                    .observations
            }
            _ => return Err(locate_error!(unsupported())),
        };
        self.selected_rows = self.selected_rows.checked_add(rows).ok_or_else(|| locate_error!(capacity()))?;
        if self.selected_rows > self.budget.max_rows {
            return Err(locate_error!(capacity()));
        }
        Ok(())
    }
    fn row(&mut self, row: &ExportedRecord, ordinal: u32) -> Result<()> {
        self.check()?;
        if self.request.retains(row.record.stream()) && !self.rows.retain(row, ordinal) {
            return Err(locate_error!(capacity()));
        }
        Ok(())
    }
}
use artifacts::VerificationObserver;

/// Provisional rows leave the worker only after every file hash and the journal receipt validate.
#[derive(Debug)]
pub(super) struct CompletedCapture {
    pub connection: String,
    pub source: CollectionDescription,
    pub capture: DiagnosticCaptureRef,
    pub records: Vec<ExportedRecord>,
    pub row_ordinals: Vec<u32>,
    pub streams: Vec<CapturedStreamRows>,
    pub references: ReferenceCoverage,
    pub collected_from: String,
    pub collected_until: String,
    pub bytes_read: u64,
}

/// A completed mutation has a known durable result even if its caller stops after commit admission.
pub(super) enum CaptureWork<T> {
    Read(T),
    Committed(T),
}

impl OutboxDelivery {
    pub(super) async fn with_completed_capture<T: Send + 'static>(
        &self,
        read: CompletedCaptureRead,
        worker_guard: impl Send + 'static,
        project: impl FnOnce(CompletedCapture) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.with_capture_worker(read, worker_guard, move |files, read| project(files.completed_capture(read)?)).await
    }

    /// One worker owns every requested original and its shared read allowance through projection and settlement.
    pub(super) async fn with_capture_worker<T: Send + 'static>(
        &self,
        read: CompletedCaptureRead,
        worker_guard: impl Send + 'static,
        project: impl FnOnce(&mut Files, &mut CompletedCaptureRead) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.with_capture_operation(read, worker_guard, move |files, read| project(files, read).map(CaptureWork::Read))
            .await
    }

    pub(super) async fn with_capture_operation<T: Send + 'static>(
        &self,
        mut read: CompletedCaptureRead,
        worker_guard: impl Send + 'static,
        project: impl FnOnce(&mut Files, &mut CompletedCaptureRead) -> Result<CaptureWork<T>> + Send + 'static,
    ) -> Result<T> {
        let control = read.control.clone();
        self.with_read_operation(control, worker_guard, move |files, _| {
            read.check_worker_authority()?;
            project(files, &mut read)
        })
        .await
    }

    /// Queue metadata and canonical body verification share the original absolute control and worker owner.
    pub(super) async fn with_read_operation<T: Send + 'static>(
        &self,
        control: ReadControl,
        worker_guard: impl Send + 'static,
        project: impl FnOnce(&mut Files, &ReadControl) -> Result<CaptureWork<T>> + Send + 'static,
    ) -> Result<T> {
        control.check()?;
        let access = tokio::select! {
            biased;
            error = control.stopped() => return Err(error),
            access = self.acquire_files() => access,
        };
        // Started work retains Files and its external guard through settlement, including caller drop.
        access
            .run_owned(worker_guard, move |files| match project(files, &control)? {
                CaptureWork::Read(result) => {
                    control.check()?;
                    Ok(result)
                }
                CaptureWork::Committed(result) => Ok(result),
            })
            .await
    }
}
pub(super) fn authenticate_completed_capture(
    root: &std::path::Path,
    journal: &super::journal::Journal,
    read: &mut CompletedCaptureRead,
) -> Result<(super::journal::Capture, artifacts::AuthenticatedManifest)> {
    let capture = selected_completed_capture(journal, read)?;
    let seal = super::preflight_seal(journal, &capture)?;
    let authenticated = artifacts::read_authenticated_manifest(
        &root.join("captures").join(&capture.identity.observation_id),
        &capture,
        seal.as_deref(),
        read,
    )?;
    if authenticated.manifest.capture != capture.identity || authenticated.manifest.request != capture.request {
        return Err(locate_error!(integrity()));
    }
    if let ReadRequest::ActivityReference { reference } = &read.request {
        let source = authenticated.manifest.description.as_ref().ok_or_else(|| locate_error!(integrity()))?;
        if authenticated.digest != reference.manifest_sha256
            || source.captured_range()?.scope_id != reference.source_scope_id
        {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
    }
    Ok((capture, authenticated))
}

fn selected_completed_capture(
    journal: &super::journal::Journal,
    read: &CompletedCaptureRead,
) -> Result<super::journal::Capture> {
    read.check_worker_authority()?;
    read.require_owner(journal)?;
    let capture = journal.capture(read.request.observation_id())?;
    if read.required_connection.as_ref().is_some_and(|connection| capture.connection != *connection) {
        return Err(locate_error!(problem(OutboxProblem::MissingCapture)));
    }
    match &read.request {
        ReadRequest::ResourceSamples { attempt: Some(attempt), .. }
        | ReadRequest::Snapshot { attempt, .. }
        | ReadRequest::Qualification { attempt, .. }
            if capture.identity != attempt.capture =>
        {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        ReadRequest::ActivityReference { reference, .. } | ReadRequest::SynthesisReference { reference }
            if capture.identity != reference.capture =>
        {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        ReadRequest::Qualification { connection, .. }
        | ReadRequest::ResourceSamples { connection: Some(connection), .. }
            if capture.connection != *connection =>
        {
            return Err(locate_error!(problem(OutboxProblem::MissingCapture)));
        }
        _ => (),
    }
    if capture.state != OutboxCaptureState::Ready || capture.source_work != SourceWorkState::Quiescent {
        return Err(locate_error!(problem(OutboxProblem::SourceUnconfirmed)));
    }
    // Reject a foreign receipt before opening evidence. Let integrity validation handle a damaged seal.
    if let ReadRequest::Snapshot { attempt, .. }
    | ReadRequest::Qualification { attempt, .. }
    | ReadRequest::ResourceSamples { attempt: Some(attempt), .. } = &read.request
        && let Some(seal) = journal.manifest_seal(&capture.identity.observation_id)?
        && valid_digest(&seal)
        && attempt.manifest_sha256.as_deref() != Some(seal.as_str())
    {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    Ok(capture)
}

impl Files {
    pub(super) fn completed_capture(&mut self, read: &mut CompletedCaptureRead) -> Result<CompletedCapture> {
        let capture = selected_completed_capture(&self.journal, read)?;
        self.read_completed_payload(&capture, None, read)
    }

    pub(super) fn authenticate_completed_capture(
        &self,
        read: &mut CompletedCaptureRead,
    ) -> Result<(super::journal::Capture, artifacts::AuthenticatedManifest)> {
        authenticate_completed_capture(&self.root, &self.journal, read)
    }

    pub(super) fn read_completed_payload(
        &mut self,
        capture: &super::journal::Capture,
        authenticated: Option<artifacts::AuthenticatedManifest>,
        read: &mut CompletedCaptureRead,
    ) -> Result<CompletedCapture> {
        read.check_worker_authority()?;
        let precharged = authenticated.as_ref().map_or(0, |manifest| manifest.bytes.len() as u64);
        let started_bytes = read.bytes_read;
        let validated = self.validated_capture_observed(capture, authenticated, read)?;
        read.check()?;
        let manifest = validated.manifest;
        let source = manifest.description.ok_or_else(|| locate_error!(integrity()))?;
        let connection = capture.connection.clone();
        let capture = DiagnosticCaptureRef {
            capture: manifest.capture,
            manifest_sha256: validated.manifest_sha,
            source_scope_id: source.captured_range()?.scope_id,
        };
        if !capture.is_valid() {
            return Err(locate_error!(integrity()));
        }
        if let ReadRequest::ActivityReference { reference, .. } | ReadRequest::SynthesisReference { reference } =
            &read.request
            && reference != &capture
        {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        let streams = manifest
            .files
            .iter()
            .filter(|file| read.request.retains(file.stream))
            .map(|file| CapturedStreamRows { stream: file.stream, rows: file.rows })
            .collect();
        let (records, row_ordinals) = read.rows.drain();
        read.check()?;
        Ok(CompletedCapture {
            connection,
            source,
            capture,
            records,
            row_ordinals,
            streams,
            references: manifest.references,
            collected_from: manifest.started_at,
            collected_until: manifest.finished_at.ok_or_else(|| locate_error!(integrity()))?,
            bytes_read: read
                .bytes_read
                .checked_sub(started_bytes)
                .and_then(|bytes| bytes.checked_add(precharged))
                .ok_or_else(|| locate_error!(integrity()))?,
        })
    }
}

fn capacity() -> Error {
    DeliveryProblem::Capacity.error()
}
fn unsupported() -> Error {
    DeliveryProblem::UnsupportedSchema.error()
}
fn integrity() -> Error {
    problem(OutboxProblem::Integrity)
}

fn validate_connection(connection: &str) -> Result<()> {
    if connection.is_empty() || connection.len() > 512 {
        return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
    }
    Ok(())
}

fn validate_synthesis_reference(reference: &DiagnosticCaptureRef) -> Result<()> {
    if !reference.is_valid() || !valid_id(&reference.capture.observation_id) {
        return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
    }
    Ok(())
}
