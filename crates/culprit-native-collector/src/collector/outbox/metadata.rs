//! Connection-bound metadata inspection reuses the bounded manifest parser and existing worker owner.

use super::completed_capture::CaptureBinding;
use super::{
    Files, Outbox, OutboxDelivery,
    artifacts::VerificationObserver,
    attempts,
    completed_capture::{
        CaptureLookup, CaptureReadAuthority, CaptureRoute, CompletedCaptureBudget, CompletedCaptureRead, ReadRequest,
        authenticate_completed_capture,
    },
    problem, read_identity, repository,
};
use culprit_core::telemetry::*;
use culprit_model::error_detail::{CollectionStop, DeliveryProblem, OutboxProblem};
use culprit_model::locate_error;
use culprit_model::{Result, limits::OperationHandle};
use culprit_protocol::OutboxCaptureState;
use std::path::Path;

/// Only the original journal/manifest owner may construct this value. It carries no native result rows.
#[derive(Debug)]
pub struct InspectedCaptureManifest {
    connection: String,
    manifest: CollectionManifest,
    sha256: String,
    sealed: bool,
    bytes_read: u64,
    /// Journal saved id and generation, rechecked with the manifest seal before this value is returned.
    binding: Option<CaptureBinding>,
}
impl InspectedCaptureManifest {
    pub fn connection(&self) -> &str {
        &self.connection
    }
    pub fn manifest(&self) -> &CollectionManifest {
        &self.manifest
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
    pub fn is_sealed(&self) -> bool {
        self.sealed
    }
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }
    pub fn binding(&self) -> Option<&CaptureBinding> {
        self.binding.as_ref()
    }
}
impl Outbox {
    /// An owner-free journal check before a scoped request joins a body-reader queue.
    pub async fn preflight_scoped_capture(
        directory: &Path,
        lookup: CaptureLookup<'_>,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
        focused: bool,
    ) -> Result<()> {
        let mut read = CompletedCaptureRead::activity_lookup(lookup, budget, operation)?;
        if !read.is_owned() {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        let directory = directory.to_owned();
        let language = culprit_model::i18n::current();
        tokio::task::spawn_blocking(move || {
            culprit_model::i18n::scope(&language.code, || {
                read.check_worker_authority()?;
                let identity = read_identity(&directory)?;
                let journal = repository::Journal::open_scoped(
                    &directory.join(crate::collector::journal_open::CAPTURE_JOURNAL_FILENAME),
                    &identity.id,
                )?;
                read.require_owner(&journal)?;
                if focused {
                    let (_, followup) = authenticate_completed_capture(&directory, &journal, &mut read)?;
                    let reference = super::completed_blocking::parent_reference(&followup)?;
                    read.select_activity_reference(reference)?;
                    authenticate_completed_capture(&directory, &journal, &mut read)?;
                } else {
                    let capture = journal.capture(read.request.observation_id())?;
                    if manifest_seal(&journal, &capture.identity.observation_id)?.is_none() {
                        return Err(locate_error!(problem(OutboxProblem::MissingCapture)));
                    }
                    attempts::read_manifest_observed(&directory, &journal, &capture, &mut read)?;
                }
                read.check_worker_authority()
            })
        })
        .await
        .map_err(|_| locate_error!(problem(OutboxProblem::Storage)))?
    }

    /// Owner-free scoped capture-ID list for token matching on redacted grants (IDs only; no load, verify, or analysis).
    pub async fn list_scoped_observation_ids(
        directory: &Path,
        route: CaptureRoute<'_>,
        authority: CaptureReadAuthority,
        operation: OperationHandle,
    ) -> Result<Vec<String>> {
        if operation.is_cancelled() {
            return Err(CollectionStop::Cancelled.error());
        }
        if operation.remaining().is_zero() {
            return Err(CollectionStop::TimedOut.error());
        }
        let directory = directory.to_owned();
        let saved_id = route.id.to_owned();
        let saved_generation = route.generation.to_owned();
        let language = culprit_model::i18n::current();
        tokio::task::spawn_blocking(move || {
            culprit_model::i18n::scope(&language.code, || {
                authority()?;
                if operation.is_cancelled() {
                    return Err(CollectionStop::Cancelled.error());
                }
                if operation.remaining().is_zero() {
                    return Err(CollectionStop::TimedOut.error());
                }
                let is_missing = |path: &Path| {
                    matches!(std::fs::symlink_metadata(path), Err(err) if err.kind() == std::io::ErrorKind::NotFound)
                };
                if is_missing(&directory.join("captures"))
                    && is_missing(&directory.join("identity.json"))
                    && is_missing(&directory.join(crate::collector::journal_open::CAPTURE_JOURNAL_FILENAME))
                {
                    authority()?;
                    return Ok(Vec::new());
                }
                let identity = read_identity(&directory)?;
                let journal = repository::Journal::open_scoped(
                    &directory.join(crate::collector::journal_open::CAPTURE_JOURNAL_FILENAME),
                    &identity.id,
                )?;
                let ids = journal.scoped_observation_ids(&saved_id, &saved_generation)?;
                authority()?;
                Ok(ids)
            })
        })
        .await
        .map_err(|_| locate_error!(problem(OutboxProblem::Storage)))?
    }

    /// No exclusive capture lock, native payload or credentials. Started work retains the host's gate.
    pub async fn with_inspected_manifest<'a, T: Send + 'static>(
        directory: &Path,
        lookup: impl Into<CaptureLookup<'a>>,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
        project: impl FnOnce(Option<InspectedCaptureManifest>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let mut read = CompletedCaptureRead::source_overhead(lookup.into(), budget, operation)?;
        read.check()?;
        let directory = directory.to_owned();
        let language = culprit_model::i18n::current();
        tokio::task::spawn_blocking(move || {
            let _guard = worker_guard;
            culprit_model::i18n::scope(&language.code, || {
                read.check_worker_authority()?;
                let identity = read_identity(&directory)?;
                let journal = repository::Journal::open(
                    &directory.join(crate::collector::journal_open::CAPTURE_JOURNAL_FILENAME),
                    &identity.id,
                    false,
                )?;
                let original = inspect(&directory, &journal, &mut read)?;
                let value = project(original)?;
                read.check()?;
                Ok(value)
            })
        })
        .await
        .map_err(|_| locate_error!(problem(OutboxProblem::Storage)))?
    }
}
impl OutboxDelivery {
    /// The preflight samples the journal without waiting for the serialized body worker.
    pub async fn preflight_scoped_capture(
        &self,
        lookup: CaptureLookup<'_>,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
        focused: bool,
    ) -> Result<()> {
        Outbox::preflight_scoped_capture(&self.root, lookup, budget, operation, focused).await
    }

    /// Owner-free scoped capture-ID list for token matching on redacted grants (IDs only).
    pub async fn list_scoped_observation_ids(
        &self,
        route: CaptureRoute<'_>,
        authority: CaptureReadAuthority,
        operation: OperationHandle,
    ) -> Result<Vec<String>> {
        Outbox::list_scoped_observation_ids(&self.root, route, authority, operation).await
    }

    /// The same serialized Files worker performs original lookup, bounded read and postcheck through projection.
    pub async fn with_inspected_manifest<'a, T: Send + 'static>(
        &self,
        lookup: impl Into<CaptureLookup<'a>>,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
        project: impl FnOnce(Option<InspectedCaptureManifest>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let read = CompletedCaptureRead::source_overhead(lookup.into(), budget, operation)?;
        self.with_capture_worker(read, worker_guard, move |files, read| project(files.inspected_manifest(read)?)).await
    }
}
impl Files {
    fn inspected_manifest(&self, read: &mut CompletedCaptureRead) -> Result<Option<InspectedCaptureManifest>> {
        inspect(&self.root, &self.journal, read)
    }
}
fn inspect(
    root: &Path,
    journal: &repository::Journal,
    read: &mut CompletedCaptureRead,
) -> Result<Option<InspectedCaptureManifest>> {
    read.check()?;
    let ReadRequest::SourceOverhead { observation_id } = &read.request else {
        return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
    };
    let observation_id = observation_id.clone();
    read.require_owner(journal)?;
    let before = journal.capture(&observation_id)?;
    let before_seal = manifest_seal(journal, &observation_id)?;
    if read.is_scoped() && before_seal.is_none() && before.state != OutboxCaptureState::Ready {
        return Err(locate_error!(problem(OutboxProblem::MissingCapture)));
    }
    let original = attempts::read_manifest_observed(root, journal, &before, read)?;
    read.check()?;
    read.require_owner(journal)?;
    recheck(journal, &before, before_seal.as_deref())?;
    read.check()?;
    original
        .map(|original| {
            if before_seal.as_deref().is_some_and(|sha| sha != original.sha256)
                || original.sealed != before_seal.is_some()
            {
                return Err(locate_error!(DeliveryProblem::Conflict.error()));
            }
            Ok(InspectedCaptureManifest {
                connection: before.connection,
                manifest: original.manifest,
                sha256: original.sha256,
                sealed: original.sealed,
                bytes_read: read.bytes_read,
                binding: before.binding,
            })
        })
        .transpose()
}
fn recheck(journal: &repository::Journal, before: &repository::Capture, before_seal: Option<&str>) -> Result<()> {
    let after = journal.capture(&before.identity.observation_id)?;
    let after_seal = manifest_seal(journal, &before.identity.observation_id)?;
    if before.identity != after.identity
        || before.request != after.request
        || before.connection != after.connection
        || before.binding != after.binding
        || before.state != after.state
        || before.source_work != after.source_work
        || before_seal != after_seal.as_deref()
    {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    Ok(())
}
fn manifest_seal(journal: &repository::Journal, id: &str) -> Result<Option<String>> {
    journal.manifest_seal(id)
}
#[cfg(test)]
mod tests;
