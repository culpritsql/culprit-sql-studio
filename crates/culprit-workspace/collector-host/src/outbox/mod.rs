//! One local owner, immutable capture artifacts and a transactional commit boundary.
mod archive;
mod completed_blocking;
pub use completed_blocking::{CompletedActivity, CompletedBlocking};
mod completed_diagnostics;
pub use completed_diagnostics::CompletedDiagnostics;
pub(crate) mod completed_capture;
mod completed_qualification;
pub use completed_capture::{
    CaptureLookup, CaptureReadAuthority, CaptureRoute, CompletedCaptureBudget, CompletedCaptureLookup,
    ScopedCaptureLookup,
};
pub use completed_qualification::CompletedQualificationOriginal;
pub use culprit_collector::capture_binding::CaptureBinding;
mod completed_query_history;
pub use completed_query_history::{CompletedQueryHistory, QueryHistoryReadKind};
mod completed_snapshot;
pub use completed_snapshot::CompletedSnapshot;
pub(crate) mod artifacts;
mod attempts;
mod connection_control;
pub(crate) mod diagnostic_types;
pub(crate) mod extensions;
mod metadata;
pub(crate) mod qualification_types;
pub use metadata::InspectedCaptureManifest;
mod eviction;
mod file_feeds;
pub(crate) mod repository;
#[cfg(test)]
pub(crate) use culprit_core::telemetry::diagnostic_custody::eligible_source as diagnostic_source_eligible;
pub(crate) use diagnostic_types::OriginalHistoryWitness;
pub use diagnostic_types::{
    DiagnosticCheckpointPage, DiagnosticInput, DiagnosticInputRow, DiagnosticInputState, DiagnosticUpdate,
};
pub use qualification_types::{
    IssuedQualification, NativeQualificationDecision, NativeQualificationEvidence, NativeQualificationOutcome,
    NativeQualificationRequest, NativeQualificationSource, QualificationBindingsRead,
};
mod runtime;
pub use runtime::{CaptureLease, CapturePublication, Outbox, OutboxDelivery};
pub(crate) mod saved_binding;
pub use culprit_collector::capture_binding::is_capture_binding_mismatch;

/// Bounded startup details and current rule totals for the whole Outbox.
#[derive(Default)]
pub(crate) struct OutboxQuarantines {
    pub entries: Vec<RecoveredQuarantine>,
    pub quarantine_rules: QuarantineCounts,
    pub omitted: u32,
}

#[cfg(test)]
pub(crate) mod tests;

use crate::capture::CaptureAdmission;
use crate::durable_fs;
use crate::failure::{io_failure, io_failure_at};
use culprit_core::telemetry::*;
use culprit_model::locate_error;
use culprit_model::{Error, Result};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

const IDENTITY_VERSION: u32 = 6;
use crate::collection_files::MAX_MANIFEST_BYTES as MANIFEST_LIMIT;
use artifacts::ValidationError;
// A request is retained verbatim both in the journal and in its bounded capture manifest.
pub(crate) const MAX_REQUEST_BYTES: usize = MANIFEST_LIMIT;
pub(crate) const CAPTURE_ALLOWANCE: u64 = 256 * 1024;
pub(crate) const CAPTURE_ACCOUNTING: u64 = 4096;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    version: u32,
    id: String,
    authority: RevisionAuthority,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) enum RevisionAuthority {
    Local,
    Recovery { store_id: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EpochPhase {
    /// No revision epoch opened yet; recovery restoration is still permitted.
    Unopened,
    /// Revision epoch open for local outputs only (remote diagnostic epoch, or local before any native capture).
    LocalOutputsOnly { epoch: i64 },
    /// Remote epoch enabled for native captures, before any native reservation has started.
    RemoteNativeEnabled { epoch: i64 },
    /// At least one native reservation has started in this epoch; synthesis policy registration is closed.
    NativeReserved { epoch: i64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StoreLifecycle {
    Unrecovered { phase: EpochPhase },
    Recovered { phase: EpochPhase },
}

impl StoreLifecycle {
    pub(crate) const fn initial() -> Self {
        Self::Unrecovered { phase: EpochPhase::Unopened }
    }

    pub(crate) const fn phase(self) -> EpochPhase {
        match self {
            Self::Unrecovered { phase } | Self::Recovered { phase } => phase,
        }
    }

    fn set_phase(&mut self, phase: EpochPhase) {
        *self = match *self {
            Self::Unrecovered { .. } => Self::Unrecovered { phase },
            Self::Recovered { .. } => Self::Recovered { phase },
        };
    }

    pub(crate) const fn is_recovered(self) -> bool {
        matches!(self, Self::Recovered { .. })
    }

    pub(crate) const fn epoch(self) -> Option<i64> {
        match self.phase() {
            EpochPhase::Unopened => None,
            EpochPhase::LocalOutputsOnly { epoch }
            | EpochPhase::RemoteNativeEnabled { epoch }
            | EpochPhase::NativeReserved { epoch } => Some(epoch),
        }
    }

    pub(crate) const fn has_epoch(self) -> bool {
        self.epoch().is_some()
    }

    #[cfg(test)]
    pub(crate) const fn native_epoch_enabled(self) -> bool {
        matches!(self.phase(), EpochPhase::RemoteNativeEnabled { .. } | EpochPhase::NativeReserved { .. })
    }

    pub(crate) const fn native_reservation_started(self) -> bool {
        matches!(self.phase(), EpochPhase::NativeReserved { .. })
    }

    pub(crate) fn allows_reservation(self, authority: &RevisionAuthority, is_local_output: bool) -> bool {
        match authority {
            RevisionAuthority::Local => true,
            RevisionAuthority::Recovery { .. } => match self.phase() {
                EpochPhase::Unopened => false,
                EpochPhase::LocalOutputsOnly { .. } => is_local_output,
                EpochPhase::RemoteNativeEnabled { .. } | EpochPhase::NativeReserved { .. } => true,
            },
        }
    }

    pub(crate) fn begin_recovery(&mut self) {
        *self = Self::Unrecovered { phase: self.phase() };
    }

    pub(crate) fn finish_recovery(&mut self) {
        *self = Self::Recovered { phase: self.phase() };
    }

    pub(crate) fn record_reservation(&mut self, epoch: i64, is_local_output: bool) {
        let next = if !is_local_output {
            EpochPhase::NativeReserved { epoch }
        } else {
            match self.phase() {
                EpochPhase::Unopened | EpochPhase::LocalOutputsOnly { .. } => EpochPhase::LocalOutputsOnly { epoch },
                EpochPhase::RemoteNativeEnabled { .. } => EpochPhase::RemoteNativeEnabled { epoch },
                EpochPhase::NativeReserved { .. } => EpochPhase::NativeReserved { epoch },
            }
        };
        self.set_phase(next);
    }

    pub(crate) fn plan_remote_epoch(self, epoch: i64) -> Result<bool> {
        match self.phase() {
            EpochPhase::Unopened => Ok(true),
            EpochPhase::LocalOutputsOnly { epoch: current } if current == epoch => Ok(false),
            EpochPhase::LocalOutputsOnly { .. }
            | EpochPhase::RemoteNativeEnabled { .. }
            | EpochPhase::NativeReserved { .. } => Err(locate_error!(DeliveryProblem::Fenced.error())),
        }
    }

    pub(crate) fn enter_remote_epoch(&mut self, epoch: i64) {
        self.set_phase(EpochPhase::RemoteNativeEnabled { epoch });
    }

    pub(crate) fn plan_diagnostic_epoch(self, epoch: i64) -> Result<bool> {
        match self.phase() {
            EpochPhase::Unopened => Ok(true),
            EpochPhase::LocalOutputsOnly { epoch: current }
            | EpochPhase::RemoteNativeEnabled { epoch: current }
            | EpochPhase::NativeReserved { epoch: current }
                if current == epoch =>
            {
                Ok(false)
            }
            EpochPhase::LocalOutputsOnly { .. }
            | EpochPhase::RemoteNativeEnabled { .. }
            | EpochPhase::NativeReserved { .. } => Err(locate_error!(DeliveryProblem::Fenced.error())),
        }
    }

    pub(crate) fn enter_diagnostic_epoch(&mut self, epoch: i64) {
        if matches!(self.phase(), EpochPhase::Unopened) {
            self.set_phase(EpochPhase::LocalOutputsOnly { epoch });
        }
    }
}

pub(crate) struct CaptureStore {
    pub(crate) capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
    pub(crate) root: PathBuf,
    pub(crate) journal: repository::Journal,
    pub(crate) lifecycle: StoreLifecycle,
    pub(crate) authority: RevisionAuthority,
}

pub(crate) struct Files {
    pub(crate) store: CaptureStore,
    // Declared before the lock so live approvals are fenced before another process can own this directory.
    pub(crate) extensions: Box<dyn extensions::OutboxExtensions>,
    _owner: durable_fs::ExclusiveFile,
}

impl std::ops::Deref for Files {
    type Target = CaptureStore;
    fn deref(&self) -> &Self::Target {
        &self.store
    }
}

impl std::ops::DerefMut for Files {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.store
    }
}

pub(crate) struct Reservation {
    pub(crate) entry: repository::Capture,
    pub(crate) directory: PathBuf,
}

#[derive(Default)]
struct ReservationLinks<'a> {
    control: Option<&'a connection_control::Registration>,
    binding: Option<&'a completed_capture::CaptureBinding>,
}

fn reserve_capture(
    journal: &mut repository::Journal,
    extensions: &dyn extensions::OutboxExtensions,
    connection: &str,
    request: &CollectionRequest,
    lifecycle: &mut StoreLifecycle,
    links: ReservationLinks<'_>,
    enroll: impl FnOnce(&rusqlite::Transaction<'_>, &CaptureIdentity) -> Result<()>,
) -> Result<repository::Capture> {
    let ReservationLinks { control, binding } = links;
    let (capture, epoch) = journal.commit_reservation(request, |tx, space, outbox_id, limits| {
        extensions.reserve_allowance(tx.raw(), request, space.count, space.used, space.charge, limits)?;
        connection_control::reserve_allowance(tx, request, control, space.count, space.used, space.charge, limits)?;
        let (capture, epoch) =
            repository::Journal::allocate(tx.raw(), outbox_id, connection, request, lifecycle.epoch(), space, binding)?;
        let identity = &capture.identity;
        if let Some(control) = control {
            repository::Journal::set_connection_enrollment(
                tx.raw(),
                &identity.observation_id,
                &connection_control::enrolled(control)?,
            )?;
            connection_control::pin(tx, &identity.observation_id)?;
        }
        connection_control::allocated_output(tx, request, identity)?;
        repository::pin_focus(tx.raw(), &identity.observation_id, saved_binding::prerequisites(&request.selection))?;
        enroll(tx.raw(), identity)?;
        Ok((capture, epoch))
    })?;
    lifecycle.record_reservation(epoch, request.collection().is_local_output());
    Ok(capture)
}

fn preflight_seal(journal: &repository::Journal, capture: &repository::Capture) -> Result<Option<String>> {
    if capture.binding.is_none() {
        return Ok(None);
    }
    let seal = journal
        .manifest_seal(&capture.identity.observation_id)?
        .ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?;
    Ok(Some(seal))
}

impl Files {
    pub(crate) fn create_with_extensions(
        capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
        path: &Path,
        limits: OutboxLimits,
        extensions: Box<dyn extensions::OutboxExtensions>,
    ) -> Result<Self> {
        Self::create_with_identity(
            capture_admission,
            path,
            limits,
            Identity { version: IDENTITY_VERSION, id: durable_fs::random_id()?, authority: RevisionAuthority::Local },
            extensions,
        )
    }
    pub(crate) fn create_remote_with_extensions(
        capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
        path: &Path,
        limits: OutboxLimits,
        store_id: &str,
        extensions: Box<dyn extensions::OutboxExtensions>,
    ) -> Result<Self> {
        if !culprit_evidence::delivery::contract::valid_digest(store_id) {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        Self::create_with_identity(
            capture_admission,
            path,
            limits,
            Identity {
                version: IDENTITY_VERSION,
                id: digest(store_id.as_bytes())[..32].to_owned(),
                authority: RevisionAuthority::Recovery { store_id: store_id.into() },
            },
            extensions,
        )
    }
    fn create_with_identity(
        capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
        path: &Path,
        limits: OutboxLimits,
        identity: Identity,
        extensions: Box<dyn extensions::OutboxExtensions>,
    ) -> Result<Self> {
        validate_limits(&limits)?;
        durable_fs::create_directory(path).map_err(|io| io_failure_at(locate_error!(storage()), &io, path))?;
        let owner_path = path.join("owner.lock");
        durable_fs::create_file(&owner_path)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, &owner_path))?
            .sync_all()
            .map_err(|io| io_failure(locate_error!(storage()), &io))?;
        let owner = lock(&owner_path)?;
        let captures = path.join("captures");
        durable_fs::create_directory(&captures)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, &captures))?;
        let journal = repository::Journal::create_with_extensions(
            &path.join(crate::journal_open::CAPTURE_JOURNAL_FILENAME),
            &identity.id,
            limits,
            extensions.schemas(),
            extensions.metadata_bytes_fn(),
        )?;
        if matches!(&identity.authority, RevisionAuthority::Local) {
            journal.mark_local_history_complete()?;
        }
        let identity_path = path.join("identity.json");
        durable_fs::publish(
            &identity_path,
            &durable_fs::json_bytes(&identity, 4096).map_err(|_| locate_error!(storage()))?,
        )
        .map_err(|io| io_failure_at(locate_error!(storage()), &io, &identity_path))?;
        Ok(Self {
            store: CaptureStore {
                capture_admission,
                root: path.into(),
                journal,
                lifecycle: StoreLifecycle::initial(),
                authority: identity.authority,
            },
            extensions,
            _owner: owner,
        })
    }
    pub(crate) fn open_with_extensions(
        capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
        path: &Path,
        extensions: Box<dyn extensions::OutboxExtensions>,
    ) -> Result<Self> {
        let owner = lock(&path.join("owner.lock"))?;
        let identity = read_identity(path)?;
        let journal = repository::Journal::open_with_metadata(
            &path.join(crate::journal_open::CAPTURE_JOURNAL_FILENAME),
            &identity.id,
            true,
            extensions.metadata_bytes_fn(),
        )?;
        Ok(Self {
            store: CaptureStore {
                capture_admission,
                root: path.into(),
                journal,
                lifecycle: StoreLifecycle::initial(),
                authority: identity.authority,
            },
            extensions,
            _owner: owner,
        })
    }
    pub(crate) fn inspect_with_metadata(
        path: &Path,
        limit: u32,
        cursor: Option<&str>,
        extension_metadata_bytes: extensions::MetadataBytesFn,
    ) -> Result<OutboxStatus> {
        let identity = read_identity(path)?;
        repository::Journal::open_with_metadata(
            &path.join(crate::journal_open::CAPTURE_JOURNAL_FILENAME),
            &identity.id,
            false,
            extension_metadata_bytes,
        )?
        .status(limit, cursor)
    }
    pub fn status(&self, limit: u32, cursor: Option<&str>) -> Result<OutboxStatus> {
        self.journal.status(limit, cursor)
    }

    pub fn recover(&mut self) -> Result<OutboxRecovery> {
        self.lifecycle.begin_recovery();
        self.check_inventory()?;
        self.resume_eviction()?;
        self.resume_discard()?;
        let mut report = OutboxRecovery::default();
        for capture in self.journal.unfinished()? {
            let directory = self.directory(&capture.identity.observation_id)?;
            if capture.source_work == SourceWorkState::Quiescent && directory.join("manifest.json").is_file() {
                match artifacts::validate(self.capture_admission.as_ref(), &directory, &capture, None) {
                    Ok(validated) => {
                        self.commit_capture(&capture, &validated)?;
                        report.committed += 1;
                        continue;
                    }
                    Err(ValidationError::Admission(error)) => return Err(error),
                    Err(ValidationError::Artifact(_))
                        if attempts::read_manifest(&self.root, &self.journal, &capture).is_ok_and(|recorded| {
                            recorded.is_some_and(|original| original.manifest.status != CollectionStatus::Complete)
                        }) => {}
                    Err(ValidationError::Artifact(error)) => {
                        let rule = crate::quarantine::code_rule(&error);
                        self.quarantine_capture(
                            &capture,
                            capture.charge_artifacts(measure(&directory)?)?,
                            rule.as_ref(),
                        )?;
                        report.quarantined += 1;
                        crate::quarantine::count_rule(&mut report.quarantine_rules, rule.clone());
                        if report.quarantine_details.len() < crate::quarantine::MAX_REPORTED_ENTRIES {
                            report
                                .quarantine_details
                                .push(RecoveredQuarantine { observation_id: capture.identity.observation_id, rule });
                        } else {
                            report.omitted_quarantine_details += 1;
                        }
                        continue;
                    }
                }
            }
            let terminal = if connection_control::is_observed(&self.journal, &capture.identity.observation_id)? {
                attempts::read_manifest(&self.root, &self.journal, &capture)?
                    .filter(|recorded| recorded.manifest.finished_at.is_some())
            } else {
                None
            };
            self.fail_capture(
                &capture,
                OutboxCaptureState::Interrupted,
                None,
                capture.charge_artifacts(measure(&directory)?)?,
                terminal.as_ref().map(|recorded| {
                    (
                        &recorded.manifest,
                        recorded.sha256.as_str(),
                        connection_control::no_native_evidence(&directory, &recorded.manifest, capture.source_work),
                    )
                }),
            )?;
            report.interrupted += 1;
        }
        report.source_debts = self.journal.debts()?;
        self.lifecycle.finish_recovery();
        Ok(report)
    }
    pub fn acknowledge_source_quiescence(&mut self, observation_id: &str) -> Result<()> {
        self.journal.acknowledge(observation_id)
    }
    pub fn verify(&mut self, observation_id: &str) -> Result<CollectionManifest> {
        self.validated(observation_id).map(|validated| validated.manifest)
    }
    /// Native leases span async work beyond this file mutex. Only an abandoned local output can be recovered here.
    pub(crate) fn local_output_mutation_ready(&mut self) -> Result<bool> {
        let unfinished = self.journal.unfinished()?;
        if unfinished.iter().any(|capture| !capture.request.collection().is_local_output()) {
            return Ok(false);
        }
        if !self.lifecycle.is_recovered() || !unfinished.is_empty() {
            self.recover()?;
        }
        Ok(true)
    }
}

impl CaptureStore {
    pub(crate) fn validated(&mut self, observation_id: &str) -> Result<artifacts::ValidatedCapture> {
        self.validated_observed(observation_id, &mut artifacts::NoObservation)
    }
    pub(crate) fn validated_observed(
        &mut self,
        observation_id: &str,
        observer: &mut dyn artifacts::VerificationObserver,
    ) -> Result<artifacts::ValidatedCapture> {
        let capture = self.journal.capture(observation_id)?;
        self.validated_capture_observed(&capture, None, observer)
    }

    pub(crate) fn validated_capture_observed(
        &mut self,
        capture: &repository::Capture,
        authenticated: Option<artifacts::AuthenticatedManifest>,
        observer: &mut dyn artifacts::VerificationObserver,
    ) -> Result<artifacts::ValidatedCapture> {
        if capture.state != OutboxCaptureState::Ready {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let directory = self.directory(&capture.identity.observation_id)?;
        let verified = match authenticated {
            Some(manifest) => artifacts::validate_authenticated_payload(
                self.capture_admission.as_ref(),
                &directory,
                capture,
                manifest,
                None,
                observer,
            ),
            None => {
                let seal = preflight_seal(&self.journal, capture)?;
                artifacts::validate_observed(
                    self.capture_admission.as_ref(),
                    &directory,
                    capture,
                    None,
                    seal.as_deref(),
                    observer,
                )
            }
        }
        .and_then(|validated| {
            self.journal.check_receipt(capture, &validated)?;
            observer.check()?;
            Ok(validated)
        });
        match verified {
            Ok(validated) => Ok(validated),
            Err(ValidationError::Admission(error)) => Err(error),
            Err(ValidationError::Artifact(error)) if observer.caller_refused(&error) => Err(error),
            Err(ValidationError::Artifact(error)) => {
                self.quarantine_capture(capture, capture.charged_bytes, crate::quarantine::code_rule(&error).as_ref())?;
                Err(error)
            }
        }
    }
    pub(crate) fn directory(&self, id: &str) -> Result<PathBuf> {
        capture_directory(&self.root, id)
    }
    fn quarantine_capture(
        &mut self,
        capture: &repository::Capture,
        bytes: u64,
        rule: Option<&culprit_model::error::NamedRule>,
    ) -> Result<()> {
        self.record_terminal(
            capture,
            OutboxCaptureState::Quarantined,
            Some(OutboxProblem::Integrity),
            bytes,
            None,
            rule,
        )
    }

    pub(crate) fn fail_capture(
        &mut self,
        capture: &repository::Capture,
        state: OutboxCaptureState,
        reason: Option<OutboxProblem>,
        bytes: u64,
        terminal_manifest: Option<(&CollectionManifest, &str, bool)>,
    ) -> Result<()> {
        self.record_terminal(capture, state, reason, bytes, terminal_manifest, None)
    }

    fn record_terminal(
        &mut self,
        capture: &repository::Capture,
        state: OutboxCaptureState,
        reason: Option<OutboxProblem>,
        bytes: u64,
        terminal_manifest: Option<(&CollectionManifest, &str, bool)>,
        rule: Option<&culprit_model::error::NamedRule>,
    ) -> Result<()> {
        self.journal.commit_terminal(
            capture,
            state,
            reason,
            bytes,
            terminal_manifest.map(|(_, sha, _)| sha),
            rule,
            |tx| connection_control::seal(tx, capture, state, terminal_manifest),
        )
    }
}

impl Files {
    pub fn prepare_delivery(
        &mut self,
        observation_id: &str,
        contract: culprit_evidence::delivery::contract::Contract,
        advances: Vec<culprit_evidence::delivery::evidence::StreamAdvance>,
    ) -> Result<culprit_collector::delivery::evidence::PreparedRange<NativeRange>> {
        let validated = self.validated(observation_id)?;
        let directory = self.directory(observation_id)?;
        let prepared = crate::outbox::prepare_native_range(&directory, &validated.manifest, contract, advances)?;
        if prepared.manifest().capture_manifest_sha256 != validated.manifest_sha {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        Ok(prepared)
    }
    pub fn captured_range(&self, key: &CapturedRange) -> Result<Option<CaptureIdentity>> {
        self.journal.head(key)
    }

    pub fn replay(
        admission: &dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>,
        path: &Path,
        observation_id: &str,
        destination: &Path,
    ) -> Result<OutboxReplay> {
        let identity = read_identity(path)?;
        let journal =
            repository::Journal::open(&path.join(crate::journal_open::CAPTURE_JOURNAL_FILENAME), &identity.id, false)?;
        let capture = journal.capture(observation_id)?;
        if capture.state != OutboxCaptureState::Ready {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        durable_fs::create_directory(destination)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, destination))?;
        let seal = preflight_seal(&journal, &capture)?;
        let capture_dir = capture_directory(path, observation_id)?;
        let validated = artifacts::validate_observed(
            admission,
            &capture_dir,
            &capture,
            Some(destination),
            seal.as_deref(),
            &mut artifacts::NoObservation,
        )?;
        journal.check_receipt(&capture, &validated)?;
        let manifest_path = destination.join("manifest.json");
        durable_fs::publish(&manifest_path, &validated.manifest_bytes)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, &manifest_path))?;
        Ok(OutboxReplay {
            capture: capture.identity,
            batches: validated.manifest.files.len() as u32,
            bytes: validated.bytes,
            directory_synced: durable_fs::sync_directory(destination)
                .map_err(|io| io_failure_at(locate_error!(storage()), &io, destination))?,
        })
    }

    pub fn reserve(&mut self, connection: &str, request: &CollectionRequest) -> Result<Reservation> {
        self.reserve_with_connection(connection, request, None, None)
    }

    /// A replay key belongs to the revision that owns it. Failure to record either rolls back both.
    pub(crate) fn reserve_local_bound(
        &mut self,
        connection: &str,
        request: &CollectionRequest,
        binding: Option<&completed_capture::CaptureBinding>,
        enroll: impl FnOnce(&rusqlite::Transaction<'_>, &CaptureIdentity) -> Result<()>,
    ) -> Result<Reservation> {
        if !request.collection().is_local_output() {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        self.reserve_enrolled(connection, request, ReservationLinks { control: None, binding }, enroll)
    }

    fn reserve_with_connection(
        &mut self,
        connection: &str,
        request: &CollectionRequest,
        control: Option<&connection_control::Registration>,
        binding: Option<&completed_capture::CaptureBinding>,
    ) -> Result<Reservation> {
        self.reserve_enrolled(connection, request, ReservationLinks { control, binding }, |_, _| Ok(()))
    }

    fn reserve_enrolled(
        &mut self,
        connection: &str,
        request: &CollectionRequest,
        links: ReservationLinks<'_>,
        enroll: impl FnOnce(&rusqlite::Transaction<'_>, &CaptureIdentity) -> Result<()>,
    ) -> Result<Reservation> {
        let ReservationLinks { control, binding } = links;
        if !self.lifecycle.allows_reservation(&self.authority, request.collection().is_local_output()) {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        request.validate()?;
        self.store.journal.with_conn(|conn| self.extensions.check_host_ready(conn, request))?;
        if connection.is_empty() || connection.len() > 256 || connection.chars().any(char::is_control) {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let binding = match binding {
            Some(binding)
                if request.selection.requires_authenticated_parent() && !request.collection().is_local_output() =>
            {
                let parents = saved_binding::prerequisites(&request.selection);
                for parent in &parents {
                    self.require_parent_owner(parent, &binding.id)?;
                }
                saved_binding::intersection(Some(binding.clone()), self.inherited_binding(parents)?)
            }
            binding => binding.cloned(),
        };
        if !self.lifecycle.is_recovered() || !self.journal.unfinished()?.is_empty() {
            self.recover()?;
        }
        self.extensions.verify_reservation_prerequisites(&mut self.store, request)?;
        let capture = reserve_capture(
            &mut self.store.journal,
            self.extensions.as_ref(),
            connection,
            request,
            &mut self.store.lifecycle,
            ReservationLinks { control, binding: binding.as_ref() },
            enroll,
        )?;
        let directory = self.directory(&capture.identity.observation_id)?;
        Ok(Reservation { entry: capture, directory })
    }
    pub(crate) fn begin_remote_epoch(
        &mut self,
        fence: &culprit_evidence::delivery::mutations::Fence,
        high_sequence: u64,
    ) -> Result<()> {
        let RevisionAuthority::Recovery { store_id } = &self.authority else {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        };
        if store_id != fence.store_id() {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        let epoch = i64::try_from(fence.epoch()).map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))?;
        let needs_journal_epoch = self.lifecycle.plan_remote_epoch(epoch)?;
        if !self.lifecycle.is_recovered() {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        if self.journal.debts()? > 0 {
            return Err(locate_error!(problem(OutboxProblem::SourceUnconfirmed)));
        }
        if !self.journal.unfinished()?.is_empty() {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        if needs_journal_epoch {
            self.journal.begin_remote_epoch(fence.epoch(), high_sequence)?;
        }
        self.lifecycle.enter_remote_epoch(epoch);
        Ok(())
    }
    pub(crate) fn begin_diagnostic_epoch(
        &mut self,
        fence: &culprit_evidence::delivery::mutations::Fence,
        high_sequence: u64,
    ) -> Result<()> {
        if !matches!(&self.authority,RevisionAuthority::Recovery {store_id} if *store_id==fence.store_id()) {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        if !self.lifecycle.is_recovered() || !self.journal.unfinished()?.is_empty() {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        let epoch = i64::try_from(fence.epoch()).map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))?;
        if self.lifecycle.plan_diagnostic_epoch(epoch)? {
            self.journal.begin_remote_epoch(fence.epoch(), high_sequence)?;
            self.lifecycle.enter_diagnostic_epoch(epoch);
        }
        Ok(())
    }
    fn check_inventory(&self) -> Result<()> {
        let known = self.journal.ids()?;
        let mut seen = 0;
        let directory = self.root.join("captures");
        for entry in fs::read_dir(&directory).map_err(|io| io_failure_at(locate_error!(storage()), &io, &directory))? {
            seen += 1;
            if seen > self.journal.limits.max_captures {
                return Err(locate_error!(problem(OutboxProblem::Integrity)));
            }
            let entry = entry.map_err(|io| io_failure(locate_error!(storage()), &io))?;
            if !entry.file_type().map_err(|io| io_failure_at(locate_error!(storage()), &io, entry.path()))?.is_dir()
                || !entry.file_name().to_str().is_some_and(|id| known.contains(id))
            {
                return Err(locate_error!(problem(OutboxProblem::Integrity)));
            }
        }
        Ok(())
    }
}

impl Files {
    fn prepare_capture_commit<'a>(
        &'a mut self,
        capture: &repository::Capture,
        validated: &artifacts::ValidatedCapture,
    ) -> Result<repository::PreparedCommit<'a>> {
        let extensions = self.extensions.as_ref();
        self.store.journal.prepare_capture_commit(capture, validated, |tx, current, extension_metadata_bytes| {
            extensions.on_capture_committed(tx.raw(), capture, validated, extension_metadata_bytes)?;
            repository::Journal::accept_file_feed(tx, &validated.manifest)?;
            connection_control::seal(
                tx,
                current,
                OutboxCaptureState::Ready,
                Some((&validated.manifest, &validated.manifest_sha, false)),
            )?;
            connection_control::complete_output(tx, validated)?;
            Ok(())
        })
    }
    fn commit_capture(&mut self, capture: &repository::Capture, validated: &artifacts::ValidatedCapture) -> Result<()> {
        self.prepare_capture_commit(capture, validated)?.commit()
    }
    pub(crate) fn finish(&mut self, reservation: Reservation) -> Result<()> {
        self.finish_with_connection(reservation, None)
    }
    fn refuse_publication(&mut self, entry: &repository::Capture) -> Result<()> {
        let capture = self.journal.capture(&entry.identity.observation_id)?;
        if capture.identity != entry.identity || capture.state != OutboxCaptureState::Capturing {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        self.fail_capture(&capture, OutboxCaptureState::Incomplete, None, capture.charged_bytes, None)
    }

    fn finish_with_connection(
        &mut self,
        reservation: Reservation,
        completion: Option<connection_control::Completion>,
    ) -> Result<()> {
        if let Some(completion) = completion {
            connection_control::complete_attempt(&self.journal, &reservation.entry, &completion)?;
        }
        let Reservation { entry, directory, .. } = reservation;
        let capture = self.journal.capture(&entry.identity.observation_id)?;
        if capture.identity != entry.identity || capture.state != OutboxCaptureState::Capturing {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        let recorded = attempts::read_manifest(&self.root, &self.journal, &capture);
        if !directory.exists()
            || recorded.as_ref().is_ok_and(|recorded| {
                recorded.as_ref().is_some_and(|recorded| recorded.manifest.status != CollectionStatus::Complete)
            })
        {
            // ObservationFiles::finish consumes the writer and durably publishes its terminal manifest.
            // A seal attests these bytes only; failure/native cancellation debt never becomes Ready/quiescent.
            let terminal = recorded.ok().flatten().filter(|recorded| recorded.manifest.finished_at.is_some());
            return self.fail_capture(
                &capture,
                OutboxCaptureState::Incomplete,
                None,
                capture.charge_artifacts(measure(&directory)?)?,
                terminal.as_ref().map(|recorded| {
                    (
                        &recorded.manifest,
                        recorded.sha256.as_str(),
                        connection_control::no_native_evidence(&directory, &recorded.manifest, capture.source_work),
                    )
                }),
            );
        }
        match artifacts::validate(self.capture_admission.as_ref(), &directory, &capture, None) {
            Ok(validated) => {
                self.extensions.verify_before_commit(&mut self.store, &validated)?;
                self.commit_capture(&capture, &validated)
            }
            Err(ValidationError::Admission(error)) => Err(error),
            Err(ValidationError::Artifact(error)) => {
                self.quarantine_capture(
                    &capture,
                    capture.charge_artifacts(measure(&directory)?)?,
                    crate::quarantine::code_rule(&error).as_ref(),
                )?;
                Err(error)
            }
        }
    }
}

fn measure(directory: &Path) -> Result<u64> {
    if !directory.exists() {
        return Ok(0);
    }
    let mut bytes = 0_u64;
    let mut count = 0;
    let names: std::collections::BTreeSet<String> = TelemetryStream::ALL
        .into_iter()
        .flat_map(|stream| [stream.file_name().to_owned(), format!("{}.part", stream.file_name())])
        .chain(["manifest.json".into(), ".manifest.json.new".into()])
        .collect();
    for entry in fs::read_dir(directory).map_err(|io| io_failure_at(locate_error!(storage()), &io, directory))? {
        count += 1;
        if count > TelemetryStream::ALL.len() * 2 + 2 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let entry = entry.map_err(|io| io_failure(locate_error!(storage()), &io))?;
        if !entry.file_type().map_err(|io| io_failure_at(locate_error!(storage()), &io, entry.path()))?.is_file()
            || !entry.file_name().to_str().is_some_and(|name| names.contains(name))
        {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        bytes = bytes
            .checked_add(
                entry.metadata().map_err(|io| io_failure_at(locate_error!(storage()), &io, entry.path()))?.len(),
            )
            .ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?;
    }
    Ok(bytes)
}
fn read_identity(root: &Path) -> Result<Identity> {
    use std::io::Read;
    let captures = root.join("captures");
    if !fs::symlink_metadata(&captures)
        .map_err(|io| io_failure_at(locate_error!(storage()), &io, &captures))?
        .file_type()
        .is_dir()
    {
        return Err(locate_error!(problem(OutboxProblem::Integrity)));
    }
    let mut bytes = Vec::new();
    let identity_path = root.join("identity.json");
    durable_fs::regular_file(&identity_path)
        .map_err(|io| io_failure_at(locate_error!(storage()), &io, &identity_path))?
        .take(4097)
        .read_to_end(&mut bytes)
        .map_err(|io| io_failure(locate_error!(storage()), &io))?;
    let identity: Identity =
        serde_json::from_slice(&bytes).map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))?;
    if bytes.len() > 4096 || !valid_id(&identity.id) {
        return Err(locate_error!(problem(OutboxProblem::Integrity)));
    }
    if identity.version != IDENTITY_VERSION {
        return Err(locate_error!(problem(OutboxProblem::UnsupportedFormat)));
    }
    if let RevisionAuthority::Recovery { store_id } = &identity.authority
        && (!culprit_evidence::delivery::contract::valid_digest(store_id)
            || identity.id != digest(store_id.as_bytes())[..32])
    {
        return Err(locate_error!(problem(OutboxProblem::Integrity)));
    }
    Ok(identity)
}
fn lock(path: &Path) -> Result<durable_fs::ExclusiveFile> {
    durable_fs::own_file(path).map_err(|error| match error {
        durable_fs::OwnershipError::InvalidFile => locate_error!(problem(OutboxProblem::Integrity)),
        durable_fs::OwnershipError::Contended => locate_error!(problem(OutboxProblem::Locked)),
        durable_fs::OwnershipError::Io(error) => io_failure_at(locate_error!(storage()), &error, path),
    })
}
fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
pub(crate) fn capture_directory(root: &Path, id: &str) -> Result<PathBuf> {
    if !valid_id(id) {
        return Err(locate_error!(problem(OutboxProblem::Integrity)));
    }
    Ok(root.join("captures").join(id))
}
fn validate_limits(limits: &OutboxLimits) -> Result<()> {
    if !limits.is_valid() {
        return Err(locate_error!(problem(OutboxProblem::InvalidLimits)));
    }
    Ok(())
}
pub(crate) fn problem(kind: OutboxProblem) -> Error {
    locate_error!(kind.error())
}
pub(crate) fn storage() -> Error {
    problem(OutboxProblem::Storage)
}

mod completed_managed_instance_resources;
pub use completed_managed_instance_resources::CompletedResourceSamples;

pub(crate) fn prepare_native_range(
    directory: &Path,
    manifest: &CollectionManifest,
    contract: culprit_evidence::delivery::contract::Contract,
    advances: Vec<culprit_evidence::delivery::evidence::StreamAdvance>,
) -> Result<culprit_collector::delivery::evidence::PreparedRange<NativeRange>> {
    culprit_collector::delivery::evidence::PreparedRange::from_validated::<BuiltinCaptureFiles>(
        directory, manifest, contract, advances,
    )
}
