//! One local owner, immutable capture artifacts and a transactional commit boundary.
mod archive;
mod completed_blocking;
pub use completed_blocking::{CompletedActivity, CompletedBlocking};
mod completed_diagnostics;
pub use completed_diagnostics::CompletedDiagnostics;
mod completed_capture;
mod completed_qualification;
pub use completed_capture::{
    CaptureLookup, CaptureReadAuthority, CaptureRoute, CompletedCaptureBudget, CompletedCaptureLookup,
    ScopedCaptureLookup,
};
pub use completed_qualification::CompletedQualificationOriginal;
mod completed_query_history;
pub use completed_query_history::{CompletedQueryHistory, QueryHistoryReadKind};
mod completed_snapshot;
pub use completed_snapshot::CompletedSnapshot;
mod completed_synthesis;
pub use completed_synthesis::SynthesisCapture;
mod artifacts;
mod attempts;
mod automatic_synthesis;
mod connection_control;
mod metadata;
mod synthesized_output;
pub use metadata::InspectedCaptureManifest;
mod eviction;
mod file_feeds;
mod investigations;
mod journal;
mod page_selection;
mod qualifications;
#[cfg(test)]
pub(crate) use culprit_core::telemetry::diagnostic_custody::eligible_source as diagnostic_source_eligible;
pub use investigations::{
    DiagnosticCheckpointPage, DiagnosticInput, DiagnosticInputRow, DiagnosticInputState, DiagnosticUpdate,
};
pub(crate) use investigations::{eligible_manifest as diagnostic_manifest_eligible, source_read_retains_rows};
pub use qualifications::{
    IssuedQualification, NativeQualificationDecision, NativeQualificationEvidence, NativeQualificationOutcome,
    NativeQualificationRequest, NativeQualificationSource, QualificationBindingsRead,
};
mod runtime;
pub use runtime::{CaptureLease, CapturePublication, Outbox, OutboxDelivery};
pub(crate) mod saved_binding;
pub use saved_binding::is_capture_binding_mismatch;

/// Bounded startup details and current rule totals for the whole Outbox.
#[derive(Default)]
pub(crate) struct OutboxQuarantines {
    pub entries: Vec<RecoveredQuarantine>,
    pub quarantine_rules: QuarantineCounts,
    pub omitted: u32,
}

#[cfg(test)]
mod tests;

use crate::capture::CaptureAdmission;
use crate::durable_fs;
use crate::failure::{io_failure, io_failure_at, journal_failure};
use culprit_core::telemetry::*;
use culprit_model::locate_error;
use culprit_model::{Error, ErrorCode, Result};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

const IDENTITY_VERSION: u32 = 6;
use crate::collection_files::MAX_MANIFEST_BYTES as MANIFEST_LIMIT;
use artifacts::ValidationError;
// A request is retained verbatim both in the journal and in its bounded capture manifest.
const MAX_REQUEST_BYTES: usize = MANIFEST_LIMIT;
const CAPTURE_ALLOWANCE: u64 = 256 * 1024;
const CAPTURE_ACCOUNTING: u64 = 4096;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    version: u32,
    id: String,
    authority: RevisionAuthority,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum RevisionAuthority {
    Local,
    Recovery { store_id: String },
}

struct Files {
    capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
    root: PathBuf,
    journal: journal::Journal,
    // Declared before the lock so live approvals are fenced before another process can own this directory.
    qualification_leases: qualifications::QualificationLeases,
    _owner: durable_fs::ExclusiveFile,
    epoch: Option<i64>,
    native_epoch_enabled: bool,
    recovered: bool,
    synthesis_registered: bool,
    native_reservation_started: bool,
    authority: RevisionAuthority,
}

/// A single journal-owned roster generation; only that owner can certify local absence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OriginalHistoryWitness {
    complete: bool,
    generation: i64,
}
impl OriginalHistoryWitness {
    pub(crate) fn is_complete(&self) -> bool {
        self.complete
    }
}

struct Reservation {
    entry: journal::Capture,
    directory: PathBuf,
}

fn reserve_capture(
    journal: &mut journal::Journal,
    connection: &str,
    request: &CollectionRequest,
    owner_epoch: &mut Option<i64>,
    control: Option<&connection_control::Registration>,
    binding: Option<&completed_capture::CaptureBinding>,
) -> Result<journal::Capture> {
    let limits = journal.limits.clone();
    let outbox_id = journal.id.clone();
    let (tx, space) = journal.prepare_reservation(request)?;
    automatic_synthesis::reserve_allowance(&tx, request, space.count, space.used, space.charge, &limits)?;
    connection_control::reserve_allowance(&tx, request, control, space.count, space.used, space.charge, &limits)?;
    let (capture, epoch) =
        journal::Journal::allocate(&tx, &outbox_id, connection, request, *owner_epoch, space, binding)?;
    let identity = &capture.identity;
    if let Some(control) = control {
        journal::Journal::set_connection_enrollment(
            &tx,
            &identity.observation_id,
            &connection_control::enrolled(control)?,
        )?;
        connection_control::pin(&tx, &identity.observation_id)?;
    }
    connection_control::allocated_output(&tx, request, identity)?;
    investigations::journal::pin_focus(
        &tx,
        &identity.observation_id,
        saved_binding::prerequisites(&request.selection),
    )?;
    tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    *owner_epoch = Some(epoch);
    Ok(capture)
}

fn preflight_seal(journal: &journal::Journal, capture: &journal::Capture) -> Result<Option<String>> {
    if capture.binding.is_none() {
        return Ok(None);
    }
    let seal = journal
        .manifest_seal(&capture.identity.observation_id)?
        .ok_or_else(|| locate_error!(problem(OutboxProblem::Integrity)))?;
    Ok(Some(seal))
}

impl Files {
    pub fn create(
        capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
        path: &Path,
        limits: OutboxLimits,
    ) -> Result<Self> {
        Self::create_with_identity(
            capture_admission,
            path,
            limits,
            Identity { version: IDENTITY_VERSION, id: durable_fs::random_id()?, authority: RevisionAuthority::Local },
        )
    }
    fn create_remote(
        capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
        path: &Path,
        limits: OutboxLimits,
        store_id: &str,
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
        )
    }
    fn create_with_identity(
        capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
        path: &Path,
        limits: OutboxLimits,
        identity: Identity,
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
        let journal =
            journal::Journal::create(&path.join(crate::journal_open::CAPTURE_JOURNAL_FILENAME), &identity.id, limits)?;
        if matches!(&identity.authority, RevisionAuthority::Local) {
            journal
                .conn
                .execute("UPDATE metadata SET original_history_complete=1", [])
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        }
        let identity_path = path.join("identity.json");
        durable_fs::publish(
            &identity_path,
            &durable_fs::json_bytes(&identity, 4096).map_err(|_| locate_error!(storage()))?,
        )
        .map_err(|io| io_failure_at(locate_error!(storage()), &io, &identity_path))?;
        Ok(Self {
            capture_admission,
            root: path.into(),
            journal,
            qualification_leases: Default::default(),
            _owner: owner,
            epoch: None,
            native_epoch_enabled: false,
            recovered: false,
            synthesis_registered: false,
            native_reservation_started: false,
            authority: identity.authority,
        })
    }
    pub fn open(
        capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
        path: &Path,
    ) -> Result<Self> {
        let owner = lock(&path.join("owner.lock"))?;
        let identity = read_identity(path)?;
        let journal =
            journal::Journal::open(&path.join(crate::journal_open::CAPTURE_JOURNAL_FILENAME), &identity.id, true)?;
        Ok(Self {
            capture_admission,
            root: path.into(),
            journal,
            qualification_leases: Default::default(),
            _owner: owner,
            epoch: None,
            native_epoch_enabled: false,
            recovered: false,
            synthesis_registered: false,
            native_reservation_started: false,
            authority: identity.authority,
        })
    }
    pub fn inspect(path: &Path, limit: u32, cursor: Option<&str>) -> Result<OutboxStatus> {
        let identity = read_identity(path)?;
        journal::Journal::open(&path.join(crate::journal_open::CAPTURE_JOURNAL_FILENAME), &identity.id, false)?
            .status(limit, cursor)
    }
    pub fn status(&self, limit: u32, cursor: Option<&str>) -> Result<OutboxStatus> {
        self.journal.status(limit, cursor)
    }

    pub fn recover(&mut self) -> Result<OutboxRecovery> {
        self.recovered = false;
        self.check_inventory()?;
        self.resume_eviction()?;
        self.resume_discard()?;
        let mut report = OutboxRecovery::default();
        for capture in self.journal.unfinished()? {
            let directory = self.directory(&capture.identity.observation_id);
            if capture.source_work == SourceWorkState::Quiescent && directory.join("manifest.json").is_file() {
                match artifacts::validate(self.capture_admission.as_ref(), &directory, &capture, None) {
                    Ok(validated) => {
                        self.prepare_capture_commit(&capture, &validated)?
                            .commit()
                            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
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
            let terminal = if connection_control::is_observed(&self.journal.conn, &capture.identity.observation_id)? {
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
        self.recovered = true;
        Ok(report)
    }
    pub fn acknowledge_source_quiescence(&mut self, observation_id: &str) -> Result<()> {
        self.journal.acknowledge(observation_id)
    }
    pub fn verify(&mut self, observation_id: &str) -> Result<CollectionManifest> {
        self.validated(observation_id).map(|validated| validated.manifest)
    }
    fn validated(&mut self, observation_id: &str) -> Result<artifacts::ValidatedCapture> {
        self.validated_observed(observation_id, &mut artifacts::NoObservation)
    }
    fn validated_observed(
        &mut self,
        observation_id: &str,
        observer: &mut dyn artifacts::VerificationObserver,
    ) -> Result<artifacts::ValidatedCapture> {
        let capture = self.journal.capture(observation_id)?;
        self.validated_capture_observed(&capture, None, observer)
    }

    fn validated_capture_observed(
        &mut self,
        capture: &journal::Capture,
        authenticated: Option<artifacts::AuthenticatedManifest>,
        observer: &mut dyn artifacts::VerificationObserver,
    ) -> Result<artifacts::ValidatedCapture> {
        if capture.state != OutboxCaptureState::Ready {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let directory = self.directory(&capture.identity.observation_id);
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
    pub fn prepare_delivery(
        &mut self,
        observation_id: &str,
        contract: culprit_evidence::delivery::contract::Contract,
        advances: Vec<culprit_evidence::delivery::evidence::StreamAdvance>,
    ) -> Result<crate::delivery::evidence::PreparedRange<NativeRange>> {
        let validated = self.validated(observation_id)?;
        let prepared = crate::outbox::prepare_native_range(
            &self.directory(observation_id),
            &validated.manifest,
            contract,
            advances,
        )?;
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
            journal::Journal::open(&path.join(crate::journal_open::CAPTURE_JOURNAL_FILENAME), &identity.id, false)?;
        let capture = journal.capture(observation_id)?;
        if capture.state != OutboxCaptureState::Ready {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        durable_fs::create_directory(destination)
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, destination))?;
        let seal = preflight_seal(&journal, &capture)?;
        let validated = artifacts::validate_observed(
            admission,
            &path.join("captures").join(observation_id),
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
    fn reserve_with_connection(
        &mut self,
        connection: &str,
        request: &CollectionRequest,
        control: Option<&connection_control::Registration>,
        binding: Option<&completed_capture::CaptureBinding>,
    ) -> Result<Reservation> {
        if matches!(self.authority, RevisionAuthority::Recovery { .. })
            && (self.epoch.is_none() || !request.collection().is_local_output() && !self.native_epoch_enabled)
        {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        request.validate()?;
        self.synthesis_host_ready(request)?;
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
        if !self.recovered || !self.journal.unfinished()?.is_empty() {
            self.recover()?;
        }
        if let CollectionSelection::SourceRead { focus, execution } = &request.selection {
            self.verify_source_read_parent(focus, execution)?;
        } else if !self.authenticate_page_selection(&request.selection)?
            && let Some(focus) = request.focus()
        {
            self.verify_focus_parent(focus)?;
        }
        let capture =
            reserve_capture(&mut self.journal, connection, request, &mut self.epoch, control, binding.as_ref())?;
        if !request.collection().is_local_output() {
            self.native_reservation_started = true;
        }
        let directory = self.directory(&capture.identity.observation_id);
        Ok(Reservation { entry: capture, directory })
    }
    fn directory(&self, id: &str) -> PathBuf {
        self.root.join("captures").join(id)
    }
    fn begin_remote_epoch(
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
        if self.native_epoch_enabled || self.epoch.is_some_and(|current| current != epoch) {
            return Err(locate_error!(DeliveryProblem::Fenced.error()));
        }
        if !self.recovered {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        if self.journal.debts()? > 0 {
            return Err(locate_error!(problem(OutboxProblem::SourceUnconfirmed)));
        }
        if !self.journal.unfinished()?.is_empty() {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        if self.epoch.is_none() {
            self.journal.begin_remote_epoch(fence.epoch(), high_sequence)?;
            self.epoch = Some(epoch);
        }
        self.native_epoch_enabled = true;
        Ok(())
    }
    fn begin_diagnostic_epoch(
        &mut self,
        fence: &culprit_evidence::delivery::mutations::Fence,
        high_sequence: u64,
    ) -> Result<()> {
        if !matches!(&self.authority,RevisionAuthority::Recovery {store_id} if *store_id==fence.store_id()) {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        if !self.recovered || !self.journal.unfinished()?.is_empty() {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        let epoch = i64::try_from(fence.epoch()).map_err(|_| locate_error!(problem(OutboxProblem::Integrity)))?;
        if let Some(current) = self.epoch {
            return if current == epoch { Ok(()) } else { Err(locate_error!(DeliveryProblem::Fenced.error())) };
        }
        self.journal.begin_remote_epoch(fence.epoch(), high_sequence)?;
        self.epoch = Some(epoch);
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
    fn quarantine_capture(
        &mut self,
        capture: &journal::Capture,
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

    fn fail_capture(
        &mut self,
        capture: &journal::Capture,
        state: OutboxCaptureState,
        reason: Option<OutboxProblem>,
        bytes: u64,
        terminal_manifest: Option<(&CollectionManifest, &str, bool)>,
    ) -> Result<()> {
        self.record_terminal(capture, state, reason, bytes, terminal_manifest, None)
    }

    fn record_terminal(
        &mut self,
        capture: &journal::Capture,
        state: OutboxCaptureState,
        reason: Option<OutboxProblem>,
        bytes: u64,
        terminal_manifest: Option<(&CollectionManifest, &str, bool)>,
        rule: Option<&culprit_model::error::NamedRule>,
    ) -> Result<()> {
        let tx = self.journal.prepare_terminal(
            capture,
            state,
            reason,
            bytes,
            terminal_manifest.map(|(_, sha, _)| sha),
            rule,
        )?;
        connection_control::seal(&tx, capture, state, terminal_manifest)?;
        if matches!(
            state,
            OutboxCaptureState::Incomplete | OutboxCaptureState::Interrupted | OutboxCaptureState::Quarantined
        ) {
            journal::Journal::release_terminal_focus(&tx, &capture.identity.observation_id)?;
            file_feeds::abandon(&tx, &capture.identity.observation_id)?;
        }
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }

    fn prepare_capture_commit<'a>(
        &'a mut self,
        capture: &journal::Capture,
        validated: &artifacts::ValidatedCapture,
    ) -> Result<rusqlite::Transaction<'a>> {
        let max_bytes = self.journal.limits.max_bytes;
        let (tx, current) = self.journal.prepare_commit(capture, validated)?;
        investigations::journal::prepare_commit(&tx, capture, validated)?;
        synthesized_output::complete_output(&tx, validated)?;
        file_feeds::accept(&tx, &validated.manifest)?;
        connection_control::seal(
            &tx,
            &current,
            OutboxCaptureState::Ready,
            Some((&validated.manifest, &validated.manifest_sha, false)),
        )?;
        connection_control::complete_output(&tx, validated)?;
        automatic_synthesis::committed(&tx, capture, validated)?;
        journal::Journal::check_commit_capacity(&tx, max_bytes)?;
        Ok(tx)
    }
    fn finish(&mut self, reservation: Reservation) -> Result<()> {
        self.finish_with_connection(reservation, None)
    }
    fn refuse_publication(&mut self, entry: &journal::Capture) -> Result<()> {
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
            connection_control::complete_attempt(&self.journal.conn, &reservation.entry, &completion)?;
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
                if validated
                    .manifest
                    .description
                    .as_ref()
                    .is_some_and(|source| source.observation.is_source_read_result())
                    && let Some(intent) = validated.manifest.investigation_intent()?
                {
                    // Authenticate both exact originals before the queue/pin/Ready transaction becomes visible.
                    self.verify_investigation_intent(&intent)?;
                }
                self.prepare_capture_commit(&capture, &validated)?
                    .commit()
                    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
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
fn validate_limits(limits: &OutboxLimits) -> Result<()> {
    if !limits.is_valid() {
        return Err(locate_error!(problem(OutboxProblem::InvalidLimits)));
    }
    Ok(())
}
fn problem(kind: OutboxProblem) -> Error {
    let message = match kind {
        OutboxProblem::Locked => culprit_model::t!("outbox.locked"),
        OutboxProblem::Capacity => culprit_model::t!("outbox.capacity"),
        OutboxProblem::RecoveryRequired => culprit_model::t!("outbox.recovery_required"),
        OutboxProblem::SourceUnconfirmed => culprit_model::t!("outbox.source_unconfirmed"),
        OutboxProblem::Integrity => culprit_model::t!("outbox.integrity"),
        OutboxProblem::UnsupportedFormat => culprit_model::t!("outbox.unsupported_format"),
        OutboxProblem::MissingCapture => culprit_model::t!("outbox.missing_capture"),
        OutboxProblem::Storage => culprit_model::t!("outbox.storage"),
        OutboxProblem::InvalidLimits => culprit_model::t!("outbox.invalid_limits"),
    };
    locate_error!(Error::new(ErrorCode::QueryFailed, message)).with_detail(culprit_model::ErrorDetail::Outbox(kind))
}
fn storage() -> Error {
    problem(OutboxProblem::Storage)
}

mod completed_managed_instance_resources;
pub use completed_managed_instance_resources::{CompletedManagedInstanceResources, CompletedResourceSamples};

pub(crate) fn prepare_native_range(
    directory: &Path,
    manifest: &CollectionManifest,
    contract: culprit_evidence::delivery::contract::Contract,
    advances: Vec<culprit_evidence::delivery::evidence::StreamAdvance>,
) -> Result<crate::delivery::evidence::PreparedRange<NativeRange>> {
    crate::delivery::evidence::PreparedRange::from_validated::<BuiltinCaptureFiles>(
        directory, manifest, contract, advances,
    )
}
