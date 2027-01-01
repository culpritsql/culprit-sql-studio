//! One local owner, immutable capture artifacts and a transactional commit boundary.

use culprit_collector::service::name_text;
use culprit_model::{
    CaptureIdentity,
    error_detail::{DeliveryProblem, OutboxProblem},
    plan::digest,
};
use culprit_protocol::{
    CapturedRange, CollectionStatus, OutboxCaptureState, OutboxLimits, OutboxRecovery, OutboxReplay,
    QuarantinedCapture, SourceWorkState, TelemetryStream,
};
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
mod domain;
mod eviction;
mod file_feeds;
#[cfg(test)]
use culprit_collector_host::outbox::CAPTURE_ACCOUNTING;
use culprit_collector_host::outbox::room::{Entrant, Kept, QueueRoom, Space};
pub(crate) use culprit_collector_host::outbox::{
    CAPTURE_ALLOWANCE, MAX_REQUEST_BYTES, OriginalHistoryWitness, OutboxQuarantines, RevisionAuthority, StoreLifecycle,
    problem, records, storage, valid_id, validate_limits,
};
pub(crate) mod repository;
pub use culprit_collector_host::outbox::repository::UnsettledCapture;
#[cfg(test)]
pub(crate) use culprit_core::telemetry::diagnostic_custody::eligible_source as diagnostic_source_eligible;
pub(crate) use diagnostic_types::{ChosenInput, PassedOver, SampleOf, SelectedInput, UnusableAnswer};
pub use diagnostic_types::{
    DiagnosticCheckpointPage, DiagnosticInput, DiagnosticInputRow, DiagnosticInputState, DiagnosticUpdate,
};
pub use qualification_types::{
    IssuedQualification, NativeQualificationDecision, NativeQualificationEvidence, NativeQualificationOutcome,
    NativeQualificationRequest, NativeQualificationSource, QualificationBindingsRead,
};
mod lost_polls;
mod refused_in_a_row;
mod returning;
mod room;
mod runtime;
#[cfg(feature = "analytical-delivery")]
pub(crate) use runtime::OutboxBeside;
pub use runtime::{CaptureLease, CapturePublication, Outbox, OutboxDelivery};
pub(crate) use runtime::{RefusedDiagnoses, RefusedSamples};
mod service_records;
pub use culprit_collector::{
    failing::sentence as failed_work_sentence,
    health::{pool_rest_sentences, unread_sentences},
    quarantine::is_only_copy,
};
pub use service_records::ServiceRecords;
#[cfg(test)]
pub(crate) use service_records::pass;
mod unusable;
pub(crate) use unusable::EvidenceRead;
pub(crate) mod saved_binding;
pub use culprit_collector::capture_binding::is_capture_binding_mismatch;

#[cfg(test)]
pub(crate) mod tests;

fn status(journal: &repository::Journal, limit: u32, cursor: Option<&str>) -> Result<OutboxStatus> {
    let (failed_work, seen) = (service_records::failed_work(journal)?, service_records::seen_reads(journal)?);
    Ok(domain::status(journal.status(limit, cursor)?, failed_work, seen))
}

use crate::collector::capture::CaptureAdmission;
use crate::collector::durable_fs;
use crate::collector::failure::{io_failure, io_failure_at};
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_model::locate_error;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

const IDENTITY_VERSION: u32 = 6;
use crate::collector::collection_files::MAX_MANIFEST_BYTES as MANIFEST_LIMIT;
use artifacts::ValidationError;
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    version: u32,
    id: String,
    authority: RevisionAuthority,
}
/// A diagnosis that nobody can make any more, or an incident that had to go while the server was being asked about it. The
/// operator hasn't heard of it yet.
pub(crate) struct LostDiagnosis {
    pub(crate) connection: String,
    pub(crate) target: culprit_protocol::CollectionTarget,
    pub(crate) refusal: culprit_protocol::DiagnosisRefusal,
    /// Nothing of a whole poll was used, so no incident of its database went on.
    pub(crate) is_poll: bool,
}

/// Nobody has this capture any more, or its copy here is an operator's.
pub(crate) fn is_missing(error: &culprit_model::Error) -> bool {
    error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::MissingCapture))
}

pub(crate) struct CaptureStore {
    pub(crate) capture_admission: Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>,
    pub(crate) root: PathBuf,
    pub(crate) journal: repository::Journal,
    pub(crate) lifecycle: StoreLifecycle,
    pub(crate) authority: RevisionAuthority,
    recovery_quarantines: Option<OutboxQuarantines>,
    /// Those that a recovery didn't report, until the operator hears of them.
    quarantined: tokio::sync::watch::Sender<Vec<QuarantinedCapture>>,
    pub(crate) lost_diagnoses: Vec<LostDiagnosis>,
    pub(crate) kept: Kept,
    pub(crate) refused_in_a_row: refused_in_a_row::RefusedInARow,
    /// What a test lets go wrong when an incident changes.
    #[cfg(test)]
    pub(crate) planted: Option<crate::collector::diagnostics::Plant>,
    /// Only the questions of these incidents can be queued. Every other one breaks a rule.
    #[cfg(test)]
    pub(crate) questions_only_of: Option<std::collections::BTreeSet<String>>,
    /// No answer fits the record that its question was about.
    #[cfg(test)]
    pub(crate) refuses_answers: bool,
}

pub(crate) struct Files {
    pub(crate) store: CaptureStore,
    // Declared before the lock so live approvals are fenced before another process can own this directory.
    pub(crate) extensions: Box<dyn extensions::OutboxExtensions>,
    _owner: durable_fs::FileLock,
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

pub(crate) fn queue_room(conn: &repository::JournalRead<'_>, limits: &OutboxLimits, kept: Kept) -> Result<QueueRoom> {
    QueueRoom::read(conn, limits, DIAGNOSTIC_CONTROLLER_VERSION, kept)
}

fn reserve_capture(
    journal: &mut repository::Journal,
    kept: Kept,
    connection: &str,
    request: &CollectionRequest,
    lifecycle: &mut StoreLifecycle,
    links: ReservationLinks<'_>,
    enroll: impl FnOnce(&repository::CaptureTx<'_>, &CaptureIdentity) -> Result<()>,
) -> Result<repository::Capture> {
    let ReservationLinks { control, binding } = links;
    let (capture, epoch) = journal.commit_reservation(
        connection,
        request,
        lifecycle.epoch(),
        binding,
        |journal, space, limits| {
            connection_control::check_request(journal, request)?;
            let collection = request.collection();
            let entrant = match control {
                Some(_) => Entrant::collected(collection),
                None => Entrant::local(collection),
            };
            queue_room(journal, limits, kept)?.admit(entrant, Space::capture(space.charge))
        },
        |tx, identity| {
            if let Some(control) = control {
                connection_control::enroll(tx, &identity.observation_id, control)?;
            }
            connection_control::allocated_output(tx, request, identity)?;
            repository::pin_focus(tx, &identity.observation_id, saved_binding::prerequisites(request))?;
            enroll(tx, identity)
        },
    )?;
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
        let journal = repository::Journal::create(
            &path.join(crate::collector::journal_open::CAPTURE_JOURNAL_FILENAME),
            &identity.id,
            limits,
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
                recovery_quarantines: None,
                quarantined: Default::default(),
                lost_diagnoses: vec![],
                kept: Kept::default(),
                refused_in_a_row: Default::default(),
                #[cfg(test)]
                planted: None,
                #[cfg(test)]
                questions_only_of: None,
                #[cfg(test)]
                refuses_answers: false,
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
        let mut journal = repository::Journal::open(
            &path.join(crate::collector::journal_open::CAPTURE_JOURNAL_FILENAME),
            &identity.id,
            true,
        )?;
        journal.with_tx(records::connection_control::release_results)?;
        Ok(Self {
            store: CaptureStore {
                capture_admission,
                root: path.into(),
                journal,
                lifecycle: StoreLifecycle::initial(),
                authority: identity.authority,
                recovery_quarantines: None,
                quarantined: Default::default(),
                lost_diagnoses: vec![],
                kept: Kept::default(),
                refused_in_a_row: Default::default(),
                #[cfg(test)]
                planted: None,
                #[cfg(test)]
                questions_only_of: None,
                #[cfg(test)]
                refuses_answers: false,
            },
            extensions,
            _owner: owner,
        })
    }
    pub(crate) fn inspect_with_metadata(path: &Path, limit: u32, cursor: Option<&str>) -> Result<OutboxStatus> {
        let identity = read_identity(path)?;
        let file = path.join(crate::collector::journal_open::CAPTURE_JOURNAL_FILENAME);
        status(&repository::Journal::open(&file, &identity.id, false)?, limit, cursor)
    }
    pub fn status(&self, limit: u32, cursor: Option<&str>) -> Result<OutboxStatus> {
        status(&self.journal, limit, cursor)
    }

    pub fn recover(&mut self) -> Result<OutboxRecovery> {
        self.lifecycle.begin_recovery();
        self.check_inventory()?;
        self.resume_eviction()?;
        self.resume_discard()?;
        // A prerequisite can itself be quarantined while checking a sealed result.
        // Observe actual transitions, including those outside the unfinished list.
        self.recovery_quarantines = Some(OutboxQuarantines::default());
        let recovered = self.recover_unfinished();
        let quarantines = self.recovery_quarantines.take().unwrap_or_default();
        let mut report = recovered?;
        report.quarantined = quarantines.entries.len() as u32 + quarantines.omitted;
        report.quarantine_details = quarantines.entries;
        report.quarantine_rules = quarantines.quarantine_rules;
        report.omitted_quarantine_details = quarantines.omitted;
        report.source_debts = self.journal.debts()?;
        self.lifecycle.finish_recovery();
        Ok(report)
    }

    fn recover_unfinished(&mut self) -> Result<OutboxRecovery> {
        let mut report = OutboxRecovery::default();
        for capture in self.journal.unfinished()? {
            let directory = self.directory(&capture.identity.observation_id)?;
            if capture.source_work == SourceWorkState::Quiescent && present(&directory.join("manifest.json"))? {
                match self.commit_candidate(&capture, &directory) {
                    Ok(candidate) => {
                        self.prepare_capture_commit(&candidate)?.commit()?;
                        report.committed += 1;
                        continue;
                    }
                    Err(ValidationError::Unavailable(error)) => return Err(error),
                    Err(ValidationError::Artifact(_) | ValidationError::File(_))
                        if attempts::read_manifest(&self.root, &self.journal, &capture).is_ok_and(|recorded| {
                            recorded.is_some_and(|original| original.manifest.status != CollectionStatus::Complete)
                        }) => {}
                    Err(ValidationError::Artifact(error) | ValidationError::File(error)) => {
                        let rule = crate::collector::quarantine::code_rule(&error);
                        self.quarantine_capture(
                            &capture,
                            capture.charge_artifacts(measure(&directory)?)?,
                            rule.as_ref(),
                        )?;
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
                terminal
                    .as_ref()
                    .map(|recorded| connection_control::Original::failed(&directory, recorded, capture.source_work)),
            )?;
            report.interrupted += 1;
        }
        Ok(report)
    }
    pub fn unsettled(&self) -> Result<Vec<UnsettledCapture>> {
        self.journal.unsettled()
    }
    /// Whoever asked for this read has written down its result by now, or never will.
    pub fn settle_source(&mut self, observation_id: &str) -> Result<()> {
        self.journal.acknowledge(observation_id)?;
        self.journal.with_tx(|tx| records::connection_control::release_result(tx, observation_id))
    }
    /// A provider returned something for this capture that belongs to another request or question. The capture stays for
    /// an operator, nobody analyzes or archives it, and its read counts as unconfirmed until its source is settled.
    /// False if this isn't a capture of this connection, which then stays as it is.
    pub(crate) fn distrust(
        &mut self,
        connection: &str,
        identity: &CaptureIdentity,
        rule: Option<&culprit_model::error::NamedRule>,
    ) -> Result<bool> {
        let id = &identity.observation_id;
        let capture = match self.journal.capture(id) {
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {
                return Ok(false);
            }
            capture => capture?,
        };
        let is_over = matches!(
            capture.state,
            OutboxCaptureState::Ready | OutboxCaptureState::Incomplete | OutboxCaptureState::Interrupted
        );
        if capture.identity != *identity || capture.connection != connection || !is_over {
            return Ok(false);
        }
        self.store.journal.commit_terminal(
            &capture,
            OutboxCaptureState::Quarantined,
            Some(OutboxProblem::Integrity),
            capture.charged_bytes,
            None,
            rule,
            |tx| {
                connection_control::seal(tx, &capture, OutboxCaptureState::Quarantined, None)?;
                records::diagnostics::discard(tx, id)?;
                records::connection_control::distrust(tx, id)
            },
        )?;
        self.report_quarantined(&capture, rule);
        Ok(true)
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
        let id = &capture.identity.observation_id;
        artifacts::check_result(capture)?;
        let directory = self.directory(id)?;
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
            Err(ValidationError::Unavailable(error)) => Err(error),
            Err(ValidationError::Artifact(error) | ValidationError::File(error)) if observer.caller_refused(&error) => {
                Err(error)
            }
            Err(failure) => {
                let error = match failure {
                    ValidationError::Artifact(error) => artifacts::damaged(error, id, None),
                    named => named.into(),
                };
                let rule = crate::collector::quarantine::code_rule(&error);
                self.quarantine_capture(capture, capture.charged_bytes, rule.as_ref())?;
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
        )?;
        self.report_quarantined(capture, rule);
        Ok(())
    }
    /// Whatever sets a capture aside says so here, so that the operator hears of each one once: from the recovery that
    /// found it, or from the running collector.
    fn report_quarantined(&mut self, capture: &repository::Capture, rule: Option<&culprit_model::error::NamedRule>) {
        let quarantined = QuarantinedCapture {
            observation_id: capture.identity.observation_id.clone(),
            connection: capture.connection.clone(),
            rule: rule.cloned(),
        };
        let Some(report) = &mut self.recovery_quarantines else {
            self.quarantined.send_modify(|captures| captures.push(quarantined));
            return;
        };
        crate::collector::quarantine::count_rule(&mut report.quarantine_rules, rule.cloned());
        if report.entries.len() < crate::collector::quarantine::MAX_REPORTED_ENTRIES {
            report.entries.push(quarantined);
        } else {
            report.omitted += 1;
        }
    }

    fn fail_capture(
        &mut self,
        capture: &repository::Capture,
        state: OutboxCaptureState,
        reason: Option<OutboxProblem>,
        bytes: u64,
        terminal_manifest: Option<connection_control::Original<'_>>,
    ) -> Result<()> {
        self.record_terminal(capture, state, reason, bytes, terminal_manifest, None)
    }

    fn record_terminal(
        &mut self,
        capture: &repository::Capture,
        state: OutboxCaptureState,
        reason: Option<OutboxProblem>,
        bytes: u64,
        terminal_manifest: Option<connection_control::Original<'_>>,
        rule: Option<&culprit_model::error::NamedRule>,
    ) -> Result<()> {
        self.journal.commit_terminal(
            capture,
            state,
            reason,
            bytes,
            terminal_manifest.map(|original| original.sha256),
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
        let prepared =
            crate::collector::outbox::prepare_native_range(&directory, &validated.manifest, contract, advances)?;
        if prepared.manifest().capture_manifest_sha256 != validated.manifest_sha {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        match self.partial_capture(&validated.manifest)? {
            Some(partial) => prepared.with_partial(partial),
            None => Ok(prepared),
        }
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
        let journal = repository::Journal::open(
            &path.join(crate::collector::journal_open::CAPTURE_JOURNAL_FILENAME),
            &identity.id,
            false,
        )?;
        let capture = journal.capture(observation_id)?;
        artifacts::check_result(&capture)?;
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

    /// Without a saved connection nobody could settle a lost read, so only tests may leave it out.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn reserve(&mut self, connection: &str, request: &CollectionRequest) -> Result<Reservation> {
        self.reserve_with_connection(connection, request, None, None)
    }

    /// A replay key belongs to the revision that owns it. Failure to record either rolls back both.
    pub(crate) fn reserve_local_bound(
        &mut self,
        connection: &str,
        request: &CollectionRequest,
        binding: Option<&completed_capture::CaptureBinding>,
        enroll: impl FnOnce(&repository::CaptureTx<'_>, &CaptureIdentity) -> Result<()>,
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
        enroll: impl FnOnce(&repository::CaptureTx<'_>, &CaptureIdentity) -> Result<()>,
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
                self.require_recorded_by(request, &binding.id)?;
                let parents = saved_binding::prerequisites(request);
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
            self.store.kept,
            connection,
            request,
            &mut self.store.lifecycle,
            ReservationLinks { control, binding: binding.as_ref() },
            enroll,
        )?;
        let directory = self.directory(&capture.identity.observation_id)?;
        Ok(Reservation { entry: capture, directory })
    }
    pub(crate) fn room(&self) -> Result<QueueRoom> {
        let contents = self.journal.contents(DIAGNOSTIC_CONTROLLER_VERSION)?;
        Ok(QueueRoom::of(contents, self.journal.limits(), self.store.kept))
    }
    /// What may leave now, oldest first. The originals of open incidents, and what later analyses would read beside
    /// their own capture, only leave when the queue needs their room.
    pub(crate) fn next_eviction(&mut self, limit: u32) -> Result<Vec<culprit_protocol::ArchivedCapture>> {
        let room = self.room()?;
        if !room.is_ample() {
            self.journal.with_tx(|tx| {
                records::diagnostics::release_open_incidents(tx)?;
                records::heads::make_room(tx, &room, limit)
            })?;
        }
        self.journal.next_eviction(limit)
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
    /// Comes before anything is changed, and its message says so.
    fn check_inventory(&self) -> Result<()> {
        let known = self.journal.ids()?;
        let directory = self.root.join("captures");
        for entry in fs::read_dir(&directory).map_err(|io| io_failure_at(locate_error!(storage()), &io, &directory))? {
            let entry = entry.map_err(|io| io_failure(locate_error!(storage()), &io))?;
            if !entry.file_type().map_err(|io| io_failure_at(locate_error!(storage()), &io, entry.path()))?.is_dir()
                || !entry.file_name().to_str().is_some_and(|id| known.contains(id))
            {
                let entry = name_text(&entry.file_name().to_string_lossy());
                let unlisted = culprit_model::message!("outbox.unlisted", entry = entry);
                return Err(locate_error!(
                    problem(OutboxProblem::Integrity).with_message(unlisted),
                    "outbox.captures.listed"
                ));
            }
        }
        Ok(())
    }
}

/// The sealed capture and its exact prerequisites passed the same checks on finish and recovery.
struct CommitCandidate<'a> {
    capture: &'a repository::Capture,
    validated: artifacts::ValidatedCapture,
}

impl Files {
    fn commit_candidate<'a>(
        &mut self,
        capture: &'a repository::Capture,
        directory: &Path,
    ) -> artifacts::ValidationResult<CommitCandidate<'a>> {
        let validated = artifacts::validate(self.capture_admission.as_ref(), directory, capture, None)?;
        self.extensions.verify_before_commit(&mut self.store, &validated)?;
        Ok(CommitCandidate { capture, validated })
    }

    fn prepare_capture_commit(&mut self, candidate: &CommitCandidate<'_>) -> Result<repository::PreparedCommit<'_>> {
        let capture = candidate.capture;
        let validated = &candidate.validated;
        let extensions = self.extensions.as_ref();
        self.store.journal.prepare_capture_commit(capture, validated, |tx, current| {
            extensions.on_capture_committed(tx, capture, validated)?;
            domain::accept_file_feed(tx, &validated.manifest)?;
            connection_control::seal(
                tx,
                current,
                OutboxCaptureState::Ready,
                Some(connection_control::Original::retained(&validated.manifest, &validated.manifest_sha)),
            )?;
            connection_control::complete_output(tx, validated)?;
            Ok(())
        })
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
            connection_control::complete_attempt(&mut self.journal, &reservation.entry, &completion)?;
        }
        let Reservation { entry, directory, .. } = reservation;
        let capture = self.journal.capture(&entry.identity.observation_id)?;
        if capture.identity != entry.identity || capture.state != OutboxCaptureState::Capturing {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        let recorded = attempts::read_manifest(&self.root, &self.journal, &capture);
        if !present(&directory)?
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
                terminal
                    .as_ref()
                    .map(|recorded| connection_control::Original::failed(&directory, recorded, capture.source_work)),
            );
        }
        match self.commit_candidate(&capture, &directory) {
            Ok(candidate) => self.prepare_capture_commit(&candidate)?.commit(),
            Err(ValidationError::Unavailable(error)) => Err(error),
            Err(ValidationError::Artifact(error) | ValidationError::File(error)) => {
                self.quarantine_capture(
                    &capture,
                    capture.charge_artifacts(measure(&directory)?)?,
                    crate::collector::quarantine::code_rule(&error).as_ref(),
                )?;
                Err(error)
            }
        }
    }
}

fn present(path: &Path) -> Result<bool> {
    path.try_exists().map_err(|error| io_failure_at(locate_error!(storage()), &error, path))
}

fn measure(directory: &Path) -> Result<u64> {
    if !present(directory)? {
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
        if count > culprit_evidence::delivery::range::MAX_CAPTURE_FILES {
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
fn lock(path: &Path) -> Result<durable_fs::FileLock> {
    culprit_collector::journal_open::own_journal(path).map_err(|error| match error {
        durable_fs::OwnershipError::InvalidFile => locate_error!(problem(OutboxProblem::Integrity)),
        durable_fs::OwnershipError::Contended => locate_error!(problem(OutboxProblem::Locked)),
        durable_fs::OwnershipError::Io(error) => io_failure_at(locate_error!(storage()), &error, path),
    })
}
pub(crate) fn capture_directory(root: &Path, id: &str) -> Result<PathBuf> {
    if !valid_id(id) {
        return Err(locate_error!(problem(OutboxProblem::Integrity)));
    }
    Ok(root.join("captures").join(id))
}
mod completed_resource_samples;
pub use completed_resource_samples::CompletedResourceSamples;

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
