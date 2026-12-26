//! Durable diagnostic state references immutable native evidence. Lifecycle and analysis are independent facts.
#[cfg(test)]
export_bindings!(DiagnosticSignal, EngineSignal, DiagnosticEpisode,);

use super::{
    ActivityCaptureHeader, ActivityRequestFocus, ActivityWaitFocus, CollectionDescription, Deserialize,
    DiagnosticFocus, DiagnosticInvestigationIntent, DiagnosticOriginalRow, Error, ExportedRecord,
    FocusedSnapshotHeader, PageTaskHolderFocus, PageWaitWriterFocus, Result, Serialize, SnapshotCaptureHeader,
    SourceObservation, SourceReadStages, TS, TelemetryRecord,
};
use culprit_check_kit::{
    incident_limit::{IncidentLimit, Trouble, WaitLimit},
    own_signals::OwnSignal,
    who,
};
use culprit_checks::blocking::{nobody_waits_for, stopped_waiting};
use culprit_model::{
    ActivityKey, UtcInstant,
    error_detail::CollectionStop,
    identity::{FocusedRequestBinding, NativeIdentity},
    wait_resources::ObservedWaitResource,
};

pub type NativeDiagnosticReport = culprit_mssql::diagnostic_report::MssqlDiagnosticReport;
pub use culprit_mssql::diagnostic_signal::MssqlDiagnosticSignal;
use culprit_mssql::request_work::page_waits::capture::AskedRequests;
pub use culprit_postgres_knowledge::diagnostic_signal::PostgresDiagnosticSignal;
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use culprit_protocol::recipes::{SharedTrigger, Trigger};
use culprit_protocol::{
    ActivityCondition, CollectionTarget, NativeReadContext, NativeRecordIdentity, SourcePartition,
    activity::SessionKind,
    blocking::{LongRuns, WaitHead},
    collector_fleet::ActivityPolicy,
};
use std::borrow::Cow;
mod episode;
mod mssql;
mod participants;
pub use mssql::ReportActivityEvidence;
mod originals;
mod tasks;
pub use originals::{
    DiagnosticInputQualification, DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticSourceKind,
    OriginalIncidentDetail, OriginalObservationVerdict, ProviderIncident, ProviderIncidentSource,
    diagnostic_original_input_qualification, diagnostic_original_observed_until, diagnostic_original_source_kind,
    mysql_purged_gtids_from_observation, original_revision,
};
pub(super) use originals::{OriginalCaptureClassifier, scope as qualified_scope};

pub use culprit_protocol::DiagnosticRecoveryProof;
pub use culprit_protocol::MAX_DIAGNOSTIC_INPUTS;
pub const DIAGNOSTIC_CONTROLLER_VERSION: u32 = 25;
pub use culprit_protocol::source_observation::DIAGNOSTICS_SOURCE;

use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

pub type PageSelectionPrerequisite<'a> = culprit_protocol::PagePrerequisite<
    'a,
    DiagnosticCaptureRef,
    NativeReadContext,
    AskedRequests,
    PageWaitWriterFocus,
    PageTaskHolderFocus,
>;

pub type PageFocusPrerequisite<'a> = culprit_protocol::PagePrerequisite<
    'a,
    ActivityRequestFocus,
    NativeReadContext,
    AskedRequests,
    PageWaitWriterFocus,
    PageTaskHolderFocus,
>;

pub type DiagnosticScope = culprit_protocol::diagnostic_scope::DiagnosticScope<DiagnosticSourceKind>;
impl CollectionDescription {
    /// The request that a follow-up read asked about, because it waited.
    pub fn focused_wait_participant(&self) -> Option<&ActivityRequestFocus> {
        self.focused_page_wait().map(|result| &result.focus.participant)
    }

    pub fn diagnostic_scope(&self) -> Result<DiagnosticScope> {
        if !self.partition_is_consistent() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let Some(frame) = self.observation.activity().filter(|frame| frame.is_valid()) else {
            return originals::scope(self);
        };
        let value = DiagnosticScope {
            target: self.target.clone(),
            partition: self.partition.clone(),
            source: self.source.clone(),
            native_epoch: frame.epoch.clone(),
            population: DiagnosticPopulation::Activity { population: frame.population },
            measurement_scope: frame.scope,
        };
        if !value.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(value)
    }
}

use super::diagnostic_observation::lock_waits;
use culprit_protocol::{
    DiagnosticAnalysisStatus,
    diagnostic_revision::{EpisodeHistory, RecoveryInventory, RevisionEpisode},
};

impl DiagnosticEpisode {
    /// The complete native inventory must actually exclude this request. A matching manifest
    /// alone says nothing about which sessions remained visible.
    pub fn accepts_activity_recovery(
        &self,
        proof: &DiagnosticRecoveryProof,
        frame: &super::ActivityFrameEvidence<'_>,
    ) -> bool {
        self.matches_recovery_header(proof, frame.source(), proof.capture(), None)
            && self.matches_activity_roster(proof, frame)
    }

    /// Check the rows after the caller has authenticated the capture header, including empty rosters.
    pub fn matches_activity_roster(
        &self,
        proof: &DiagnosticRecoveryProof,
        frame: &super::ActivityFrameEvidence<'_>,
    ) -> bool {
        matches!(proof, DiagnosticRecoveryProof::CompleteScope { .. })
            && frame.belongs_to(proof.capture())
            && self.has_ended(frame, &lock_waits(frame))
    }

    /// Check only header, receipt and lifecycle compatibility. Original and activity
    /// recoveries also require the authenticated inventory. Shared intents need their owner.
    pub fn matches_recovery_header(
        &self,
        proof: &DiagnosticRecoveryProof,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        intent: Option<&DiagnosticInvestigationIntent>,
    ) -> bool {
        if proof.capture() != capture
            || !self.scope.is_valid()
            || source.captured_range().ok().map(|range| range.scope_id).as_deref()
                != Some(capture.source_scope_id.as_str())
        {
            return false;
        }
        if let DiagnosticRecoveryProof::QuietHours { until, .. } = proof {
            return intent.is_none()
                && source.read_past(until)
                && source.scope_like(&self.scope).is_ok_and(|scope| scope.same_scope(&self.scope))
                && self.accepts_recovery_receipt(proof);
        }
        if let DiagnosticRecoveryProof::HistoryReplaced { at, .. } = proof {
            return intent.is_none()
                && source.read_hour_until(at)
                && source.scope_like(&self.scope).is_ok_and(|scope| scope.replaces(&self.scope))
                && self.accepts_recovery_receipt(proof);
        }
        if matches!(self.signal, DiagnosticSignal::OriginalObservation { .. }) {
            return intent.is_none_or(|intent| intent.shared_owner.is_none())
                && source.diagnostic_scope().is_ok_and(|scope| {
                    source.observation.snapshot().is_some_and(|snapshot| {
                        RecoveryInventory::from_snapshot(snapshot)
                            .is_ok_and(|inventory| inventory.supports(&scope, self.history(), proof))
                    })
                });
        }
        if !self.accepts_recovery_receipt(proof) {
            return false;
        }
        // An answer about another resource says nothing about whether the trouble goes on.
        if intent.is_some_and(|intent| intent.shared_owner.is_some())
            || !source.target.same_resource(&self.scope.target)
        {
            return false;
        }
        match proof {
            DiagnosticRecoveryProof::ObservedHealthySubject { .. }
            | DiagnosticRecoveryProof::ReplicationGaugeReturned { .. }
            | DiagnosticRecoveryProof::QuietHours { .. }
            | DiagnosticRecoveryProof::HistoryReplaced { .. } => false,
            DiagnosticRecoveryProof::CompleteScope { .. } => source.observation.activity().is_some_and(|snapshot| {
                snapshot.is_valid()
                    && UtcInstant::parse(&snapshot.at).is_ok_and(|at| self.history().is_ended_by(proof, &at))
                    && source.diagnostic_scope().is_ok_and(|scope| scope.same_scope(&self.scope))
                    && self.scope.can_resolve_activity(snapshot)
            }),
        }
    }
}

/// The implemented native questions retain typed evidence; hashes are storage indexes, never diagnostic policy.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(validate = Self::validate_admission_source)]
pub enum DiagnosticSignal {
    /// One authenticated source observation. It is not a request identity or an attribution authority.
    OriginalObservation {
        condition: DiagnosticOriginalCondition,
        native_key: NativeRecordIdentity,
    },
    Activity {
        key: ActivityKey,
        condition: ActivityCondition,
        policy: ActivityPolicy,
    },
    /// Everybody who waits behind the same session. It establishes no blocking duration.
    LockWait {
        /// The request that waited longest when the case was opened. Others can carry the case on. If the server only counted
        /// those who wait, it is the session that they wait for.
        key: ActivityKey,
        /// Whom they waited for. The case goes on as long as somebody waits behind it. It can be the number alone if the
        /// session is out of sight. `None` if the poll didn't know, and then the case ends when its request stops waiting.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        head: Option<WaitHead>,
    },
    ClientResultOutput {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
    },
    #[serde(untagged)]
    Engine(EngineSignal),
}

culprit_knowledge_roster::engine_signals! {
    /// A signal that only its own engine has. Its fields already say which one it is.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(untagged)]
    pub enum EngineSignal
}

impl Trouble for DiagnosticSignal {
    fn responsible(&self) -> Responsibility {
        match self {
            Self::OriginalObservation { condition, .. } => condition.responsible(),
            Self::Activity { condition: ActivityCondition::LongRunning, .. } => who::LONG_REQUEST,
            Self::Activity { condition: ActivityCondition::Blocked | ActivityCondition::IdleBlocker, .. }
            | Self::LockWait { .. } => who::LOCK_HOLDER,
            Self::ClientResultOutput { .. } => who::CLIENT,
            Self::Engine(signal) => signal.responsible(),
        }
    }

    fn trigger(&self) -> Trigger {
        Trigger::Shared(match self {
            Self::OriginalObservation { condition, .. } => return condition.trigger(),
            Self::Engine(signal) => return signal.trigger(),
            Self::Activity { condition: ActivityCondition::LongRunning, .. } => SharedTrigger::LongRequest,
            Self::Activity { condition: ActivityCondition::Blocked | ActivityCondition::IdleBlocker, .. }
            | Self::LockWait { .. } => SharedTrigger::LockWait,
            Self::ClientResultOutput { .. } => SharedTrigger::ClientWait,
        })
    }

    fn incident_limit(&self) -> Option<IncidentLimit> {
        match self {
            Self::LockWait { .. } => Some(IncidentLimit::Wait(WaitLimit::WAIT)),
            // Sessions that wait for their own clients share nothing.
            Self::ClientResultOutput { .. } => {
                Some(IncidentLimit::Wait(WaitLimit { at_once: None, ..WaitLimit::WAIT }))
            }
            // The policy already says how long a request has to run or to wait for these. The others don't come from a poll.
            Self::Activity { .. } | Self::OriginalObservation { .. } => None,
            _ => self.of_its_engine()?.incident_limit(),
        }
    }

    fn shared_trouble(&self) -> Option<Cow<'_, str>> {
        match self {
            // A poll that doesn't say whom they wait for can't say either that they wait for the same thing. The number of
            // a session alone doesn't: in the next poll it can be another one's.
            Self::LockWait { head, .. } => {
                let head = head.as_ref().filter(|head| head.number().is_none())?;
                serde_json::to_string(head).ok().map(Cow::Owned)
            }
            _ => self.of_its_engine()?.shared_trouble(),
        }
    }

    fn contended_resource(&self) -> Option<&ObservedWaitResource> {
        self.of_its_engine()?.contended_resource()
    }
}

/// Only a request waits, and only the session that the others wait for can stand for them.
fn shows_lock_wait(head: Option<&WaitHead>, row: &ActivityKey) -> bool {
    row.request.is_some() || head.is_some_and(|head| head.is_session_of(row))
}

impl DiagnosticSignal {
    /// Whether the question about it also names the others, so their statements belong to the incident.
    pub fn asks_about_others(&self) -> bool {
        matches!(self, Self::LockWait { .. }) || self.contended_resource().is_some()
    }

    pub fn own(signal: impl Into<EngineSignal>) -> Self {
        Self::Engine(signal.into())
    }

    pub(crate) fn of_its_engine(&self) -> Option<&EngineSignal> {
        match self {
            Self::Engine(signal) => Some(signal),
            Self::OriginalObservation { .. }
            | Self::Activity { .. }
            | Self::LockWait { .. }
            | Self::ClientResultOutput { .. } => None,
        }
    }

    fn validate_admission_source(
        &self,
        visitor: &mut culprit_model::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::OwnerWalkResult {
        if matches!(self, Self::ClientResultOutput { .. }) {
            use culprit_model::engine_owners::SourceCheck;
            static CLIENT_OUTPUT: SourceCheck<culprit_model::EngineId> =
                SourceCheck { name: "client result output", check: DiagnosticSignal::source_produces_client_output };
            visitor.check_admitted_source(&CLIENT_OUTPUT)?;
        }
        Ok(())
    }

    fn source_produces_client_output(id: &culprit_model::EngineId) -> bool {
        crate::engines::native_spec_for_id(id).wait_rules().client_output.is_some()
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::OriginalObservation { condition, native_key } => condition.accepts_identity(native_key),
            Self::Activity { key, policy, .. } => key.is_valid() && policy.validate().is_ok(),
            Self::LockWait { key, head } => {
                key.is_valid() && head.as_ref().is_none_or(WaitHead::is_valid) && shows_lock_wait(head.as_ref(), key)
            }
            Self::ClientResultOutput { key, statement_identity } => {
                key.is_valid()
                    && key.request.is_some()
                    && statement_identity.as_ref().is_none_or(NativeIdentity::is_valid)
            }
            Self::Engine(signal) => signal.is_valid(),
        }
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if let Self::OriginalObservation { condition, .. } = self
            && let Some(key) = condition.group_digest()
        {
            return key;
        }
        culprit_protocol::capture_digest(&("diagnostic-signal-v1", self))
    }
    pub fn activity_key(&self) -> Option<&ActivityKey> {
        match self {
            Self::OriginalObservation { .. } => None,
            Self::Activity { key, .. } | Self::LockWait { key, .. } | Self::ClientResultOutput { key, .. } => Some(key),
            Self::Engine(signal) => Some(signal.activity_key()),
        }
    }
    /// Whether a request can show that the trouble goes on. Behind a known session, or for something that many wait for,
    /// it can be any that waits. The session itself can show it too, if the server counts those who wait for it.
    pub(crate) fn can_be_shown_by(&self, request: &ActivityKey) -> bool {
        match self {
            Self::LockWait { head: head @ Some(_), .. } => shows_lock_wait(head.as_ref(), request),
            _ if self.contended_resource().is_some() => request.request.is_some(),
            _ => self.activity_key() == Some(request),
        }
    }
    /// Only a poll with everybody who runs something can show that the request is gone. If nobody knew whom it waited for,
    /// it is enough that it stopped waiting. A case behind a session is judged by [`DiagnosticEpisode::has_ended`].
    pub(super) fn has_ended(&self, frame: &super::ActivityFrameEvidence<'_>) -> bool {
        if let Some(resource) = self.contended_resource() {
            return nobody_waits_for(frame.index(), frame.sees_all(SessionKind::Waits), resource);
        }
        match self {
            Self::LockWait { key, .. } => {
                stopped_waiting(frame.index(), frame.sees_all(SessionKind::WaitsForLock), key)
            }
            _ => self.activity_key().is_some_and(|key| frame.proves_absence(key)),
        }
    }
    /// What every engine can say of a request: it ran for long, or something blocked it.
    pub(crate) fn request_condition(&self) -> Option<ActivityCondition> {
        match self {
            Self::Activity { condition, .. } => Some(*condition),
            Self::LockWait { .. } => Some(ActivityCondition::Blocked),
            _ => None,
        }
    }
    /// A request that nobody waits for, and that waits for nobody. It only runs for long.
    pub fn is_only_slow(&self) -> bool {
        self.request_condition() == Some(ActivityCondition::LongRunning)
    }
    fn matches_reference(&self, reference: &DiagnosticEvidenceRef) -> bool {
        if let Some(task) = self.task_point() {
            return task.page == reference;
        }
        match self {
            Self::OriginalObservation { condition, native_key } => {
                condition.accepts_identity(&reference.native_key)
                    && (condition.groups_originals() || native_key == &reference.native_key)
            }
            _ => {
                matches!(&reference.native_key, NativeRecordIdentity::Activity(key) if self.can_be_shown_by(key))
            }
        }
    }
}

/// Bind the journal record to this host's registered signals, reports and follow-ups.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(transparent)]
#[engine_owners(owner = Self::admission_owner, validate = Self::validate_admission_structure)]
pub struct DiagnosticEpisode(
    pub(crate) EpisodeHistory<DiagnosticSourceKind, DiagnosticSignal, DiagnosticReport, SourceReadStages>,
);

impl DiagnosticEpisode {
    /// See [`DiagnosticSignal::can_be_shown_by`]. A case about work that takes too long goes on with every run of it.
    pub(crate) fn can_be_shown_by(&self, request: &ActivityKey) -> bool {
        self.repeated_runs().is_some() && request.request.is_some() || self.signal.can_be_shown_by(request)
    }

    /// `None` as well for a case about one request that nobody can recognize.
    pub(super) fn repeated_runs(&self) -> Option<&LongRuns> {
        self.long_runs().filter(|case| !case.keys.is_empty())
    }

    fn matches_reference(&self, reference: &DiagnosticEvidenceRef) -> bool {
        self.signal.matches_reference(reference)
            || self.repeated_runs().is_some()
                && matches!(&reference.native_key, NativeRecordIdentity::Activity(key) if self.can_be_shown_by(key))
    }
}

impl std::ops::Deref for DiagnosticEpisode {
    type Target = EpisodeHistory<DiagnosticSourceKind, DiagnosticSignal, DiagnosticReport, SourceReadStages>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for DiagnosticEpisode {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl DiagnosticEpisode {
    pub fn into_history(self) -> culprit_protocol::diagnostic_revision::HistoryOf<Self> {
        self.0
    }

    /// What opened the case.
    pub fn trigger(&self) -> Trigger {
        self.signal.trigger()
    }

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        Some(self.scope.target.engine())
    }

    fn validate_admission_structure(
        &self,
        visitor: &mut culprit_model::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }
}

pub type DiagnosticReport =
    culprit_protocol::diagnostic_revision::DiagnosticReport<OriginalObservationVerdict, NativeDiagnosticReport>;

enum ReportRows<'a> {
    Original,
    Blocking,
    CurrentRequestWork,
    Page(ReportActivityEvidence<'a>),
    RequestMemory,
    CompilationAdmission,
}

impl DiagnosticEpisode {
    pub fn report_matches_observation(&self, source: &CollectionDescription, row: &ExportedRecord) -> bool {
        self.report_rows(source, &row.record).is_some()
    }

    fn report_rows<'a>(
        &'a self,
        source: &'a CollectionDescription,
        record: &'a TelemetryRecord,
    ) -> Option<ReportRows<'a>> {
        let answer = self.report.as_ref().filter(|answer| answer.is_valid())?;
        match (answer, &source.observation, record) {
            (DiagnosticReport::OriginalObservation { observation, verdict, .. }, _, record) => (observation
                == &self.latest
                && self.original_observation_matches(source, record)
                && *verdict == OriginalObservationVerdict::from_record(&self.signal, source, record))
            .then_some(ReportRows::Original),
            (
                DiagnosticReport::Blocking { .. },
                SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. },
                TelemetryRecord::Activity(point),
            ) => (self.matches_blocking_focus(&result.focus)
                && result.binding == FocusedRequestBinding::Matched
                && point.key == result.focus.original.key
                && result.accepts_row(point))
            .then_some(ReportRows::Blocking),
            (
                DiagnosticReport::CurrentRequestWork { .. },
                SourceObservation::Snapshot {
                    snapshot,
                    header:
                        Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: Some(_), result })),
                    scope: None,
                },
                TelemetryRecord::Operational(row),
            ) if row.body.engine_fact().is_some_and(|fact| fact.is_current_request_work()) => {
                (result.focus.as_deref().is_some_and(|focus| self.matches_current_request_work_focus(focus))
                    && result.binding == FocusedRequestBinding::Matched
                    && row.fits_current_request_work_source(source)
                    && (self.analysis != DiagnosticAnalysisStatus::Analyzed
                        || snapshot
                            .coverage_state()
                            .is_ok_and(|state| state == culprit_model::coverage::SourceState::Collected)))
                .then_some(ReportRows::CurrentRequestWork)
            }
            (DiagnosticReport::Native(report), _, TelemetryRecord::Operational(point)) => {
                self.native_report_rows(report, source, point)
            }
            _ => None,
        }
    }

    pub(crate) fn report_matches_prerequisite(
        &self,
        primary: (&CollectionDescription, &TelemetryRecord),
        prerequisite: (&CollectionDescription, &TelemetryRecord),
    ) -> bool {
        let Some(receipt) = self.report.as_ref().and_then(DiagnosticReport::prerequisite) else { return false };
        let Some(ReportRows::Page(page)) = self.report_rows(primary.0, primary.1) else { return false };
        page.matches_related_page(prerequisite.0, prerequisite.1, receipt)
    }
}

impl CollectionDescription {
    pub fn matches_compiler_admission_input(
        &self,
        answer: &DiagnosticReport,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> bool {
        let DiagnosticReport::Native(NativeDiagnosticReport::CompilationAdmission { report }) = answer else {
            return false;
        };
        let saved = self.compiler_report(&report.observation.capture_ref(), rows);
        answer.is_valid() && saved.is_some_and(|saved| saved.same_inputs(report))
    }

    /// A focused grant report retains every declared raw participant from the same authenticated input.
    pub fn matches_request_memory_input(&self, answer: &DiagnosticReport, rows: &[DiagnosticOriginalRow<'_>]) -> bool {
        let DiagnosticReport::Native(NativeDiagnosticReport::RequestMemory { observation, peers }) = answer else {
            return false;
        };
        answer.is_valid()
            && self
                .request_memory_input(&observation.capture_ref(), rows)
                .is_ok_and(|(_, receipts)| receipts.is_some_and(|receipts| receipts.matches(observation, peers)))
    }
}

pub type DiagnosticRevision =
    culprit_protocol::diagnostic_revision::DiagnosticRevision<DiagnosticEpisode, DiagnosticInvestigationIntent>;
pub type DiagnosticCheckpoint = culprit_protocol::DiagnosticCheckpoint<DiagnosticEpisode>;
pub type DiagnosticCheckpointPart = culprit_protocol::DiagnosticCheckpointPart<DiagnosticEpisode>;

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
