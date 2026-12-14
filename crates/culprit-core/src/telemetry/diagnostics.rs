//! Durable diagnostic state references immutable native evidence. Lifecycle and analysis are independent facts.
#[cfg(test)]
export_bindings!(DiagnosticSignal, DiagnosticEpisode, DiagnosticReport,);

use super::{
    ActivityCaptureHeader, ActivityRequestFocus, ActivityWaitFocus, CollectionDescription, Deserialize,
    DiagnosticFocus, DiagnosticInvestigationIntent, DiagnosticOriginalRow, Error, ExportedRecord,
    FocusedSnapshotHeader, PageTaskHolderFocus, PageWaitWriterFocus, Result, Serialize, SnapshotCaptureHeader,
    SourceObservation, SourceReadStages, TS, TelemetryRecord,
};
use culprit_model::{
    ActivityKey,
    error_detail::CollectionStop,
    identity::{FocusedRequestBinding, NativeIdentity},
    time::ObservationBounds,
};

pub type NativeDiagnosticReport = culprit_mssql::diagnostic_report::MssqlDiagnosticReport;
pub use culprit_mssql::diagnostic_signal::MssqlDiagnosticSignal;
use culprit_mssql::request_work::page_waits::capture::ActivityRequestSelector;
pub use culprit_postgres_knowledge::diagnostic_signal::PostgresDiagnosticSignal;
use culprit_protocol::{
    ActivityCondition, CollectionTarget, NativeReadContext, NativeRecordIdentity, SourcePartition,
    collector_fleet::ActivityPolicy,
};
mod episode;
mod mssql;
mod participants;
pub use mssql::ReportActivityEvidence;
mod originals;
mod tasks;
pub use originals::{
    DiagnosticInputQualification, DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticSourceKind,
    OriginalIncidentDetail, OriginalObservationVerdict, ProviderIncident, ProviderIncidentSource, ReplicationIncident,
    diagnostic_original_input_qualification, diagnostic_original_observed_until, diagnostic_original_source_kind,
    mysql_purged_gtids_from_observation, original_revision,
};
pub(super) use originals::{OriginalAcquisition, OriginalCaptureClassifier};

use culprit_protocol::DiagnosticInputs;
pub use culprit_protocol::DiagnosticRecoveryProof;
pub use culprit_protocol::MAX_DIAGNOSTIC_INPUTS;
pub const DIAGNOSTIC_CONTROLLER_VERSION: u32 = 22;
pub use culprit_protocol::source_observation::DIAGNOSTICS_SOURCE;

use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

pub type PageSelectionPrerequisite<'a> = culprit_protocol::PagePrerequisite<
    'a,
    DiagnosticCaptureRef,
    NativeReadContext,
    ActivityRequestSelector,
    PageWaitWriterFocus,
    PageTaskHolderFocus,
>;

pub type PageFocusPrerequisite<'a> = culprit_protocol::PagePrerequisite<
    'a,
    ActivityRequestFocus,
    NativeReadContext,
    ActivityRequestSelector,
    PageWaitWriterFocus,
    PageTaskHolderFocus,
>;

pub type DiagnosticScope = culprit_protocol::diagnostic_scope::DiagnosticScope<DiagnosticSourceKind>;
impl CollectionDescription {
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

use culprit_protocol::{DiagnosticAnalysisStatus, DiagnosticLifecycle};

use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue;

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
            && self.signal.activity_key().is_some_and(|key| frame.proves_absence(key))
            && frame.belongs_to(proof.capture())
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
        if matches!(self.signal, DiagnosticSignal::OriginalObservation { .. }) {
            return intent.is_none_or(|intent| intent.shared_owner.is_none())
                && source.diagnostic_scope().is_ok_and(|scope| {
                    source.observation.snapshot().is_some_and(|snapshot| {
                        culprit_protocol::diagnostic_revision::RecoveryInventory::from_snapshot(snapshot)
                            .is_ok_and(|inventory| self.accepts_original_recovery(&scope, &inventory, proof))
                    })
                });
        }
        if !self.accepts_recovery_receipt(proof) {
            return false;
        }
        if let Some(intent) = intent.filter(|intent| intent.shared_owner.is_some()) {
            return self.accepts_shared_recovery(proof, source, intent);
        }
        if !source.target.same_resource(&self.scope.target) {
            return false;
        }
        match proof {
            DiagnosticRecoveryProof::ObservedHealthySubject { .. }
            | DiagnosticRecoveryProof::ReplicationGaugeReturned { .. } => false,
            DiagnosticRecoveryProof::CompleteScope { .. } => source.observation.activity().is_some_and(|snapshot| {
                snapshot.is_valid()
                    && ObservationBounds::new(&self.last_seen_at, &snapshot.at).is_some()
                    && source.diagnostic_scope().is_ok_and(|scope| scope.same_scope(&self.scope))
                    && self.scope.can_resolve_activity(&snapshot.coverage)
            }),
            DiagnosticRecoveryProof::FocusedParticipantGone { parent, .. } => {
                source.focused_page_wait().is_some_and(|result| {
                    result.is_valid()
                        && result.confirms_disappearance(parent, &self.last_seen_at)
                        && self.matches_page_wait_focus(&result.focus)
                })
            }
        }
    }

    /// A shared capture can prove disappearance only for the participant and execution that authorized it.
    fn accepts_shared_recovery(
        &self,
        proof: &DiagnosticRecoveryProof,
        source: &CollectionDescription,
        intent: &DiagnosticInvestigationIntent,
    ) -> bool {
        let DiagnosticRecoveryProof::FocusedParticipantGone { parent, .. } = proof else { return false };
        intent.matches_episode(self)
            && intent.matches_result_source(source)
            && source
                .focused_page_wait()
                .is_some_and(|result| result.confirms_disappearance(parent, &self.last_seen_at))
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
    /// A native point observation; it establishes neither a blocking duration nor an owner.
    LockWait {
        key: ActivityKey,
    },
    ClientResultOutput {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
    },
    #[serde(untagged)]
    Mssql(MssqlDiagnosticSignal),
    #[serde(untagged)]
    Postgres(PostgresDiagnosticSignal),
}
impl DiagnosticSignal {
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
            Self::LockWait { key } => key.is_valid() && key.request.is_some(),
            Self::ClientResultOutput { key, statement_identity } => {
                key.is_valid()
                    && key.request.is_some()
                    && statement_identity.as_ref().is_none_or(NativeIdentity::is_valid)
            }
            Self::Mssql(signal) => signal.is_valid(),
            Self::Postgres(signal) => signal.is_valid(),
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
            Self::Activity { key, .. } | Self::LockWait { key } | Self::ClientResultOutput { key, .. } => Some(key),
            Self::Mssql(signal) => Some(signal.activity_key()),
            Self::Postgres(signal) => Some(signal.activity_key()),
        }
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
                matches!(&reference.native_key, NativeRecordIdentity::Activity(key) if Some(key) == self.activity_key())
            }
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner, validate = Self::validate_admission_structure)]
pub struct DiagnosticEpisode {
    pub id: String,
    pub scope: DiagnosticScope,
    pub signal: DiagnosticSignal,
    /// Exact decimal revision. A state transition cannot silently overwrite a previous revision.
    pub revision: culprit_protocol::EpisodeRevision,
    pub lifecycle: DiagnosticLifecycle,
    pub analysis: DiagnosticAnalysisStatus,
    pub report: Option<DiagnosticReport>,
    /// Finite independently owed questions never replace the completed waiter/gateway answer.
    pub source_reads: SourceReadStages,
    pub issue: Option<DiagnosticAnalysisIssue>,
    pub first_seen_at: culprit_model::UtcInstant,
    pub last_seen_at: culprit_model::UtcInstant,
    pub first: DiagnosticEvidenceRef,
    pub peak: Option<DiagnosticEvidenceRef>,
    pub latest: DiagnosticEvidenceRef,
    /// Recovery is a qualified complete capture; absence does not have a native row receipt.
    pub recovery: Option<DiagnosticRecoveryProof>,
    /// Compact reference only; the complete event belongs to immutable revision history.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub investigation_event: Option<String>,
}
impl DiagnosticEpisode {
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

/// A typed reference to a durable result keeps rendering language-neutral and avoids copying native evidence.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub enum DiagnosticReport {
    /// Interpretation of the exact original row, including a source-reported reason when available.
    OriginalObservation {
        observation: DiagnosticEvidenceRef,
        peers: Vec<DiagnosticEvidenceRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        verdict: Option<OriginalObservationVerdict>,
    },
    Blocking {
        observation: DiagnosticEvidenceRef,
        participants: Vec<DiagnosticEvidenceRef>,
    },
    CurrentRequestWork {
        observation: DiagnosticEvidenceRef,
    },
    #[serde(untagged)]
    Native(NativeDiagnosticReport),
}
enum ReportRows<'a> {
    Original,
    Blocking,
    CurrentRequestWork,
    Page(ReportActivityEvidence<'a>),
    RequestMemory,
    CompilationAdmission,
}

impl DiagnosticReport {
    pub fn original_verdict(&self) -> Option<OriginalObservationVerdict> {
        if let Self::OriginalObservation { verdict, .. } = self { *verdict } else { None }
    }
    pub fn matches_observation(
        &self,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        row: &ExportedRecord,
    ) -> bool {
        self.report_rows(episode, source, &row.record).is_some()
    }

    fn report_rows<'a>(
        &'a self,
        episode: &DiagnosticEpisode,
        source: &'a CollectionDescription,
        record: &'a TelemetryRecord,
    ) -> Option<ReportRows<'a>> {
        match (self, &source.observation, record) {
            (Self::OriginalObservation { observation, verdict, .. }, _, record) => (observation == &episode.latest
                && episode.original_observation_matches(source, record)
                && verdict.is_none_or(|reason| {
                    OriginalObservationVerdict::from_record(&episode.signal, source, record) == Some(reason)
                }))
            .then_some(ReportRows::Original),
            (
                Self::Blocking { .. },
                SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. },
                TelemetryRecord::Activity(point),
            ) => (episode.matches_blocking_focus(&result.focus)
                && result.binding == FocusedRequestBinding::Matched
                && point.key == result.focus.original.key
                && result.accepts_row(point))
            .then_some(ReportRows::Blocking),
            (
                Self::CurrentRequestWork { .. },
                SourceObservation::Snapshot {
                    snapshot,
                    header:
                        Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: Some(_), result })),
                    scope: None,
                },
                TelemetryRecord::Operational(row),
            ) if row.body.engine_fact().is_some_and(|fact| fact.is_current_request_work()) => {
                (result.focus.as_deref().is_some_and(|focus| episode.matches_current_request_work_focus(focus))
                    && result.binding == FocusedRequestBinding::Matched
                    && row.fits_current_request_work_source(source)
                    && (episode.analysis != DiagnosticAnalysisStatus::Analyzed
                        || snapshot
                            .coverage_state()
                            .is_ok_and(|state| state == culprit_model::coverage::SourceState::Collected)))
                .then_some(ReportRows::CurrentRequestWork)
            }
            (Self::Native(report), _, TelemetryRecord::Operational(point)) => {
                episode.native_report_rows(report, source, point)
            }
            _ => None,
        }
    }

    fn inputs(&self) -> DiagnosticInputs<'_> {
        match self {
            Self::OriginalObservation { observation, peers, .. } => {
                DiagnosticInputs::from_observation(observation, peers)
            }
            Self::Blocking { observation, participants } => {
                DiagnosticInputs::from_observation(observation, participants)
            }
            Self::CurrentRequestWork { observation } => DiagnosticInputs::from_observation(observation, &[]),
            Self::Native(report) => report.inputs(),
        }
    }

    pub fn evidence(&self) -> &DiagnosticEvidenceRef {
        self.inputs().observation
    }

    pub(crate) fn prerequisite(&self) -> Option<&DiagnosticEvidenceRef> {
        self.inputs().prerequisite
    }

    pub(crate) fn matches_prerequisite(
        &self,
        episode: &DiagnosticEpisode,
        primary: (&CollectionDescription, &TelemetryRecord),
        prerequisite: (&CollectionDescription, &TelemetryRecord),
    ) -> bool {
        let Some(receipt) = self.prerequisite() else { return false };
        let Some(ReportRows::Page(page)) = self.report_rows(episode, primary.0, primary.1) else { return false };
        page.matches_related_page(prerequisite.0, prerequisite.1, receipt)
    }

    /// Every contributing row participates in pinning, validation and immutable history.
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.inputs().references()
    }

    pub fn is_valid(&self) -> bool {
        let inputs = self.inputs();
        let correct_roles = match self {
            Self::Blocking { .. } => inputs.valid_blocking_population(),
            Self::OriginalObservation { .. } => {
                inputs.same_stream_participants()
                    && matches!(
                        inputs.observation.native_key,
                        NativeRecordIdentity::Operational { .. }
                            | NativeRecordIdentity::Replication { .. }
                            | NativeRecordIdentity::Runtime(_)
                            | NativeRecordIdentity::Deadlock { .. }
                    )
            }
            Self::CurrentRequestWork { .. } => {
                matches!(inputs.observation.native_key, NativeRecordIdentity::Operational { .. })
            }
            Self::Native(report) => report.roles_are_valid(),
        };
        correct_roles && inputs.originals_agree()
    }

    pub fn matches_compiler_admission_input(
        &self,
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> bool {
        let Self::Native(NativeDiagnosticReport::CompilationAdmission { report }) = self else { return false };
        source.matches_compiler_report(report, rows)
    }

    /// A focused grant report retains every declared raw participant from the same authenticated input.
    pub fn matches_request_memory_input(
        &self,
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> bool {
        let Self::Native(NativeDiagnosticReport::RequestMemory { observation, peers }) = self else { return false };
        self.is_valid()
            && source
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
