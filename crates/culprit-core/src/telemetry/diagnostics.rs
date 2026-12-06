//! Durable diagnostic state references immutable native evidence. Lifecycle and analysis are independent facts.
use super::captured_snapshot::exported_bytes_end_with_record;
use super::{
    ActivityCaptureHeader, ActivityCondition, ActivityKey, ActivityPolicy, ActivityRequestFocus,
    ActivityRequestSelector, ActivityWaitFocus, CollectionDescription, CollectionStop, CollectionTarget, Deserialize,
    DiagnosticExecutionBinding, DiagnosticFocus, DiagnosticInvestigationEvent, DiagnosticInvestigationIntent,
    DiagnosticOriginalCondition, DiagnosticPopulation, Error, ExecutionGrantObservation, ExportedRecord,
    FocusedRequestBinding, FocusedSnapshotHeader, MAX_BLOCKING_PARTICIPANTS, MAX_FOCUSED_COMPILER_GATEWAYS,
    MAX_PAGE_WAIT_WRITER_CANDIDATES, MAX_SOURCE_READ_STAGES, MssqlPageTaskWait, NativeIdentity, NativeReadContext,
    NativeRecordIdentity, Observation, ObservationBody, ObservationBounds, OriginalObservationVerdict,
    PageTaskHolderFocus, PageWaitWriterFocus, ProviderIncident, ReplicationPressurePoint, Result, Serialize,
    SnapshotCaptureHeader, SourceObservation, SourcePartition, SourceReadStageState, SourceReadStages, TS,
    TelemetryRecord, TelemetryStream, TransactionMetadataWait, activity_receipt_scope_id, canonical_time, digest,
    exact_counter, identity, replication_scope_complete, source_read, valid_digest, valid_utc_instant,
};
use crate::SourceState;
use std::collections::BTreeSet;
mod mssql;
mod participants;
pub use mssql::ReportActivityEvidence;
mod originals;
mod tasks;
use originals::scope;
pub use originals::{
    ClickHouseOriginalCondition, DiagnosticInputIneligibility, DiagnosticInputQualification,
    DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticSourceKind, MysqlPurgedGtids, OriginalIncidentDetail,
    OriginalObservationVerdict, PostgresCleanupPin, ProviderIncident, ProviderIncidentSource, ReplicationIncident,
    diagnostic_original_input_qualification, diagnostic_original_observed_until, diagnostic_original_source_kind,
    mysql_purged_gtids_from_observation, original_revision,
};
pub(super) use originals::{OriginalCaptureClassifier, PostgresCleanupRoster};
mod transition;

pub use culprit_protocol::MAX_DIAGNOSTIC_EPISODES;
pub const MAX_DIAGNOSTIC_INPUTS: usize = 256;
pub const DIAGNOSTIC_CONTROLLER_VERSION: u32 = 21;
pub const DIAGNOSTICS_SOURCE: &str = "culprit-diagnostics";

pub use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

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

pub(super) fn evidence_ref_from_export(
    source: &CollectionDescription,
    manifest_sha256: &str,
    row: &ExportedRecord,
    row_ordinal: u32,
) -> Result<DiagnosticEvidenceRef> {
    let expected = TelemetryRecord::reconstruct_export(source, &row.capture, row.record.clone())?;
    if &expected != row {
        return Err(crate::locate_error!(invalid()));
    }
    let payload_sha256 = row.payload_sha256()?;
    from_verified_export(source, &source.captured_range()?.scope_id, manifest_sha256, row, payload_sha256, row_ordinal)
}
pub(super) fn from_verified_export(
    source: &CollectionDescription,
    source_scope_id: &str,
    manifest_sha256: &str,
    row: &ExportedRecord,
    payload_sha256: String,
    row_ordinal: u32,
) -> Result<DiagnosticEvidenceRef> {
    let declared_rows = source
        .observation
        .activity()
        .map(|activity| activity.observations)
        .or_else(|| source.observation.snapshot().map(|snapshot| snapshot.records));
    if declared_rows.is_some_and(|count| row_ordinal >= count) || !row.record.is_valid() {
        return Err(crate::locate_error!(invalid()));
    }
    let value = DiagnosticEvidenceRef {
        capture: row.capture.clone(),
        manifest_sha256: manifest_sha256.into(),
        source_scope_id: source_scope_id.into(),
        stream: row.record.stream(),
        native_key: row.record.native_identity(),
        batch_id: row.batch_id.clone(),
        record_id: row.record_id.clone().ok_or_else(|| crate::locate_error!(invalid()))?,
        payload_sha256,
        representation_version: row.representation_version,
        row_ordinal,
    };
    if !value.is_valid() {
        return Err(crate::locate_error!(invalid()));
    }
    Ok(value)
}
/// Match the supplied canonical record and receipt without repairing the record that a caller will use.
/// This checks structural binding only; the caller must independently authenticate the capture and manifest.
pub(super) fn validate_canonical_record(
    reference: &DiagnosticEvidenceRef,
    source: &CollectionDescription,
    record: &TelemetryRecord,
) -> Result<()> {
    if !reference.is_valid() {
        return Err(crate::locate_error!(invalid()));
    }
    let exported = TelemetryRecord::reconstruct_export(source, &reference.capture, record.clone())?;
    if record != &exported.record || !record.is_valid() {
        return Err(crate::locate_error!(invalid()));
    }
    let exported_bytes = serde_json::to_vec(&exported).map_err(|_| crate::locate_error!(invalid()))?;
    let record_bytes = serde_json::to_vec(record).map_err(|_| crate::locate_error!(invalid()))?;
    if !exported_bytes_end_with_record(&exported_bytes, &record_bytes) {
        return Err(crate::locate_error!(invalid()));
    }
    let payload_sha256 = digest(&exported_bytes);
    if payload_sha256 != reference.payload_sha256
        || from_verified_export(
            source,
            &source.captured_range()?.scope_id,
            &reference.manifest_sha256,
            &exported,
            payload_sha256,
            reference.row_ordinal,
        )? != *reference
    {
        return Err(crate::locate_error!(invalid()));
    }
    Ok(())
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct DiagnosticScope {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub source: String,
    pub population: DiagnosticPopulation,
    pub measurement_scope: crate::MeasurementScope,
    /// A verified native generation, never a collector epoch or a fabricated uptime identity.
    pub native_epoch: Option<String>,
}
impl DiagnosticScope {
    pub fn is_valid(&self) -> bool {
        self.partition.is_valid_for(&self.target)
            && self.population.is_valid()
            && valid_key(&self.source)
            && self.native_epoch.as_deref().is_none_or(valid_key)
            && match &self.partition {
                SourcePartition::Target => true,
                SourcePartition::InstanceLocal { epoch, .. } => epoch == &self.native_epoch,
            }
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        let native =
            (self.target.telemetry_id()?, &self.source, &self.native_epoch, &self.population, self.measurement_scope);
        match &self.partition {
            SourcePartition::Target => digest_value(&native),
            partition => digest_value(&(partition, native)),
        }
    }
    pub fn same_member(&self, other: &Self) -> bool {
        self.is_valid()
            && other.is_valid()
            && self.target.telemetry_id().ok() == other.target.telemetry_id().ok()
            && self.source == other.source
            && self.partition.same_member(&other.partition)
    }
    pub fn from_source(source: &CollectionDescription) -> Result<Self> {
        if !source.partition_is_consistent() {
            return Err(crate::locate_error!(invalid()));
        }
        let Some(frame) = source.observation.activity().filter(|frame| frame.is_valid()) else {
            return originals::scope(source);
        };
        let value = Self {
            target: source.target.clone(),
            partition: source.partition.clone(),
            source: source.source.clone(),
            native_epoch: frame.epoch.clone(),
            population: DiagnosticPopulation::Activity { population: frame.population },
            measurement_scope: frame.scope,
        };
        if !value.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(value)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum DiagnosticLifecycle {
    Active,
    Uncertain,
    Resolved,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum DiagnosticAnalysisStatus {
    Pending,
    Deferred,
    Collecting,
    Partial,
    Analyzed,
    Unresolved,
}
impl DiagnosticAnalysisStatus {
    pub fn needs_work(self) -> bool {
        matches!(self, Self::Pending | Self::Deferred | Self::Collecting | Self::Partial)
    }
}

pub use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum DiagnosticRecoveryProof {
    CompleteScope {
        capture: DiagnosticCaptureRef,
    },
    ObservedHealthySubject {
        observation: Box<DiagnosticEvidenceRef>,
        capture: DiagnosticCaptureRef,
        observed_at: String,
    },
    ReplicationGaugeReturned {
        capture: DiagnosticCaptureRef,
        observed_at: String,
        point: Box<ReplicationPressurePoint>,
    },
    FocusedParticipantGone {
        capture: DiagnosticCaptureRef,
        parent: Box<DiagnosticEvidenceRef>,
    },
}
impl DiagnosticRecoveryProof {
    pub fn capture(&self) -> &DiagnosticCaptureRef {
        match self {
            Self::CompleteScope { capture }
            | Self::ObservedHealthySubject { capture, .. }
            | Self::ReplicationGaugeReturned { capture, .. }
            | Self::FocusedParticipantGone { capture, .. } => capture,
        }
    }
    pub fn observation(&self) -> Option<&DiagnosticEvidenceRef> {
        match self {
            Self::ObservedHealthySubject { observation, .. } => Some(observation),
            Self::ReplicationGaugeReturned { point, .. } => Some(&point.reference),
            _ => None,
        }
    }
    pub fn matches_source(
        &self,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
    ) -> bool {
        if episode.signal.is_capture_point()
            || self.capture() != capture
            || !self.qualifies(&episode.first)
            || !episode.scope.is_valid()
            || source.target.telemetry_id().ok() != episode.scope.target.telemetry_id().ok()
            || source.captured_range().ok().map(|range| range.scope_id).as_deref()
                != Some(capture.source_scope_id.as_str())
        {
            return false;
        }
        match self {
            Self::ObservedHealthySubject { observation, observed_at, .. } => {
                episode.signal.generation_bound_subject() == Some(&observation.native_key)
                    && episode.original_scope_can_resolve(source)
                    && source.observation.snapshot().is_some_and(|snapshot| &snapshot.observed_until == observed_at)
            }
            Self::ReplicationGaugeReturned { observed_at, point, .. } => {
                let Some(trigger) = episode.signal.replication_pressure() else { return false };
                episode.original_scope_can_resolve(source)
                    && replication_scope_complete(source)
                    && source.observation.snapshot().is_some_and(|header| {
                        &header.observed_until == observed_at
                            && ObservationBounds::new(&episode.last_seen_at, &header.observed_from).is_some()
                    })
                    && trigger.gauge.accepts_identity(&point.reference.native_key)
            }
            Self::CompleteScope { .. } if matches!(episode.signal, DiagnosticSignal::OriginalObservation { .. }) => {
                episode.signal.generation_bound_subject().is_none()
                    && episode.signal.replication_pressure().is_none()
                    && episode.original_scope_can_resolve(source)
            }
            Self::CompleteScope { .. } => source.observation.activity().is_some_and(|snapshot| {
                snapshot.is_valid()
                    && ObservationBounds::new(&episode.last_seen_at, &snapshot.at).is_some()
                    && DiagnosticScope::from_source(source)
                        .is_ok_and(|scope| scope.key().ok() == episode.scope.key().ok())
                    && diagnostic_baseline_can_resolve(
                        &episode.scope,
                        snapshot.coverage.state,
                        snapshot.coverage.complete_scope,
                    )
            }),
            Self::FocusedParticipantGone { parent, .. } => {
                source.observation.focused_page_wait().is_some_and(|result| {
                    result.is_valid()
                        && result.confirms_disappearance(parent, &episode.last_seen_at)
                        && episode.matches_page_wait_focus(&result.focus)
                })
            }
        }
    }
    /// A shared result can establish the original participant's disappearance only through its admitted intent.
    /// The caller authenticates that intent and both original/owner receipts; a manual shared capture is insufficient.
    pub fn matches_source_with_intent(
        &self,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        intent: &DiagnosticInvestigationIntent,
    ) -> bool {
        if !matches!(intent.execution, DiagnosticExecutionBinding::Shared { .. }) {
            return self.matches_source(episode, source, capture);
        }
        let Self::FocusedParticipantGone { parent, .. } = self else {
            return false;
        };
        self.capture() == capture
            && self.qualifies(&episode.first)
            && intent.matches_episode(episode)
            && intent.matches_result_source(source)
            && source.captured_range().ok().map(|range| range.scope_id).as_deref()
                == Some(capture.source_scope_id.as_str())
            && source
                .observation
                .focused_page_wait()
                .is_some_and(|result| result.confirms_disappearance(parent, &episode.last_seen_at))
    }
    fn qualifies(&self, original: &DiagnosticEvidenceRef) -> bool {
        self.capture().is_valid()
            && match self {
                Self::CompleteScope { capture } => capture.source_scope_id == original.source_scope_id,
                Self::ObservedHealthySubject { capture, observed_at, observation } => {
                    capture.source_scope_id == original.source_scope_id
                        && capture != &original.capture_ref()
                        && observation.is_valid()
                        && observation.capture_ref() == *capture
                        && observation.native_key == original.native_key
                        && canonical_time(observed_at).is_ok()
                }
                Self::ReplicationGaugeReturned { capture, observed_at, point } => {
                    capture.source_scope_id == original.source_scope_id
                        && canonical_time(observed_at).is_ok()
                        && exact_counter(&point.value)
                        && point.reference.is_valid()
                        && point.reference.capture_ref() == *capture
                }
                Self::FocusedParticipantGone { parent, .. } => {
                    parent.is_valid()
                        && parent.source_scope_id == original.source_scope_id
                        && matches!(&parent.native_key, NativeRecordIdentity::Activity(_))
                        && parent.native_key == original.native_key
                }
            }
    }
}

/// The implemented native questions retain typed evidence; hashes are storage indexes, never diagnostic policy.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner, validate = Self::validate_admission_source)]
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
    RequestMemory {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
    },
    CompilationAdmission {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
    },
    WorkerStarvation {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
    },
    /// An affected native request, not proof that this query caused the service's log-rate limit.
    LogRateGovernance {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
    },
    ClientResultOutput {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
    },
    TransactionMetadataWait {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
        mechanism: TransactionMetadataWait,
    },
    PageWait {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
        resource: crate::ObservedWaitResource,
    },
    /// One actual retained parallel-task wait. Its page receipt, not a reused task address, identifies the point.
    PageTaskWait {
        key: ActivityKey,
        statement_identity: NativeIdentity,
        parent: Box<DiagnosticEvidenceRef>,
        page: Box<DiagnosticEvidenceRef>,
        task: Box<MssqlPageTaskWait>,
        database_writable: bool,
    },
}
impl DiagnosticSignal {
    fn admission_owner(&self) -> Option<crate::EngineId> {
        match self {
            Self::RequestMemory { .. }
            | Self::CompilationAdmission { .. }
            | Self::WorkerStarvation { .. }
            | Self::LogRateGovernance { .. }
            | Self::PageWait { .. }
            | Self::PageTaskWait { .. } => Some(crate::engines::admission_ids::MSSQL),
            Self::TransactionMetadataWait { .. } => Some(crate::engines::admission_ids::POSTGRES),
            Self::OriginalObservation { .. }
            | Self::Activity { .. }
            | Self::LockWait { .. }
            | Self::ClientResultOutput { .. } => None,
        }
    }

    fn validate_admission_source(
        &self,
        visitor: &mut crate::OwnerVisitor<'_, crate::EngineId>,
    ) -> crate::OwnerWalkResult {
        if matches!(self, Self::ClientResultOutput { .. }) {
            use culprit_model::engine_owners::SourceCheck;
            static CLIENT_OUTPUT: SourceCheck<crate::EngineId> =
                SourceCheck { name: "client result output", check: DiagnosticSignal::source_produces_client_output };
            visitor.check_admitted_source(&CLIENT_OUTPUT)?;
        }
        Ok(())
    }

    fn source_produces_client_output(id: &crate::EngineId) -> bool {
        crate::engines::native_spec_for_id(id).client_result_output_wait_type().is_some()
    }

    pub fn is_valid(&self) -> bool {
        self.activity_key().is_none_or(ActivityKey::is_valid)
            && match self {
                Self::OriginalObservation { condition, native_key } => condition.accepts_identity(native_key),
                Self::Activity { policy, .. } => policy.validate().is_ok(),
                Self::LockWait { key } => key.request.is_some(),
                Self::RequestMemory { key, statement_identity }
                | Self::LogRateGovernance { key, statement_identity }
                | Self::ClientResultOutput { key, statement_identity }
                | Self::TransactionMetadataWait { key, statement_identity, .. }
                | Self::CompilationAdmission { key, statement_identity }
                | Self::WorkerStarvation { key, statement_identity } => {
                    key.request.is_some() && statement_identity.as_ref().is_none_or(NativeIdentity::is_valid)
                }
                Self::PageTaskWait { .. } => self.is_valid_task_wait(),
                Self::PageWait { key, statement_identity, resource } => {
                    key.request.is_some()
                        && statement_identity.as_ref().is_none_or(NativeIdentity::is_valid)
                        && resource.is_valid()
                        && matches!(
                            resource.kind,
                            crate::WaitResourceKind::MemoryPage | crate::WaitResourceKind::PageIo
                        )
                }
            }
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        match self {
            Self::OriginalObservation {
                condition:
                    DiagnosticOriginalCondition::Provider { incident: ProviderIncident::ReplicationPressure { trigger } },
                ..
            } => digest_value(&(
                "diagnostic-replication-pressure-v1",
                trigger.gauge,
                &trigger.binding,
                trigger.database_writable,
            )),
            Self::OriginalObservation {
                condition: condition @ DiagnosticOriginalCondition::MssqlQueryHistory { .. },
                ..
            } => digest_value(&("diagnostic-original-history-population-v1", condition)),
            Self::OriginalObservation {
                condition:
                    condition @ DiagnosticOriginalCondition::Provider {
                        incident: ProviderIncident::TimescaleJobFailed { .. },
                    },
                ..
            } => digest_value(&("diagnostic-timescale-run-v1", condition)),
            Self::OriginalObservation { condition: condition @ DiagnosticOriginalCondition::ClickHouse(_), .. }
                if condition.groups_originals() =>
            {
                digest_value(&("diagnostic-clickhouse-subject-v1", condition))
            }
            _ => digest_value(&("diagnostic-signal-v1", self)),
        }
    }
    pub fn activity_key(&self) -> Option<&ActivityKey> {
        match self {
            Self::OriginalObservation { .. } => None,
            Self::Activity { key, .. }
            | Self::LockWait { key }
            | Self::PageWait { key, .. }
            | Self::PageTaskWait { key, .. }
            | Self::RequestMemory { key, .. }
            | Self::LogRateGovernance { key, .. }
            | Self::ClientResultOutput { key, .. }
            | Self::TransactionMetadataWait { key, .. }
            | Self::CompilationAdmission { key, .. }
            | Self::WorkerStarvation { key, .. } => Some(key),
        }
    }
    fn matches_reference(&self, reference: &DiagnosticEvidenceRef) -> bool {
        match self {
            Self::PageTaskWait { page, .. } => page.as_ref() == reference,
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
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner, validate = Self::validate_admission_structure)]
pub struct DiagnosticEpisode {
    pub id: String,
    pub scope: DiagnosticScope,
    pub signal: DiagnosticSignal,
    /// Exact decimal revision. A state transition cannot silently overwrite a previous revision.
    pub revision: String,
    pub lifecycle: DiagnosticLifecycle,
    pub analysis: DiagnosticAnalysisStatus,
    pub report: Option<DiagnosticReport>,
    /// Finite independently owed questions never replace the completed waiter/gateway answer.
    pub source_reads: SourceReadStages,
    pub issue: Option<DiagnosticAnalysisIssue>,
    pub first_seen_at: String,
    pub last_seen_at: String,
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
    fn admission_owner(&self) -> Option<crate::EngineId> {
        Some(self.scope.target.engine())
    }

    fn validate_admission_structure(
        &self,
        visitor: &mut crate::OwnerVisitor<'_, crate::EngineId>,
    ) -> crate::OwnerWalkResult {
        let needs_validation =
            matches!(self.signal, DiagnosticSignal::ClientResultOutput { .. }) || !self.source_reads.is_empty();
        visitor.check_integrity(!needs_validation || self.is_valid())
    }

    pub fn is_valid(&self) -> bool {
        self.envelope_is_valid()
            && self.source_reads.is_valid()
            && self.source_reads.iter().all(|stage| stage.matches_episode(self))
    }

    fn envelope_is_valid(&self) -> bool {
        valid_digest(&self.id)
            && self.investigation_event.as_deref().is_none_or(valid_digest)
            && self.scope.is_valid()
            && self.signal.is_valid()
            && self.client_output_source_matches()
            && self.task_point_is_consistent()
            && self.original_point_is_consistent()
            && [&self.first, &self.latest]
                .into_iter()
                .chain(self.peak.iter())
                .all(|reference| self.signal.matches_reference(reference))
            && positive(&self.revision).is_some()
            && ObservationBounds::new(&self.first_seen_at, &self.last_seen_at).is_some()
            && [&self.first, &self.latest].into_iter().chain(self.peak.iter()).all(DiagnosticEvidenceRef::is_valid)
            && self.expected_id().is_ok_and(|expected| expected == self.id)
            && self.peak.as_ref().is_none_or(|peak| peak.source_scope_id == self.first.source_scope_id)
            && self.latest.source_scope_id == self.first.source_scope_id
            && (self.analysis != DiagnosticAnalysisStatus::Analyzed || self.report.is_some())
            && (!matches!(self.analysis, DiagnosticAnalysisStatus::Deferred | DiagnosticAnalysisStatus::Unresolved)
                || self.issue.is_some())
            && self.report.as_ref().is_none_or(|report| {
                report.is_valid()
                    && report.original_verdict().is_none_or(|verdict| verdict.applies_to(&self.signal))
                    && matches!(
                        (&self.signal, report),
                        (DiagnosticSignal::OriginalObservation { .. }, DiagnosticReport::OriginalObservation { .. })
                            | (DiagnosticSignal::LockWait { .. }, DiagnosticReport::Blocking { .. })
                            | (DiagnosticSignal::PageWait { .. }, DiagnosticReport::PageWait { .. })
                            | (DiagnosticSignal::PageWait { .. }, DiagnosticReport::PageWaitWriters { .. })
                            | (DiagnosticSignal::PageTaskWait { .. }, DiagnosticReport::PageTaskHolders { .. })
                            | (DiagnosticSignal::RequestMemory { .. }, DiagnosticReport::RequestMemory { .. })
                            | (
                                DiagnosticSignal::CompilationAdmission { .. },
                                DiagnosticReport::CompilationAdmission { .. }
                            )
                            | (
                                DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. },
                                DiagnosticReport::CurrentRequestWork { .. }
                            )
                    )
            })
            && match (&self.lifecycle, &self.recovery) {
                (DiagnosticLifecycle::Resolved, Some(proof)) => {
                    proof.qualifies(&self.first)
                        && match (self.signal.replication_pressure(), proof) {
                            (Some(trigger), DiagnosticRecoveryProof::ReplicationGaugeReturned { point, .. }) => {
                                trigger.gauge.accepts_identity(&point.reference.native_key)
                                    && point
                                        .value
                                        .parse::<u64>()
                                        .ok()
                                        .zip(trigger.baseline.value.parse::<u64>().ok())
                                        .is_some_and(|(now, baseline)| now <= baseline)
                            }
                            (Some(_), _) | (None, DiagnosticRecoveryProof::ReplicationGaugeReturned { .. }) => false,
                            _ => true,
                        }
                        && match (self.signal.generation_bound_subject(), proof) {
                            (
                                Some(subject),
                                DiagnosticRecoveryProof::ObservedHealthySubject { observation, observed_at, .. },
                            ) => {
                                subject == &observation.native_key
                                    && ObservationBounds::new(&self.last_seen_at, observed_at).is_some()
                            }
                            (Some(_), _) | (None, DiagnosticRecoveryProof::ObservedHealthySubject { .. }) => false,
                            (None, _) => self.scope.native_epoch.is_some(),
                        }
                        && self.scope.partition.is_qualified()
                }
                (DiagnosticLifecycle::Active | DiagnosticLifecycle::Uncertain, None) => true,
                _ => false,
            }
    }

    fn client_output_source_matches(&self) -> bool {
        if !matches!(self.signal, DiagnosticSignal::ClientResultOutput { .. }) {
            return true;
        }
        // The native prerequisite of a later source read is validated when that receipt is reopened.
        self.report.is_none()
            && self.source_reads.len() <= super::source_read::MAX_SOURCE_READ_STAGES
            && super::identity::activity_receipt_scope_id(&self.scope).as_deref()
                == Some(self.first.source_scope_id.as_str())
    }

    pub fn start(
        scope: DiagnosticScope,
        signal: DiagnosticSignal,
        observed_at: String,
        evidence: DiagnosticEvidenceRef,
    ) -> Result<Self> {
        let id = digest_value(&("diagnostic-episode-v1", scope.key()?, &signal, evidence.key()?))?;
        let lifecycle =
            if signal.is_capture_point() { DiagnosticLifecycle::Uncertain } else { DiagnosticLifecycle::Active };
        let value = Self {
            id,
            scope,
            signal,
            revision: "1".into(),
            lifecycle,
            analysis: DiagnosticAnalysisStatus::Pending,
            report: None,
            source_reads: SourceReadStages::new(),
            issue: None,
            first_seen_at: observed_at.clone(),
            last_seen_at: observed_at,
            first: evidence.clone(),
            peak: None,
            latest: evidence,
            recovery: None,
            investigation_event: None,
        };
        if !value.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(value)
    }
    pub fn expected_id(&self) -> Result<String> {
        digest_value(&("diagnostic-episode-v1", self.scope.key()?, &self.signal, self.first.key()?))
    }
    /// Bind a focused question to this episode's native participant, statement, resource and original scope.
    /// The caller separately authenticates the focus's original row through its exact evidence receipt.
    pub fn matches_page_wait_focus(&self, focus: &ActivityWaitFocus) -> bool {
        self.is_valid()
            && focus.is_valid()
            && matches!(&self.signal, DiagnosticSignal::PageWait { key, statement_identity, resource }
                if *key == focus.participant().original.key
                    && statement_identity.as_ref() == Some(&focus.participant().statement_identity)
                    && *resource == focus.resource)
            && self.scope.source == focus.participant().source
            && self.scope.native_epoch.as_deref() == Some(focus.participant().epoch.as_str())
            && self.scope.partition == focus.participant().partition
            && self.scope.target.telemetry_id().ok() == focus.participant().target.telemetry_id().ok()
            && self.first.source_scope_id == focus.participant().parent.source_scope_id
            && ObservationBounds::new(&self.first_seen_at, &self.last_seen_at)
                .is_some_and(|bounds| bounds.contains(&focus.participant().original_observed_at))
    }
    pub fn matches_focus(&self, focus: &DiagnosticFocus) -> bool {
        match focus {
            DiagnosticFocus::RecordedExecution { focus } => {
                self.is_valid()
                    && focus.is_valid()
                    && self.scope == focus.scope
                    && self.first == focus.parent
                    && self.signal.recorded_execution_selector() == Some(focus.selector())
            }
            DiagnosticFocus::SourceRead { focus } => {
                self.is_valid()
                    && self
                        .source_reads
                        .get_focus(focus)
                        .is_some_and(|stage| stage.focus == **focus && stage.matches_episode(self))
            }
            DiagnosticFocus::Blocking { focus } => self.matches_blocking_focus(focus),
            DiagnosticFocus::CurrentRequestWork { focus } => self.matches_current_request_work_focus(focus),
            DiagnosticFocus::Mssql(focus) => focus.matches_episode_focus(self),
        }
    }
    pub fn matches_page_wait_writer_focus(&self, focus: &PageWaitWriterFocus) -> bool {
        self.matches_page_wait_focus(&focus.waiter)
            && focus.is_valid()
            && match &self.report {
                Some(DiagnosticReport::PageWait { observation, .. }) => *observation == focus.page,
                Some(DiagnosticReport::PageWaitWriters { page, candidates, .. }) => {
                    page.as_ref() == &focus.page
                        && candidates.iter().eq(focus.candidates.iter().map(|candidate| &candidate.parent))
                }
                _ => false,
            }
    }
    pub fn matches_request_memory_focus(&self, focus: &ActivityRequestFocus) -> bool {
        self.matches_request_origin(focus)
            && focus.is_request_memory_focus()
            && matches!(&self.signal, DiagnosticSignal::RequestMemory { key, statement_identity }
                if *key == focus.original.key && statement_identity.as_ref() == Some(&focus.statement_identity))
    }
    pub fn matches_compilation_admission_focus(&self, focus: &ActivityRequestFocus) -> bool {
        self.matches_request_origin(focus)
            && focus.is_compilation_admission_focus()
            && matches!(&self.signal, DiagnosticSignal::CompilationAdmission { key, statement_identity }
                if *key == focus.original.key && statement_identity.as_ref() == Some(&focus.statement_identity))
    }
    pub(super) fn matches_request_origin(&self, focus: &ActivityRequestFocus) -> bool {
        self.is_valid() && self.matches_recorded_request_origin(focus)
    }
    /// Stage validation reuses the native-origin comparisons without recursively validating the episode.
    pub(super) fn matches_recorded_request_origin(&self, focus: &ActivityRequestFocus) -> bool {
        focus.is_valid()
            && self.signal.activity_key() == Some(&focus.original.key)
            && self.scope.source == focus.source
            && self.scope.native_epoch.as_deref() == Some(focus.epoch.as_str())
            && self.scope.partition == focus.partition
            && self.scope.target.telemetry_id().ok() == focus.target.telemetry_id().ok()
            && self.first.source_scope_id == focus.parent.source_scope_id
            && ObservationBounds::new(&self.first_seen_at, &self.last_seen_at)
                .is_some_and(|bounds| bounds.contains(&focus.original_observed_at))
    }
    pub fn retained_in_checkpoint(&self) -> bool {
        let owed = self.has_owed_question();
        if self.signal.is_capture_point() { owed } else { self.lifecycle != DiagnosticLifecycle::Resolved || owed }
    }
}

/// Closed original compiler context. It contains bounded receipts only, never SQL, Activity frames, or history rows.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct CompilationAdmissionReport {
    pub observation: DiagnosticEvidenceRef,
    pub gateways: Vec<DiagnosticEvidenceRef>,
}
impl CompilationAdmissionReport {
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.observation).chain(&self.gateways)
    }
    pub fn matches_input<'a>(
        &self,
        source: &CollectionDescription,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
    ) -> bool {
        use culprit_mssql::operations::compiler_receipts::{CompilerInput, agrees_with_report};

        let Some(result) = source.observation.focused_compilation_admission() else { return false };
        let rows = rows.into_iter().take(MAX_FOCUSED_COMPILER_GATEWAYS + 2).collect::<Vec<_>>();
        if !self.is_valid()
            || rows.len() != self.gateways.len() + 1
            || !result.matches_observations(rows.iter().map(|(_, row)| *row))
        {
            return false;
        }
        let receipts = rows.into_iter().map(|(receipt, row)| {
            let role =
                if row.body.compiler_waiter().is_some() { CompilerInput::Waiter } else { CompilerInput::Gateway };
            (receipt, role)
        });
        agrees_with_report(&self.observation, &self.gateways, receipts, |receipt| receipt.key().ok())
    }
    pub fn is_valid(&self) -> bool {
        self.gateways.len() <= MAX_FOCUSED_COMPILER_GATEWAYS
            && unique_references(&self.gateways)
            && !self.gateways.contains(&self.observation)
            && self.references().all(|reference| {
                reference.is_valid()
                    && reference.stream == TelemetryStream::OperationalSamples
                    && matches!(reference.native_key, NativeRecordIdentity::Operational { .. })
                    && reference.capture_ref() == self.observation.capture_ref()
            })
    }
}

/// A typed reference to a durable result keeps rendering language-neutral and avoids copying native evidence.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
    PageWait {
        observation: DiagnosticEvidenceRef,
        blocking_contexts: Vec<DiagnosticEvidenceRef>,
    },
    PageWaitWriters {
        observation: DiagnosticEvidenceRef,
        page: Box<DiagnosticEvidenceRef>,
        candidates: Vec<DiagnosticEvidenceRef>,
        blocking_contexts: Vec<DiagnosticEvidenceRef>,
    },
    PageTaskHolders {
        observation: DiagnosticEvidenceRef,
        page: Box<DiagnosticEvidenceRef>,
        parent: Box<DiagnosticEvidenceRef>,
    },
    RequestMemory {
        observation: DiagnosticEvidenceRef,
        peers: Vec<DiagnosticEvidenceRef>,
    },
    CompilationAdmission {
        report: Box<CompilationAdmissionReport>,
    },
    CurrentRequestWork {
        observation: DiagnosticEvidenceRef,
    },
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
        match (self, &source.observation, &row.record) {
            (Self::OriginalObservation { observation, verdict, .. }, _, record) => {
                observation == &episode.latest
                    && episode.original_observation_matches(source, record)
                    && verdict.is_none_or(|reason| {
                        OriginalObservationVerdict::from_record(&episode.signal, source, record) == Some(reason)
                    })
            }
            (
                Self::Blocking { .. },
                SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. },
                TelemetryRecord::Activity(point),
            ) => {
                episode.matches_blocking_focus(&result.focus)
                    && result.binding == FocusedRequestBinding::Matched
                    && point.key == result.focus.original.key
                    && result.accepts_row(point)
            }
            (
                Self::CurrentRequestWork { .. },
                SourceObservation::Snapshot {
                    snapshot,
                    header:
                        Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: Some(_), result })),
                    scope: None,
                },
                TelemetryRecord::Operational(crate::Observation { body: crate::ObservationBody::Engine(fact), .. }),
            ) if fact.is_current_request_work() => {
                result.focus.as_deref().is_some_and(|focus| episode.matches_current_request_work_focus(focus))
                    && result.binding == FocusedRequestBinding::Matched
                    && fact.fits_current_request_work_source(source)
                    && (episode.analysis != DiagnosticAnalysisStatus::Analyzed
                        || snapshot.coverage_state().is_ok_and(|state| state == crate::SourceState::Collected))
            }
            (_, _, TelemetryRecord::Operational(point)) => self.matches_focused_observation(episode, source, point),
            _ => false,
        }
    }

    fn matches_focused_observation(
        &self,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        row: &crate::Observation,
    ) -> bool {
        match self {
            Self::PageWaitWriters { .. } | Self::PageTaskHolders { .. } => {
                self.matches_page_result(Some(episode), source, row)
            }
            Self::CompilationAdmission { .. } => {
                source.observation.focused_compilation_admission().is_some_and(|result| {
                    row.body.compiler_waiter().is_some()
                        && episode.matches_compilation_admission_focus(&result.focus)
                        && result.focus.matches_capture_scope(source)
                        && result.accepts_observation(row)
                })
            }
            Self::PageWait { .. } => source.observation.focused_page_wait().is_some_and(|result| {
                let Some(page) = row.body.page_wait() else { return false };
                episode.matches_page_wait_focus(&result.focus)
                    && result.focus.matches_capture_scope(source)
                    && result.accepts_observation(page)
            }),
            Self::RequestMemory { .. } => {
                source.observation.focused_request_memory_result().is_some_and(|(_, result)| {
                    let Some(grant) = row.body.execution_grant() else { return false };
                    episode.matches_request_memory_focus(&result.focus)
                        && result.focus.matches_capture_scope(source)
                        && result.is_subject(grant)
                })
            }
            _ => false,
        }
    }

    fn matches_page_result(
        &self,
        episode: Option<&DiagnosticEpisode>,
        source: &CollectionDescription,
        row: &crate::Observation,
    ) -> bool {
        use culprit_mssql::page_wait_blocking::agrees_with_originals;

        match self {
            Self::PageWaitWriters { page, candidates, .. } => {
                let (Some(focus), Some(point)) =
                    (source.observation.page_wait_writer_focus(), row.body.page_wait_writers())
                else {
                    return false;
                };
                episode.is_none_or(|episode| episode.matches_page_wait_writer_focus(focus))
                    && agrees_with_originals(
                        page.as_ref(),
                        candidates,
                        &focus.page,
                        focus.candidates.iter().map(|candidate| &candidate.parent),
                    )
                    && source.snapshot_read_context().is_ok_and(|context| focus.accepts_observation(&context, point))
            }
            Self::PageTaskHolders { page, parent, .. } => {
                let (Some(focus), Some(point)) =
                    (source.observation.page_task_holder_focus(), row.body.page_task_holders())
                else {
                    return false;
                };
                episode.is_none_or(|episode| episode.matches_page_task_holder_focus(focus))
                    && agrees_with_originals(
                        page.as_ref(),
                        std::slice::from_ref(parent.as_ref()),
                        &focus.page,
                        std::iter::once(&focus.participant.parent),
                    )
                    && source.snapshot_read_context().is_ok_and(|context| focus.accepts_observation(&context, point))
            }
            _ => false,
        }
    }

    fn selected_observation<'a>(
        &self,
        source: &CollectionDescription,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
    ) -> Option<&'a crate::Observation> {
        let mut rows = rows.into_iter();
        let (reference, row) = rows.next()?;
        (self.is_valid()
            && source.observation.covers_request()
            && source.observation.snapshot().is_some_and(|snapshot| snapshot.records == 1)
            && rows.next().is_none()
            && reference == self.evidence())
        .then_some(row)
    }

    pub fn evidence(&self) -> &DiagnosticEvidenceRef {
        match self {
            Self::OriginalObservation { observation, .. }
            | Self::Blocking { observation, .. }
            | Self::PageWait { observation, .. }
            | Self::PageWaitWriters { observation, .. }
            | Self::PageTaskHolders { observation, .. }
            | Self::RequestMemory { observation, .. }
            | Self::CurrentRequestWork { observation } => observation,
            Self::CompilationAdmission { report } => &report.observation,
        }
    }
    /// Every raw row used by this explanation participates in pinning, validation and immutable history.
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        let (page, secondary, contexts) = match self {
            Self::Blocking { participants, .. } => (None, participants.as_slice(), &[][..]),
            Self::PageWait { blocking_contexts, .. } => (None, blocking_contexts.as_slice(), &[][..]),
            Self::PageWaitWriters { page, candidates, blocking_contexts, .. } => {
                (Some(page.as_ref()), candidates.as_slice(), blocking_contexts.as_slice())
            }
            Self::PageTaskHolders { page, parent, .. } => {
                (Some(page.as_ref()), std::slice::from_ref(parent.as_ref()), &[][..])
            }
            Self::RequestMemory { peers, .. } => (None, peers.as_slice(), &[][..]),
            Self::CompilationAdmission { report } => (None, report.gateways.as_slice(), &[][..]),
            Self::OriginalObservation { peers, .. } => (None, peers.as_slice(), &[][..]),
            Self::CurrentRequestWork { .. } => (None, &[][..], &[][..]),
        };
        let mut seen = Vec::new();
        std::iter::once(self.evidence()).chain(page).chain(secondary).chain(contexts).filter(move |reference| {
            if seen.contains(reference) {
                false
            } else {
                seen.push(*reference);
                true
            }
        })
    }
    pub fn is_valid(&self) -> bool {
        let mut unique = BTreeSet::new();
        self.reference_roles_are_valid()
            && self.references().count() <= MAX_DIAGNOSTIC_INPUTS
            && self.references().all(|reference| reference.key().is_ok_and(|key| unique.insert(key)))
            && match self {
                Self::Blocking { .. } => matches!(self.evidence().native_key, NativeRecordIdentity::Activity(_)),
                Self::OriginalObservation { .. } => matches!(
                    self.evidence().native_key,
                    NativeRecordIdentity::Operational { .. }
                        | NativeRecordIdentity::Replication { .. }
                        | NativeRecordIdentity::Runtime(_)
                        | NativeRecordIdentity::Deadlock { .. }
                ),
                _ => matches!(self.evidence().native_key, NativeRecordIdentity::Operational { .. }),
            }
    }

    fn reference_roles_are_valid(&self) -> bool {
        match self {
            Self::Blocking { participants, .. } => {
                self.evidence().stream == TelemetryStream::ActivityObservations
                    && participants.len() < MAX_BLOCKING_PARTICIPANTS as usize
                    && unique_references(participants)
                    && participants.iter().all(|reference| {
                        reference.stream == TelemetryStream::ActivityObservations
                            && matches!(reference.native_key, NativeRecordIdentity::Activity(_))
                            && reference.capture_ref() == self.evidence().capture_ref()
                            && reference != self.evidence()
                    })
            }
            Self::OriginalObservation { peers, .. } => {
                peers.len() < MAX_DIAGNOSTIC_INPUTS
                    && unique_references(peers)
                    && !peers.contains(self.evidence())
                    && peers.iter().all(|peer| {
                        peer.capture_ref() == self.evidence().capture_ref() && peer.stream == self.evidence().stream
                    })
            }
            Self::CurrentRequestWork { .. } => true,
            Self::PageWait { blocking_contexts, .. } => {
                blocking_contexts.len() <= crate::page_wait_report::MAX_PAGE_WAIT_BLOCKING_CONTEXTS
                    && unique_references(blocking_contexts)
                    && blocking_contexts
                        .iter()
                        .all(|reference| reference.stream == TelemetryStream::ActivityObservations)
            }
            Self::PageWaitWriters { page, candidates, blocking_contexts, .. } => {
                page.stream == TelemetryStream::OperationalSamples
                    && matches!(page.native_key, NativeRecordIdentity::Operational { .. })
                    && page.as_ref() != self.evidence()
                    && (1..=MAX_PAGE_WAIT_WRITER_CANDIDATES).contains(&candidates.len())
                    && unique_references(candidates)
                    && blocking_contexts.len() <= crate::page_wait_report::MAX_PAGE_WAIT_BLOCKING_CONTEXTS
                    && unique_references(blocking_contexts)
                    && candidates.iter().chain(blocking_contexts).all(|reference| {
                        reference.stream == TelemetryStream::ActivityObservations
                            && reference.capture_ref() == candidates[0].capture_ref()
                    })
            }
            Self::PageTaskHolders { page, parent, .. } => {
                page.stream == TelemetryStream::OperationalSamples
                    && matches!(page.native_key, NativeRecordIdentity::Operational { .. })
                    && parent.stream == TelemetryStream::ActivityObservations
                    && matches!(parent.native_key, NativeRecordIdentity::Activity(_))
                    && page.as_ref() != self.evidence()
                    && parent.as_ref() != self.evidence()
            }
            Self::CompilationAdmission { report } => report.is_valid(),
            Self::RequestMemory { peers, .. } => {
                peers.len() < MAX_DIAGNOSTIC_INPUTS
                    && unique_references(peers)
                    && !peers.contains(self.evidence())
                    && peers.iter().all(|reference| {
                        reference.capture_ref() == self.evidence().capture_ref()
                            && matches!(reference.native_key, NativeRecordIdentity::Operational { .. })
                    })
            }
        }
    }

    /// The writer point contains one complete admitted roster. Original page and Activity receipts are separate
    /// immutable prerequisites and must also be authenticated by the writer/recovery owner.
    pub fn matches_writer_input<'a>(
        &self,
        source: &CollectionDescription,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
    ) -> bool {
        matches!(self, Self::PageWaitWriters { .. })
            && self.selected_observation(source, rows).is_some_and(|row| self.matches_page_result(None, source, row))
    }

    pub fn matches_task_holder_input<'a>(
        &self,
        source: &CollectionDescription,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
    ) -> bool {
        matches!(self, Self::PageTaskHolders { .. })
            && self.selected_observation(source, rows).is_some_and(|row| self.matches_page_result(None, source, row))
    }

    pub fn matches_compiler_admission_input<'a>(
        &self,
        source: &CollectionDescription,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
    ) -> bool {
        let Self::CompilationAdmission { report } = self else { return false };
        report.matches_input(source, rows)
    }

    /// A focused grant report retains every declared raw participant from the same authenticated input.
    pub fn matches_request_memory_input<'a>(
        &self,
        source: &CollectionDescription,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a ExecutionGrantObservation)>,
    ) -> bool {
        let Self::RequestMemory { observation, peers } = self else { return false };
        let Some((_, result)) = source.observation.focused_request_memory_result() else { return false };
        let rows = rows.into_iter().collect::<Vec<_>>();
        let mut references = BTreeSet::new();
        self.is_valid()
            && rows.len() == peers.len() + 1
            && result.matches_observations(rows.iter().map(|(_, row)| *row))
            && rows.iter().all(|(reference, row)| {
                reference.key().is_ok_and(|key| references.insert(key))
                    && if result.is_subject(row) { *reference == observation } else { peers.contains(reference) }
            })
    }

    pub fn matches_current_request_work_input<'a>(
        &self,
        source: &CollectionDescription,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
    ) -> bool {
        let Self::CurrentRequestWork { observation } = self else { return false };
        let Some((_, snapshot, result)) = source.observation.current_request_work_result() else { return false };
        let mut rows = rows.into_iter();
        let Some((reference, row)) = rows.next() else { return false };
        self.is_valid()
            && source.observation.covers_request()
            && snapshot.records == 1
            && result.binding == FocusedRequestBinding::Matched
            && snapshot.accepts(TelemetryStream::OperationalSamples, &row.source)
            && result.focus.as_deref().is_some_and(ActivityRequestFocus::is_current_request_work_focus)
            && rows.next().is_none()
            && reference == observation
            && row.is_valid()
            && matches!(&row.body, crate::ObservationBody::Engine(fact) if fact.fits_current_request_work_source(source))
    }
}

fn unique_references(references: &[DiagnosticEvidenceRef]) -> bool {
    let mut unique = BTreeSet::new();
    references.iter().all(|reference| reference.key().is_ok_and(|key| unique.insert(key)))
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct DiagnosticRevision {
    pub id: String,
    pub controller_version: u32,
    pub episode: DiagnosticEpisode,
    pub previous_revision: Option<String>,
    pub inputs: Vec<DiagnosticEvidenceRef>,
    pub analyzed_at: String,
    /// Present only when this transition installs a new immutable investigation event.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub investigation: Option<Box<DiagnosticInvestigationEvent>>,
}
impl DiagnosticRevision {
    pub fn is_valid(&self) -> bool {
        let revision = positive(&self.episode.revision);
        let previous = self.previous_revision.as_deref().and_then(positive);
        let ordered = match (revision, previous, &self.previous_revision) {
            (Some(1), None, None) => true,
            (Some(now), Some(before), Some(_)) => before.checked_add(1) == Some(now),
            _ => false,
        };
        let mut unique = BTreeSet::new();
        self.controller_version > 0
            && self.episode.is_valid()
            && ordered
            && valid_utc_instant(&self.analyzed_at)
            && !self.inputs.is_empty()
            && self.inputs.len() <= MAX_DIAGNOSTIC_INPUTS
            && self.inputs.iter().all(|reference| reference.key().is_ok_and(|key| unique.insert(key)))
            && self
                .episode
                .recovery
                .as_ref()
                .and_then(DiagnosticRecoveryProof::observation)
                .is_none_or(|reference| self.inputs.contains(reference))
            && self.episode.signal.references().all(|reference| self.inputs.contains(reference))
            && self.episode.source_reads.iter().all(|stage| {
                stage.focus.references().all(|reference| self.inputs.contains(reference))
                    && match &stage.state {
                        SourceReadStageState::Answered { answer } => {
                            answer.references().all(|reference| self.inputs.contains(reference))
                        }
                        _ => true,
                    }
            })
            && self.investigation.as_ref().is_none_or(|event| {
                event.matches_episode(&self.episode)
                    && event.key().ok().as_deref() == self.episode.investigation_event.as_deref()
                    && event.intent.focus.references().all(|reference| self.inputs.contains(reference))
                    && match &event.intent.execution {
                        DiagnosticExecutionBinding::Database | DiagnosticExecutionBinding::NativeRead { .. } => true,
                        DiagnosticExecutionBinding::Shared { owner } => self.inputs.contains(owner),
                    }
            })
            && (self.previous_revision.is_some()
                || self.investigation.is_some()
                || self.episode.investigation_event.is_none())
            && (self.episode.analysis != DiagnosticAnalysisStatus::Analyzed || self.episode.report.is_some())
            && self.episode.report.as_ref().is_none_or(|report| {
                report.is_valid() && report.references().all(|reference| self.inputs.contains(reference))
            })
            && self.expected_id().is_ok_and(|expected| expected == self.id)
    }
    pub fn expected_id(&self) -> Result<String> {
        digest_value(&(
            "diagnostic-revision-v1",
            self.controller_version,
            &self.episode,
            &self.previous_revision,
            &self.inputs,
            &self.investigation,
        ))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct DiagnosticCheckpoint {
    pub controller_version: u32,
    pub target: CollectionTarget,
    pub input: DiagnosticCaptureRef,
    pub episodes: Vec<DiagnosticEpisode>,
}
impl DiagnosticCheckpoint {
    pub fn is_valid(&self) -> bool {
        let mut ids = BTreeSet::new();
        self.controller_version > 0
            && self.target.is_valid()
            && self.input.is_valid()
            && self.episodes.len() <= MAX_DIAGNOSTIC_EPISODES
            && self.episodes.iter().all(|episode| {
                episode.is_valid()
                    && episode.retained_in_checkpoint()
                    && episode.scope.target.telemetry_id().ok() == self.target.telemetry_id().ok()
                    && ids.insert(&episode.id)
            })
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        digest_value(&("diagnostic-checkpoint-v1", self.target.telemetry_id()?, self.controller_version))
    }
}

/// Bounded recovery-only checkpoint rows; assembly must establish the complete working set before state restoration.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct DiagnosticCheckpointPart {
    pub id: String,
    pub controller_version: u32,
    pub target: CollectionTarget,
    pub input: DiagnosticCaptureRef,
    pub part: u32,
    pub parts: u32,
    pub episodes: Vec<DiagnosticEpisode>,
}
impl DiagnosticCheckpointPart {
    pub fn is_valid(&self) -> bool {
        self.expected_id().is_ok_and(|id| id == self.id)
            && self.parts > 0
            && self.parts <= MAX_DIAGNOSTIC_EPISODES as u32
            && self.part < self.parts
            && (self.parts == 1 || !self.episodes.is_empty())
            && DiagnosticCheckpoint {
                controller_version: self.controller_version,
                target: self.target.clone(),
                input: self.input.clone(),
                episodes: self.episodes.clone(),
            }
            .is_valid()
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(self.id.clone())
    }
    pub fn expected_id(&self) -> Result<String> {
        digest_value(&(
            "diagnostic-checkpoint-part-v1",
            self.target.telemetry_id()?,
            self.controller_version,
            self.part,
        ))
    }
    pub fn assemble(mut parts: Vec<Self>) -> Result<DiagnosticCheckpoint> {
        if parts.is_empty() || parts.len() > MAX_DIAGNOSTIC_EPISODES {
            return Err(crate::locate_error!(invalid()));
        }
        parts.sort_by_key(|part| part.part);
        let first = parts.first().ok_or_else(|| crate::locate_error!(invalid()))?;
        let mut checkpoint = DiagnosticCheckpoint {
            controller_version: first.controller_version,
            target: first.target.clone(),
            input: first.input.clone(),
            episodes: Vec::new(),
        };
        let count = parts.len() as u32;
        for (index, part) in parts.into_iter().enumerate() {
            if !part.is_valid()
                || part.part != index as u32
                || part.parts != count
                || part.controller_version != checkpoint.controller_version
                || part.target != checkpoint.target
                || part.input != checkpoint.input
            {
                return Err(crate::locate_error!(invalid()));
            }
            checkpoint.episodes.extend(part.episodes);
            if checkpoint.episodes.len() > MAX_DIAGNOSTIC_EPISODES {
                return Err(crate::locate_error!(invalid()));
            }
        }
        if !checkpoint.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(checkpoint)
    }
}

/// Only positive evidence is admitted from partial input; unknown visibility cannot clear older episodes.
pub fn diagnostic_baseline_can_resolve(
    scope: &DiagnosticScope,
    source_state: SourceState,
    complete_scope: bool,
) -> bool {
    scope.is_valid()
        && scope.native_epoch.is_some()
        && scope.partition.is_qualified()
        && complete_scope
        && matches!(source_state, SourceState::Collected | SourceState::Empty)
}

pub(super) fn positive(value: &str) -> Option<u64> {
    value.parse::<u64>().ok().filter(|parsed| *parsed > 0 && parsed.to_string() == value)
}
pub(super) fn digest_value(value: &impl Serialize) -> Result<String> {
    serde_json::to_vec(value).map(|bytes| digest(&bytes)).map_err(|_| crate::locate_error!(invalid()))
}
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
