//! One original readable-secondary request asks about native recovery; context never implies blame.
use super::{
    ActivityRequestFocus, BlockingRequestState, CollectionDescription, CollectionStop, Deserialize,
    FocusedRequestBinding, FocusedRequestMembership, NativeActivityIdentity, NativeReadContext, Observation,
    ObservationBounds, Result, Serialize, SnapshotCaptureHeader, SnapshotDataset, SourceContinuity, SourceObservation,
    SourcePartition, SourceReadFocus, SourceReadQuestion, StateSnapshotDescription, StateSourceCoverage, TS,
    TelemetryRecord, digest, focused_request_original_scope_matches,
};
use std::collections::BTreeSet;
mod postgres;
pub use postgres::{
    MAX_RECOVERY_PROCESSES, MAX_RECOVERY_RELATION_EDGES, PostgresReadableSecondaryRecoveryPoint,
    PostgresRecoveryConflictKind, PostgresRecoveryEndpoint, PostgresRecoveryProcess, PostgresRecoveryRelationEdge,
    postgres_recovery_fits_source, postgres_recovery_key, postgres_recovery_source_read,
};
pub(crate) use postgres::{postgres_recovery_matches_answer, postgres_recovery_readers, redact_postgres_recovery};
mod mssql;
pub use culprit_postgres_knowledge::secondary_recovery::{RecoveryConflictChange, RecoveryConflictDeltaGap};
pub use mssql::{MssqlReadableSecondaryRecoveryPoint, MssqlRecoveryEndpoint, MssqlRedoRequest};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum RecoveryReaderRole {
    GrantedRelationHolder,
    NativeRedoBlocker,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct RecoveryReaderEvidence {
    pub session: NativeActivityIdentity,
    pub observed_from: String,
    pub observed_until: String,
    pub role: RecoveryReaderRole,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct ReadableSecondaryRecoveryReport {
    pub source_state: crate::SourceState,
    pub summary: String,
    pub investigation: String,
    pub verify: String,
    pub readers: Vec<RecoveryReaderEvidence>,
    pub conflict_changes: Vec<RecoveryConflictChange>,
    pub limitations: Vec<String>,
}

pub(super) fn recovery_envelope_bounds(
    context: &NativeReadContext,
    focus: &ActivityRequestFocus,
    observed_at: &str,
    checked_until: &str,
    binding: FocusedRequestBinding,
    membership: FocusedRequestMembership,
    request_end: BlockingRequestState,
) -> Option<(ObservationBounds, bool)> {
    let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until)?;
    let valid = context.has_qualified_local_owner()
        && context.database_writable == Some(false)
        && focus.is_valid()
        && focus.database_writable == Some(false)
        && focus.original.key.request.is_some()
        && matches!(
            (binding, membership),
            (FocusedRequestBinding::Matched, FocusedRequestMembership::Observed)
                | (
                    FocusedRequestBinding::ParticipantMissing | FocusedRequestBinding::ParticipantChanged,
                    FocusedRequestMembership::NotObserved
                )
        )
        && focused_request_original_scope_matches(focus, context)
        && ObservationBounds::new(&focus.original_observed_at, &context.observed_from).is_some()
        && ObservationBounds::new(observed_at, checked_until).is_some()
        && bounds.contains(observed_at)
        && bounds.contains(checked_until)
        && if membership == FocusedRequestMembership::Observed {
            matches!(
                request_end,
                BlockingRequestState::SameStatement | BlockingRequestState::Missing | BlockingRequestState::Changed
            )
        } else {
            request_end == BlockingRequestState::NotRead
        };
    valid.then_some((
        bounds,
        membership == FocusedRequestMembership::Observed && binding == FocusedRequestBinding::Matched,
    ))
}

pub(super) fn dedup_readers(mut readers: Vec<RecoveryReaderEvidence>) -> Vec<RecoveryReaderEvidence> {
    let mut seen = BTreeSet::new();
    readers.retain(|reader| seen.insert((reader.session.id.clone(), reader.session.generation.clone(), reader.role)));
    readers
}

pub(super) fn recovery_point_key(
    valid: bool,
    context: &NativeReadContext,
    focus: &ActivityRequestFocus,
    observed_at: &str,
) -> Result<String> {
    if !valid {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    serde_json::to_vec(&(
        "readable-secondary-recovery-v1",
        context,
        &focus.parent,
        &focus.original.key,
        &focus.statement_identity,
        observed_at,
    ))
    .map(|bytes| digest(&bytes))
    .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))
}

pub(super) fn recovery_fits_source(valid: bool, context: &NativeReadContext, source: &CollectionDescription) -> bool {
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::SourceRead(header)),
        scope: Some(_),
    } = &source.observation
    else {
        return false;
    };
    valid
        && source.observation.source_read_question() == Some(SourceReadQuestion::ReadableSecondaryRecovery)
        && header.execution.as_ref() == context
        && snapshot.dataset == SnapshotDataset::ReadableSecondaryRecovery
        && snapshot.records == 1
        && source.target == context.target
        && source.source == crate::source_id::READABLE_SECONDARY_RECOVERY
}

pub(super) fn into_recovery_source_read(
    valid: bool,
    context: &NativeReadContext,
    point_focus: &ActivityRequestFocus,
    focus: &SourceReadFocus,
    key: Result<String>,
    fact: crate::facts::EngineFact,
) -> Result<(CollectionDescription, TelemetryRecord)> {
    if !valid || focus.readable_secondary_request() != Some(point_focus) {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    let source = crate::source_id::READABLE_SECONDARY_RECOVERY.to_owned();
    // Selected endpoints are not an exhaustive process population or an absence/recovery verdict.
    let coverage = StateSourceCoverage::observed(source.clone(), 1, false);
    let description = CollectionDescription {
        target: context.target.clone(),
        partition: SourcePartition::Target,
        source: source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::ReadableSecondaryRecovery,
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                records: 1,
                sources: vec![coverage],
            },
            SourceReadQuestion::ReadableSecondaryRecovery,
            focus.key()?,
            Box::new(context.clone()),
        ),
    };
    if !recovery_fits_source(valid, context, &description) {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    let record = TelemetryRecord::Operational(crate::Observation::engine_sample(source, key?, fact));
    Ok((description, record))
}

fn native_number(value: &str, positive: bool) -> bool {
    value.parse::<u32>().is_ok_and(|n| (!positive || n > 0) && n.to_string() == value)
}
fn bounded_name(value: &str, limit: usize) -> bool {
    !value.is_empty() && value.len() <= limit && !value.chars().any(char::is_control)
}
pub(in crate::telemetry) fn supports_readable_secondary_recovery(engine: crate::EngineId) -> bool {
    SourceReadQuestion::ReadableSecondaryRecovery.snapshot_scope(engine.clone()).is_some()
}
