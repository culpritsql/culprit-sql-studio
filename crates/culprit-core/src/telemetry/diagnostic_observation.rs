//! Positive activity facts create durable episodes; only qualified absence can resolve one.
use super::{
    ActivityEvidence, ActivityFrameEvidence, ActivityFrameRow, ActivityObservation, CollectionDescription,
    DIAGNOSTIC_CONTROLLER_VERSION, DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticFocus, DiagnosticFocusPlan,
    DiagnosticRecoveryProof, DiagnosticRevision, DiagnosticScope, DiagnosticSignal, Error, ReferencedObservation,
    Result, TelemetryRecord, diagnostic_baseline_can_resolve,
};
use culprit_model::wait_resources::WaitResourceKind;
use culprit_model::{ActivityScopeBasis, error_detail::CollectionStop, time::ObservationBounds, waits::WaitMechanism};
use culprit_postgres_knowledge::transaction_metadata::TransactionMetadataWait;
use culprit_protocol::{
    ActivityBlockingStatus, ActivityCondition, ActivityWaitClass, DiagnosticAnalysisStatus, DiagnosticCaptureRef,
    DiagnosticLifecycle,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
};
use std::collections::{BTreeMap, BTreeSet};
mod mssql;
mod originals;
mod replication_pressure;
pub use replication_pressure::ReplicationHistoryFrame;
/// Public name used by embedders of the sustained-pressure detector.
pub type ReplicationPressureFrame = ReplicationHistoryFrame;
pub use mssql::observe_diagnostic_page_task;
pub use originals::{DiagnosticOriginalEvidence, DiagnosticOriginalRow, observe_diagnostic_original};

/// A retained source can request additional work against already collected evidence.
pub enum RetainedDiagnosticRoute<'a> {
    VerifyPageParents,
    AnalyzePageTasks(&'a DiagnosticCaptureRef),
    AttachPageContext,
    QualifyCompilationAdmission,
}

pub type DiagnosticActivityRow<'a> = ReferencedObservation<'a, ActivityObservation>;

impl DiagnosticActivityRow<'_> {
    pub(super) fn verify(&self, source: &CollectionDescription, input: &DiagnosticCaptureRef) -> Result<()> {
        if self.reference.capture_ref() != *input {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.reference.validate_canonical_record(source, &TelemetryRecord::from(self.observation.clone()))
    }
}

pub struct DiagnosticObservationUpdate {
    pub revisions: Vec<DiagnosticRevision>,
    pub checkpoint: DiagnosticCheckpoint,
    pub focuses: Vec<(String, DiagnosticFocus)>,
}

/// Detection records symptoms and a bounded question. It establishes neither a latch owner nor a causal fix.
pub fn observe_diagnostic_activity(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticActivityRow<'_>],
    previous: Option<&DiagnosticCheckpoint>,
    policy: &ActivityPolicy,
    analyzed_at: &str,
) -> Result<DiagnosticObservationUpdate> {
    let native = source.observation.activity().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    policy.validate()?;
    if !native.is_valid()
        || !input.is_valid()
        || rows.len() != native.observations as usize
        || source.captured_range()?.scope_id != input.source_scope_id
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let scope = DiagnosticScope::from_source(source)?;
    let scope_key = scope.key()?;
    if let Some(previous) = previous
        && (!previous.is_valid()
            || previous.controller_version != DIAGNOSTIC_CONTROLLER_VERSION
            || previous.target.telemetry_id()? != source.target.telemetry_id()?)
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let mut episodes = previous
        .into_iter()
        .flat_map(|checkpoint| &checkpoint.episodes)
        .map(|episode| (episode.id.clone(), episode.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut by_signal = BTreeMap::new();
    for episode in episodes.values() {
        if scope.partition.is_qualified()
            && episode.lifecycle != DiagnosticLifecycle::Resolved
            && episode.scope.key()? == scope_key
            && by_signal.insert(episode.signal.key()?, episode.id.clone()).is_some()
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
    }
    let mut observed = BTreeSet::new();
    let mut revisions = Vec::new();
    let mut focuses = Vec::new();
    let mut native_keys = BTreeSet::new();
    let original_rows = rows
        .iter()
        .map(|row| ActivityFrameRow { observation: row.observation, reference: Some(row.reference) })
        .collect::<Vec<_>>();
    let frame = ActivityFrameEvidence::new(source, &original_rows, true)?;
    let classified = ActivityEvidence::select_frame(&frame, policy)?;
    let uncertain_blocking = ActivityEvidence::context_for_frame(&frame, &classified.uncertain);
    for row in rows {
        row.verify(source, input)?;
        if !native_keys.insert(row.observation.key.clone()) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        // Without an actual native member/generation, these are private capture-local points only. Keeping one
        // unresolvable durable episode per poll would exhaust the working set without establishing continuity.
        if !scope.partition.is_qualified() || !frame.has_session_generation_authority(&row.observation.key.session) {
            continue;
        }
        for signal in signals(
            row.observation,
            classified.conditions.get(&row.observation.key),
            uncertain_blocking.contains(&row.observation.key),
            policy,
            source.target.engine(),
        ) {
            let before = by_signal.get(&signal.key()?).and_then(|id| episodes.get(id)).cloned();
            let mut episode = match &before {
                Some(before) => {
                    let mut next = before.clone();
                    if ObservationBounds::new(&next.last_seen_at, &native.at).is_none() {
                        return Err(culprit_model::locate_error!(invalid()));
                    }
                    next.lifecycle = DiagnosticLifecycle::Active;
                    next.last_seen_at = native.at.clone();
                    next.latest = row.reference.clone();
                    next
                }
                None => DiagnosticEpisode::start(scope.clone(), signal, native.at.clone(), row.reference.clone())?,
            };
            observed.insert(episode.id.clone());
            match episode.plan_focus(source, row.observation, row.reference)? {
                DiagnosticFocusPlan::Ready(focus) => focuses.push((episode.id.clone(), *focus)),
                DiagnosticFocusPlan::Unavailable(issue) if before.is_none() => {
                    episode.analysis = DiagnosticAnalysisStatus::Unresolved;
                    episode.issue = Some(issue);
                }
                // A later incomplete token cannot revoke an already owed question about the pinned original.
                // The eventual native reader still verifies its original participant and current ownership.
                DiagnosticFocusPlan::Unavailable(_) => (),
                DiagnosticFocusPlan::NotRequired => (),
            }
            record_transition(&mut revisions, before.as_ref(), &mut episode, analyzed_at)?;
            episodes.insert(episode.id.clone(), episode);
        }
    }
    let can_resolve = diagnostic_baseline_can_resolve(&scope, native.coverage.state, native.coverage.complete_scope);
    for episode in episodes.values_mut() {
        if !scope.partition.is_qualified()
            || episode.signal.is_capture_point()
            || observed.contains(&episode.id)
            || episode.lifecycle == DiagnosticLifecycle::Resolved
        {
            continue;
        }
        if !episode.scope.same_member(&scope) {
            continue;
        }
        let before = episode.clone();
        // Complete actor inventory can establish that an actor disappeared. A still-visible actor whose
        // condition is no longer measured is uncertainty, not a negative lock/resource observation.
        if episode.scope.key()? == scope_key
            && can_resolve
            && episode.signal.activity_key().is_some_and(|key| {
                !native_keys.contains(key) && !frame.session_generation_is_disqualified(&key.session)
            })
        {
            episode.lifecycle = DiagnosticLifecycle::Resolved;
            episode.recovery = Some(DiagnosticRecoveryProof::CompleteScope { capture: input.clone() });
        } else {
            episode.lifecycle = DiagnosticLifecycle::Uncertain;
            if matches!(&episode.signal, DiagnosticSignal::Activity { policy: original, .. } if original != policy) {
                episode.issue = Some(DiagnosticAnalysisIssue::PolicyChanged);
            }
        }
        if episode.lifecycle == DiagnosticLifecycle::Resolved {
            *episode = episode.recover_source_read_stages()?;
        }
        record_transition(&mut revisions, Some(&before), episode, analyzed_at)?;
    }
    let checkpoint = DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: source.target.clone(),
        input: input.clone(),
        episodes: episodes.into_values().filter(DiagnosticEpisode::retained_in_checkpoint).collect(),
    };
    if !checkpoint.is_valid() {
        return Err(culprit_model::locate_error!(invalid()));
    }
    Ok(DiagnosticObservationUpdate { revisions, checkpoint, focuses })
}

fn signals(
    row: &ActivityObservation,
    conditions: Option<&Vec<ActivityCondition>>,
    uncertain_blocking: bool,
    policy: &ActivityPolicy,
    engine: culprit_model::EngineId,
) -> Vec<DiagnosticSignal> {
    if matches!(row.scope, ActivityScopeBasis::OtherDatabase | ActivityScopeBasis::BlockingReference) {
        return Vec::new();
    }
    let mut signals = Vec::new();
    for condition in conditions.into_iter().flatten() {
        if *condition == ActivityCondition::Blocked
            && row.blocking_status == ActivityBlockingStatus::Unknown
            && row.waiting_on_lock != Some(true)
            || *condition == ActivityCondition::IdleBlocker && uncertain_blocking
        {
            continue;
        }
        signals.push(DiagnosticSignal::Activity {
            key: row.key.clone(),
            condition: *condition,
            policy: policy.clone(),
        });
    }
    if row.key.request.is_none() {
        return signals;
    }
    if row.scope == ActivityScopeBasis::RequestDatabase
        && row.wait.as_ref().and_then(|wait| wait.native_type.as_deref()).is_some_and(|wait| {
            crate::engines::native_spec_for_id(&engine).native_wait_mechanism(wait)
                == Some(WaitMechanism::ClientResultOutput)
        })
    {
        signals.push(DiagnosticSignal::ClientResultOutput {
            key: row.key.clone(),
            statement_identity: row.statement_identity.clone(),
        });
    }
    if row.wait.as_ref().is_some_and(|wait| wait.class == Some(ActivityWaitClass::CompilationAdmission)) {
        signals.push(DiagnosticSignal::CompilationAdmission {
            key: row.key.clone(),
            statement_identity: row.statement_identity.clone(),
        });
    }
    if row.scope == ActivityScopeBasis::RequestDatabase
        && row.wait.as_ref().is_some_and(|wait| wait.class == Some(ActivityWaitClass::WorkerQueue))
    {
        signals.push(DiagnosticSignal::WorkerStarvation {
            key: row.key.clone(),
            statement_identity: row.statement_identity.clone(),
        });
    }
    if row.wait.as_ref().is_some_and(|wait| wait.class == Some(ActivityWaitClass::ExecutionGrant)) {
        signals.push(DiagnosticSignal::RequestMemory {
            key: row.key.clone(),
            statement_identity: row.statement_identity.clone(),
        });
    }
    if row.scope == ActivityScopeBasis::RequestDatabase
        && row.wait.as_ref().is_some_and(|wait| wait.class == Some(ActivityWaitClass::LogRateGovernance))
    {
        signals.push(DiagnosticSignal::LogRateGovernance {
            key: row.key.clone(),
            statement_identity: row.statement_identity.clone(),
        });
    }
    if matches!(row.scope, ActivityScopeBasis::RequestDatabase | ActivityScopeBasis::SessionDatabase)
        && let Some(mechanism) =
            row.wait.as_ref().and_then(|wait| wait.class).and_then(TransactionMetadataWait::from_class)
    {
        signals.push(DiagnosticSignal::TransactionMetadataWait {
            key: row.key.clone(),
            statement_identity: row.statement_identity.clone(),
            mechanism,
        });
    }
    if row.waiting_on_lock == Some(true) {
        signals.push(DiagnosticSignal::LockWait { key: row.key.clone() });
    }
    for resource in row
        .wait
        .iter()
        .flat_map(|wait| &wait.identified_resources)
        .filter(|resource| matches!(resource.kind, WaitResourceKind::MemoryPage | WaitResourceKind::PageIo))
    {
        signals.push(DiagnosticSignal::PageWait {
            key: row.key.clone(),
            statement_identity: row.statement_identity.clone(),
            resource: resource.clone(),
        });
    }
    signals
}

pub(super) fn record_transition(
    revisions: &mut Vec<DiagnosticRevision>,
    before: Option<&DiagnosticEpisode>,
    episode: &mut DiagnosticEpisode,
    at: &str,
) -> Result<()> {
    if let Some(revision) = DiagnosticRevision::between(before, episode.clone(), at)? {
        *episode = revision.episode.clone();
        revisions.push(revision);
    }
    Ok(())
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
