//! Positive activity facts create durable episodes; only qualified absence can resolve one.
use super::{
    ActivityEvidence, ActivityFrameEvidence, ActivityFrameRow, ActivityObservation, CollectionDescription,
    DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticFocus, DiagnosticFocusPlan, DiagnosticRecoveryProof,
    DiagnosticRevision, DiagnosticScope, DiagnosticSignal, Error, ReferencedObservation, Result, TelemetryRecord,
    diagnostic_baseline_can_resolve,
};
use culprit_model::{ActivityScopeBasis, error_detail::CollectionStop, time::ObservationBounds, waits::WaitMechanism};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityCondition, DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticLifecycle,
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

type Baseline<'a> = culprit_protocol::diagnostic_revision::ObservationBatch<
    'a,
    DiagnosticEpisode,
    crate::telemetry::DiagnosticInvestigationEvent,
>;

impl DiagnosticObservationUpdate {
    fn finish(batch: Baseline<'_>, focuses: Vec<(String, DiagnosticFocus)>) -> Result<Self> {
        let commit = batch.finish()?;
        Ok(Self { revisions: commit.revisions, checkpoint: commit.checkpoint, focuses })
    }
}

impl DiagnosticEpisode {
    fn observed(
        previous: Option<&Self>,
        scope: &DiagnosticScope,
        signal: &DiagnosticSignal,
        at: &str,
        reference: &culprit_protocol::DiagnosticEvidenceRef,
    ) -> Result<Self> {
        let Some(previous) = previous else {
            return Self::start(scope.clone(), signal.clone(), at.to_owned(), reference.clone());
        };
        if ObservationBounds::new(&previous.last_seen_at, at).is_none() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let mut next = previous.clone();
        next.lifecycle =
            if next.signal.is_capture_point() { DiagnosticLifecycle::Uncertain } else { DiagnosticLifecycle::Active };
        next.latest = reference.clone();
        next.last_seen_at = at.to_owned();
        Ok(next)
    }

    fn unobserved(&self, recovery: Option<DiagnosticRecoveryProof>) -> Result<Self> {
        let mut next = self.clone();
        if let Some(proof) = recovery {
            next.lifecycle = DiagnosticLifecycle::Resolved;
            next.recovery = Some(proof);
            next.into_recovered_source_reads()
        } else {
            next.lifecycle = DiagnosticLifecycle::Uncertain;
            Ok(next)
        }
    }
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
    let scope = source.diagnostic_scope()?;
    let mut batch = Baseline::admit(previous, &[], &scope, input, analyzed_at)?;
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
            let before = batch.active(&signal.key()?);
            let mut episode = DiagnosticEpisode::observed(before, &scope, &signal, &native.at, row.reference)?;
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
            batch.record(episode)?;
        }
    }
    let can_resolve = diagnostic_baseline_can_resolve(&scope, native.coverage.state, native.coverage.complete_scope);
    for episode in batch.unobserved() {
        if !scope.partition.is_qualified() || episode.signal.is_capture_point() || !episode.scope.same_member(&scope) {
            continue;
        }
        // Only a missing actor in a complete native inventory can prove recovery.
        let gone = can_resolve
            && episode.scope.same_scope(&scope)
            && episode.signal.activity_key().is_some_and(|key| {
                !native_keys.contains(key) && !frame.session_generation_is_disqualified(&key.session)
            });
        let mut next =
            episode.unobserved(gone.then(|| DiagnosticRecoveryProof::CompleteScope { capture: input.clone() }))?;
        if !gone && matches!(&episode.signal, DiagnosticSignal::Activity { policy: original, .. } if original != policy)
        {
            next.issue = Some(DiagnosticAnalysisIssue::PolicyChanged);
        }
        batch.record(next)?;
    }
    DiagnosticObservationUpdate::finish(batch, focuses)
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
    let owner = crate::engines::native_spec_for_id(&engine);
    if row.scope == ActivityScopeBasis::RequestDatabase
        && row
            .request_wait()
            .and_then(|wait| wait.native_type.as_deref())
            .is_some_and(|native| owner.wait_rules().mechanism(native) == Some(WaitMechanism::ClientResultOutput))
    {
        signals.push(DiagnosticSignal::ClientResultOutput {
            key: row.key.clone(),
            statement_identity: row.statement_identity.clone(),
        });
    }
    owner.observe_request_waits(RequestWaitObservation { point: row, signals: &mut signals });
    signals
}

/// One point in the activity stream. Native readers contribute their own
/// evidence while the journal owns ordering and the independent lock verdict.
pub struct RequestWaitObservation<'a> {
    point: &'a ActivityObservation,
    signals: &'a mut Vec<DiagnosticSignal>,
}

impl<'a> RequestWaitObservation<'a> {
    pub fn point(&self) -> &'a ActivityObservation {
        self.point
    }

    pub fn record(self, request: Option<DiagnosticSignal>, resources: impl IntoIterator<Item = DiagnosticSignal>) {
        self.signals.extend(request);
        if self.point.waiting_on_lock == Some(true) {
            self.signals.push(DiagnosticSignal::LockWait { key: self.point.key.clone() });
        }
        self.signals.extend(resources);
    }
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
