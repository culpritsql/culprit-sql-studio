//! Test-only access to the production queue and its existing witnesses.

use super::*;
use culprit_protocol::{
    DiagnosticAnalysisStatus, DiagnosticEvidenceRef,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
};
use std::collections::BTreeMap;

pub async fn set_analysis(
    outbox: &mut Outbox,
    parent: &DiagnosticEvidenceRef,
    episode_id: &str,
    status: DiagnosticAnalysisStatus,
    issue: Option<DiagnosticAnalysisIssue>,
) -> Result<()> {
    transition::set_analysis(outbox, parent, episode_id, status, issue).await
}

pub fn analyze(input: &DiagnosticInput, policy: &ActivityPolicy, at: &str) -> Result<DiagnosticUpdate> {
    Ok(super::analyze(input, policy, at, None)?.update)
}

/// A question that fails doesn't cost the diagnosis, so a test would miss it without this.
pub fn qualify_questions(
    input: &DiagnosticInput,
    policies: &DiagnosticPolicies,
    update: &mut DiagnosticUpdate,
) -> Result<()> {
    let refused = planning::qualify_questions(input, policies.assignment(input)?, update)?;
    assert!(refused.is_empty(), "a follow-up question failed instead of saying that it doesn't fit: {refused:?}");
    Ok(())
}

pub fn settle_original_observations(input: &DiagnosticInput, update: &mut DiagnosticUpdate) -> Result<()> {
    let refused = planning::settle_original_observations(input, update)?;
    assert!(refused.is_empty(), "an incident couldn't be settled: {refused:?}");
    Ok(())
}

pub async fn resolve_evidence(
    outbox: &mut Outbox,
    connection: &str,
    reference: &DiagnosticEvidenceRef,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    cancellation: &CancellationToken,
) -> Result<Option<(CollectionDescription, ExportedRecord)>> {
    super::resolve_evidence(outbox, connection, reference, recovery, cancellation).await
}

/// What `resolve_evidence` returned may leave the queue again.
pub async fn finish_step(outbox: &mut Outbox) -> Result<()> {
    outbox.finish_step(Ok(())).await
}

pub fn recovery_read_timeout() -> Duration {
    RECOVERY_READ_TIMEOUT
}

pub async fn reconcile(
    outbox: &mut Outbox,
    input: Box<DiagnosticInput>,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    cancellation: &CancellationToken,
) -> Result<Option<Box<DiagnosticInput>>> {
    let groups = original_history::groups(&input)?;
    original_history::reconcile(outbox, input, groups, recovery, cancellation)
        .await?
        .map(HistoryStep::saved)
        .transpose()
}

pub fn historical_episodes(input: &DiagnosticInput) -> &[DiagnosticEpisode] {
    &input.historical_episodes
}

pub fn historical_episodes_mut(input: &mut DiagnosticInput) -> &mut [DiagnosticEpisode] {
    &mut input.historical_episodes
}

pub fn replication_predecessor_count(input: &DiagnosticInput) -> usize {
    input.replication_predecessors.len()
}

pub fn has_original_history(input: &DiagnosticInput) -> bool {
    input.original_history.is_some()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OriginalHistoryWitness(crate::collector::outbox::OriginalHistoryWitness);

impl OriginalHistoryWitness {
    pub fn is_complete(&self) -> bool {
        self.0.is_complete()
    }
}

pub async fn original_history_witness(outbox: &Outbox) -> Result<OriginalHistoryWitness> {
    outbox.original_history_witness().await.map(OriginalHistoryWitness)
}

pub async fn local_original_group(outbox: &Outbox, key: &str) -> Result<Option<DiagnosticEvidenceRef>> {
    outbox.local_original_group(key).await
}

pub async fn local_original_groups_with_read_count(
    outbox: &Outbox,
    keys: &[String],
) -> Result<(BTreeMap<String, Option<DiagnosticEvidenceRef>>, usize)> {
    outbox.local_original_groups_with_read_count(keys).await
}

pub async fn complete_original_history(
    outbox: &Outbox,
    observation: &str,
    reconciled: BTreeMap<String, Option<DiagnosticEvidenceRef>>,
    witness: OriginalHistoryWitness,
) -> Result<Box<DiagnosticInput>> {
    outbox.complete_original_history(observation, reconciled, witness.0).await?.saved()
}

pub async fn authenticate_original_capture(
    store: &dyn RecoveryStore<culprit_core::evidence::NativeRange>,
    pointers: &[&culprit_evidence::delivery::originals::OriginalHistoryPointer],
) -> Result<Box<diagnostic_recovery::RecoveredDiagnosticInput>> {
    diagnostic_recovery::authenticate_original_capture(store, pointers).await
}

pub fn verified_row<'a>(
    input: &'a diagnostic_recovery::RecoveredDiagnosticInput,
    reference: &DiagnosticEvidenceRef,
) -> Result<&'a ExportedRecord> {
    input.record(reference)
}

pub async fn stage_mirror(
    store: &dyn RecoveryStore<culprit_core::evidence::NativeRange>,
    fence: &culprit_evidence::delivery::mutations::Fence,
    previous: Option<&str>,
    original: &culprit_core::evidence::CommittedRange,
    directory: &std::path::Path,
) -> Result<culprit_core::evidence::CommittedRange> {
    let prepared =
        crate::collector::delivery::evidence::PreparedRange::for_fixture(original.manifest().clone(), directory.into());
    crate::collector::delivery::recovery::stage_and_commit(store, fence, previous, &prepared).await
}
