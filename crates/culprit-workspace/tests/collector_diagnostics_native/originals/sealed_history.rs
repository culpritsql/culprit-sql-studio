//! Exercise receipt-based diagnostics against the recovery store.

use super::*;
use culprit_core::telemetry::{DiagnosticEpisode, DiagnosticReport};
use culprit_evidence::delivery::mutations::Fence;
use culprit_model::{CaptureIdentity, plan::digest};
use culprit_native_collector::collector::delivery::{
    diagnostic_recovery::load_diagnostic_checkpoint,
    object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects},
    recovery::RecoveryStore,
};
use culprit_protocol::{DiagnosticEvidenceRef, DiagnosticLifecycle, diagnostic_revision::MomentTime};

pub(super) struct SealedHistory {
    harness: Harness,
    store: ObjectRecoveryStore,
    owner: Fence,
    contract: Contract,
    _directory: tempfile::TempDir,
}

/// The two rows that the report of an incident compares, the earlier one first.
pub(super) fn compared_rows(episode: &DiagnosticEpisode) -> [&DiagnosticEvidenceRef; 2] {
    let Some(DiagnosticReport::OriginalObservation { observation, compared_with: Some(before), .. }) = &episode.report
    else {
        panic!("a report about two rows")
    };
    assert_eq!(observation, &episode.latest);
    [&**before, observation]
}

/// How many times the incident counts. It's over, and these two reads show the last time.
pub(super) fn times(revision: &DiagnosticRevision, reads: [&CaptureIdentity; 2]) -> u32 {
    let episode = &revision.episode;
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Happened);
    assert_eq!(compared_rows(episode).map(|row| &row.capture), reads);
    assert!(compared_rows(episode).iter().all(|row| revision.inputs.contains(row)));
    let moments = episode.moments.as_ref().expect("when it happened");
    assert!(matches!(moments.last.at, Some(MomentTime::Between { .. })));
    moments.times
}

impl SealedHistory {
    pub(super) async fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let contract =
            Contract::new("pipeline".into(), "shard".into(), "file:counter-history".into(), digest(b"schema")).unwrap();
        let store = ObjectRecoveryStore::create(
            NativeRecovery::fixture(),
            FileObjects::at(&directory.path().join("recovery")),
            contract.clone(),
        )
        .await
        .unwrap();
        let owner = store.acquire().await.unwrap();
        let mut harness = Harness::with_recovery_store(Some(store.id())).await;
        harness.outbox.begin_remote_epoch(&owner, 0).await.unwrap();
        Self { harness, store, owner, contract, _directory: directory }
    }

    async fn publish(&self, capture: &CaptureIdentity) {
        super::super::recovery::archive_capture(
            &self.harness.outbox,
            &self.store,
            &self.owner,
            &self.contract,
            capture,
        )
        .await;
    }

    pub(super) async fn capture(&mut self, frame: Frame) -> CaptureIdentity {
        let capture = self.harness.capture(frame).await;
        self.publish(&capture).await;
        capture
    }

    pub(super) fn native_calls(&self) -> [u32; 4] {
        self.harness.calls.counts()
    }

    pub(super) async fn analyze_and_replay(&mut self, parent: &CaptureIdentity) -> Vec<DiagnosticRevision> {
        assert_eq!(self.harness.work(1).await, 1);
        self.publish(&self.harness.derived_capture(parent).await).await;
        let heads = self.store.diagnostic_heads(None, 10).await.unwrap().heads;
        let [head] = heads.as_slice() else { panic!("expected one published diagnostics head") };
        let restored = load_diagnostic_checkpoint(&self.store, head).await.unwrap();
        assert_eq!(restored.checkpoint(), &self.harness.checkpoint().await);
        self.harness.revisions(parent).await
    }
}
