//! Exercise receipt-based diagnostics against the recovery store.

use super::*;
use culprit_evidence::delivery::mutations::Fence;
use culprit_model::{CaptureIdentity, plan::digest};
use culprit_native_collector::collector::delivery::{
    diagnostic_recovery::load_diagnostic_checkpoint,
    object_store::{ObjectRecoveryStore, files::FileObjects},
    recovery::RecoveryStore,
};

pub(super) struct SealedHistory {
    harness: Harness,
    store: ObjectRecoveryStore,
    owner: Fence,
    contract: Contract,
    _directory: tempfile::TempDir,
}

impl SealedHistory {
    pub(super) async fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let contract =
            Contract::new("pipeline".into(), "shard".into(), "file:counter-history".into(), digest(b"schema")).unwrap();
        let store = ObjectRecoveryStore::create(FileObjects::at(&directory.path().join("recovery")), contract.clone())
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
