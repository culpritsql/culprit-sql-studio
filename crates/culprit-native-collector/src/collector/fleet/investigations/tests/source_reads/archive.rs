//! An archive beside the queue, and a queue that keeps no copy of what nobody holds.

use super::*;
use crate::collector::delivery::{
    diagnostic_recovery::load_diagnostic_checkpoint,
    object_store::{NativeRecovery, ObjectRecoveryStore, memory_fixture::MemoryBlobs},
    recovery::{RecoveryStore as _, stage_and_commit},
};
use crate::collector::outbox::Outbox;
use culprit_core::evidence::CommittedRange;
use culprit_evidence::delivery::{contract::Contract, mutations::Fence, recovery::RecoveryRead as _};
use culprit_model::{CaptureIdentity, plan::digest};
use culprit_protocol::{DiagnosticLifecycle, OutboxLimits};
use std::collections::BTreeMap;

pub(in crate::collector::fleet::investigations::tests) struct Archive {
    pub blobs: std::sync::Arc<MemoryBlobs>,
    contract: Contract,
    pub store: ObjectRecoveryStore,
    pub owner: Fence,
}

impl Archive {
    pub async fn new() -> Self {
        let blobs = std::sync::Arc::new(MemoryBlobs::default());
        let contract =
            Contract::new("pipeline".into(), "one".into(), "file:archive".into(), digest(b"archive-contract")).unwrap();
        let store =
            ObjectRecoveryStore::create(NativeRecovery::fixture(), blobs.clone(), contract.clone()).await.unwrap();
        let owner = store.acquire().await.unwrap();
        Self { blobs, contract, store, owner }
    }

    /// The archive has this one sample, and nothing that was made of it.
    pub async fn commit(&self, runtime: &Runtime, observation: &str) -> CommittedRange {
        let delivery = runtime.fixture.outbox.delivery();
        let prepared = delivery.prepare(observation, self.contract.clone(), vec![]).await.unwrap();
        stage_and_commit(&self.store, &self.owner, None, &prepared).await.unwrap()
    }

    /// The archive has every sample, and the queue doesn't know that yet.
    pub async fn commit_ready(&self, runtime: &Runtime) -> Vec<CommittedRange> {
        super::recovery::commit_ready(runtime, &self.store, &self.owner, &self.contract).await
    }

    /// The archive has every sample, and the queue needs its room. What nobody held at that moment has left it.
    pub async fn acknowledge(&self, runtime: &mut Runtime) -> BTreeMap<String, CommittedRange> {
        let archived = super::recovery::archive_ready(runtime, &self.store, &self.owner, &self.contract).await;
        runtime.fixture.outbox.needs_room().await;
        archived
    }

    /// The archive has every sample, and the queue keeps only what somebody still holds.
    pub async fn take_over(&self, runtime: &mut Runtime) -> BTreeMap<String, CommittedRange> {
        let archived = self.acknowledge(runtime).await;
        for range in archived.values() {
            runtime.fixture.outbox.delivery().evict(range).await.unwrap();
        }
        archived
    }

    /// Diagnoses everything that waits, with the archive beside it.
    pub async fn analyze(&self, runtime: &mut Runtime) -> u32 {
        let policies = runtime.policies();
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, Some(&self.store))
            .await
            .unwrap()
    }

    /// Asks the next question and diagnoses its answer. Returns the sample with the answer.
    pub async fn answer(&self, runtime: &mut Runtime) -> CaptureIdentity {
        let job = runtime.take_focus().await;
        let result = runtime.try_execute_from(&job, Some(&self.store)).await.unwrap();
        let Outcome::FocusedComplete { result: answer } = &result.outcome else { panic!("{:?}", result.event) };
        let answer = answer.capture.clone();
        runtime.finish(result.outcome).await;
        assert_eq!(self.analyze(runtime).await, 1);
        runtime.reconcile().await;
        assert_eq!(still_read(&runtime.fixture.outbox).await, 0);
        answer
    }

    /// A new process that has nothing but this archive, on another computer.
    pub async fn cold_start(&self) -> (Outbox, tempfile::TempDir) {
        let directory = tempfile::tempdir().unwrap();
        let admission = crate::collector::capture::test_capture_admission();
        let state = directory.path().join("outbox");
        let mut cold = Outbox::create_remote(admission, &state, OutboxLimits::default(), self.store.id()).unwrap();
        cold.recover().await.unwrap();
        for head in self.store.diagnostic_heads(None, 10).await.unwrap().heads {
            cold.restore_diagnostics(load_diagnostic_checkpoint(&self.store, &head).await.unwrap()).await.unwrap();
        }
        (cold, directory)
    }

    /// A new process with the same queue and the same archive.
    pub async fn restart(&mut self, runtime: Runtime) -> Runtime {
        let source = runtime.fixture.backend.activity.source.clone();
        let mut runtime = super::recovery::restart(runtime, 0).await;
        self.owner = self.store.acquire().await.unwrap();
        let sequence = self.store.diagnostic_heads(None, 1).await.unwrap().high_sequence;
        runtime.fixture.outbox.begin_remote_epoch(&self.owner, sequence).await.unwrap();
        runtime.investigations.bindings.observe("target", &source, &runtime.fixture.backend.revision).unwrap();
        runtime
    }
}

pub(in crate::collector::fleet::investigations::tests) async fn has_left(runtime: &Runtime, observation: &str) -> bool {
    runtime.fixture.outbox.delivery().eviction_candidate(observation).await.unwrap().is_none()
}

/// How many steps still hold what they read. None does once it is over.
pub(in crate::collector::fleet::investigations::tests) async fn still_read(outbox: &Outbox) -> u32 {
    use crate::collector::outbox::repository::pins;
    outbox.files.run(|| |files| files.journal.with_conn(|conn| pins::count_owners(conn, "reader"))).await.unwrap()
}

/// The open incidents, in the order in which they began.
pub(in crate::collector::fleet::investigations::tests) async fn open_incidents(
    outbox: &Outbox,
) -> Vec<DiagnosticEpisode> {
    let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 8).await.unwrap();
    let mut open = page.checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes).collect::<Vec<_>>();
    assert!(open.iter().all(|episode| episode.lifecycle != DiagnosticLifecycle::Resolved));
    open.sort_by(|a, b| a.id.cmp(&b.id));
    open
}
