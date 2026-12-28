use super::verification::*;
use crate::collector::delivery::driver::DeliveryDriver;
use crate::collector::delivery::driver::DeliveryPolicy;
use crate::collector::delivery::file_sink::FileTelemetrySink;
use crate::collector::delivery::journal::DeliveryJournal;
use crate::collector::delivery::object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects};
use crate::collector::delivery::recovery::*;
use crate::collector::delivery::sink::*;
use crate::collector::delivery::tests::contract;
use crate::collector::delivery::tests::prepared;
use crate::collector::delivery::tests::problem;
use async_trait::async_trait;
use culprit_core::evidence::CommittedRange;
use culprit_core::evidence::NativeRange;
use culprit_evidence::delivery::{contract::Contract, receipts::ReceiptPage};
use culprit_model::{Result, error_detail::DeliveryProblem};
use culprit_protocol::DeliveryPhase;
use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

const LAST_PAGE: usize = 19;
const STALLED_PAGE: usize = 7;

struct PagedSink<'a> {
    inner: &'a FileTelemetrySink<NativeRange>,
    calls: Mutex<Vec<usize>>,
    stall_once: AtomicBool,
    dispatches: AtomicUsize,
    corrupt_final: bool,
}
#[async_trait]
impl TelemetrySink<NativeRange> for PagedSink<'_> {
    async fn validate_contract(&self, contract: &Contract) -> Result<()> {
        self.inner.validate_contract(contract).await
    }
    async fn dispatch(&self, range: &CommittedRange, attempt: &DeliveryAttempt, batch_id: &str) -> Result<Submission> {
        self.dispatches.fetch_add(1, Ordering::SeqCst);
        self.inner.dispatch(range, attempt, batch_id).await
    }
    async fn receipts(&self, range: &CommittedRange, cursor: Option<&str>, _: u32) -> Result<ReceiptPage> {
        let page = cursor.unwrap_or("0").parse::<usize>().unwrap();
        self.calls.lock().unwrap().push(page);
        let stalled = page == STALLED_PAGE && self.stall_once.swap(false, Ordering::SeqCst);
        if stalled {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut receipt = range.manifest().expected_receipts().next().unwrap().clone();
        if page == LAST_PAGE && self.corrupt_final {
            receipt.critical_fields_valid = false;
        }
        Ok(ReceiptPage {
            rows: vec![receipt],
            next_cursor: (page < LAST_PAGE).then(|| (page + 1).to_string()),
            complete: true,
        })
    }
    async fn publish(&self, range: &VerifiedRange<NativeRange>, attempt: &DeliveryAttempt) -> Result<Publication> {
        self.inner.publish(range, attempt).await
    }
    async fn publication_visible(&self, publication: &Publication, range: &CommittedRange) -> Result<bool> {
        self.inner.publication_visible(publication, range).await
    }
}

// Only the simulated page latency and stalled read should consume the synthetic request deadline.
#[tokio::test(start_paused = true)]
async fn verification_exceeding_one_request_deadline_resumes_across_restart_and_page_timeout_without_resubmitting() {
    let root = tempfile::tempdir().unwrap();
    let prepared = prepared(root.path(), 1);
    let id = prepared.manifest().range_id.clone();
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&root.path().join("recovery")),
        contract(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let warehouse = FileTelemetrySink::create(
        &root.path().join("warehouse"),
        contract(),
        std::sync::Arc::new(
            ObjectRecoveryStore::open(
                NativeRecovery::fixture(),
                FileObjects::at(&root.path().join("recovery")),
                contract(),
            )
            .await
            .unwrap(),
        ),
    )
    .unwrap();
    let sink = PagedSink {
        inner: &warehouse,
        calls: Mutex::new(vec![]),
        stall_once: AtomicBool::new(true),
        dispatches: AtomicUsize::new(0),
        corrupt_final: false,
    };
    let path = root.path().join("delivery");
    let journal = DeliveryJournal::create(&path, contract()).unwrap();
    journal.register(&prepared).await.unwrap();
    let policy = DeliveryPolicy {
        visibility_delay_ms: 1,
        retry_delay_ms: 1,
        request_timeout_ms: 100,
        verification: VerificationBudget { page_rows: 1, max_pages: 64, max_physical_rows: 100 },
        ..Default::default()
    };
    let mut now = 0;
    {
        let capabilities = crate::collector::delivery::committed_cache::CommittedRangeCache::default();
        for _ in 0..32 {
            let driver = DeliveryDriver::new(&journal, &store, &sink, &capabilities, policy).unwrap();
            driver.step(&id, &owner, now).await.unwrap();
            now += 1000;
            let pending = journal.load::<NativeRange>(&id).await.unwrap();
            if pending.state.phase == DeliveryPhase::AwaitingData
                && pending.state.verification.as_ref().and_then(|progress| progress.cursor()) == Some("5")
            {
                break;
            }
        }
    }
    let pending = journal.load::<NativeRange>(&id).await.unwrap();
    assert_eq!(pending.state.phase, DeliveryPhase::AwaitingData);
    assert_eq!(pending.state.verification.as_ref().unwrap().cursor(), Some("5"));
    let required = prepared.manifest().batches.iter().filter(|batch| batch.delivery_required).count();
    assert!(required > 0);
    assert_eq!(sink.dispatches.load(Ordering::SeqCst), required);
    drop(pending);
    drop(journal);
    let journal = DeliveryJournal::open(&path, contract()).unwrap();
    let mut timeouts = 0;
    let mut retired = false;
    {
        let capabilities = crate::collector::delivery::committed_cache::CommittedRangeCache::default();
        for _ in 0..80 {
            now += 1000;
            let result = {
                let driver = DeliveryDriver::new(&journal, &store, &sink, &capabilities, policy).unwrap();
                driver.step(&id, &owner, now).await
            };
            let phase = match result {
                Err(error) => {
                    assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("delivery.operation.deadline"));
                    assert_eq!(problem(error), DeliveryProblem::Transport);
                    timeouts += 1;
                    let saved = journal.load::<NativeRange>(&id).await.unwrap().state;
                    assert_eq!(saved.phase, DeliveryPhase::AwaitingData);
                    assert_eq!(saved.verification.unwrap().cursor().unwrap(), STALLED_PAGE.to_string());
                    continue;
                }
                Ok(state) => state.phase,
            };
            if phase == DeliveryPhase::Retired {
                retired = true;
                break;
            }
        }
    }
    assert!(retired, "the published range must retire");
    let once = (0..=STALLED_PAGE).chain(STALLED_PAGE..=LAST_PAGE).collect::<Vec<_>>();
    assert_eq!(*sink.calls.lock().unwrap(), once, "the resumed proof is the one that publishes");
    assert_eq!(timeouts, 1);
    assert_eq!(sink.dispatches.load(Ordering::SeqCst), required);
    assert!(journal.load::<NativeRange>(&id).await.unwrap().state.verification.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_late_invalid_page_cannot_finish_a_proof_or_persist_partial_page_progress() {
    let root = tempfile::tempdir().unwrap();
    let prepared = prepared(root.path(), 1);
    let store = std::sync::Arc::new(
        ObjectRecoveryStore::create(
            NativeRecovery::fixture(),
            FileObjects::at(&root.path().join("recovery")),
            contract(),
        )
        .await
        .unwrap(),
    );
    let owner = store.acquire().await.unwrap();
    let range = stage_and_commit(store.as_ref(), &owner, None, &prepared).await.unwrap();
    let warehouse = FileTelemetrySink::create(&root.path().join("warehouse"), contract(), store).unwrap();
    let sink = PagedSink {
        inner: &warehouse,
        calls: Mutex::new(vec![]),
        stall_once: AtomicBool::new(false),
        dispatches: AtomicUsize::new(0),
        corrupt_final: true,
    };
    let mut progress =
        VerificationProgress::new(&range, VerificationBudget { page_rows: 1, max_pages: 64, max_physical_rows: 100 })
            .unwrap();
    for _ in 0..LAST_PAGE {
        assert!(matches!(progress.step(&sink, &range).await.unwrap(), PageVerification::Pending));
    }
    assert_eq!(progress.seen_rows(), 1); // Membership is already present, but the remaining pages still matter.
    let before = serde_json::to_value(&progress).unwrap();
    assert_eq!(problem(progress.step(&sink, &range).await.err().unwrap()), DeliveryProblem::Integrity);
    assert_eq!(serde_json::to_value(&progress).unwrap(), before);
}
