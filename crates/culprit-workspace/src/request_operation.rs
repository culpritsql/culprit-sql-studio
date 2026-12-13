//! Request-scoped cancellation, worker admission and receipts from the owners of observable effects.
use culprit_model::{
    error::{Error, Result},
    error_detail::CollectionStop,
};
use std::future::Future;
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

tokio::task_local! { static CURRENT: RequestOperation; }

#[derive(Clone, Copy, PartialEq, Eq)]
enum Effect {
    Open,
    Cancelled,
    Committing,
}

#[derive(Default, PartialEq, Eq)]
enum WorkerAdmission {
    #[default]
    Unneeded,
    Waiting,
    Admitted,
}

/// Facts about completed work. Only the owner of the file, cache or provider read issues its receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectReceipt {
    MarkWritten,
    ReportSaved,
    PartialReport,
    AwaitingReport,
    ApprovedReadCompleted,
    MeasurementsCached,
    MeasurementsNotCached,
    CachedMeasurements,
}

#[derive(Default)]
struct Evidence {
    receipt: Option<EffectReceipt>,
    failure: Option<Error>,
    remaining_reports: usize,
    query_log_linked: bool,
    pending_approval: bool,
    presentation_failed: bool,
    statement_dispatched: bool,
    statement_result_withheld: bool,
    workers: WorkerAdmission,
}

impl Evidence {
    fn workers_admitted(&self) -> bool {
        self.workers != WorkerAdmission::Waiting
    }
}

pub struct RequestSettlement {
    pub receipt: Option<EffectReceipt>,
    pub failure: Option<Error>,
    pub pending_approval: bool,
    pub commit_started: bool,
    pub query_log_linked: bool,
    pub presentation_failed: bool,
    pub statement_result_withheld: bool,
    pub workers_admitted: bool,
}

impl RequestSettlement {
    /// Audit evidence is independent of the reply the requester was allowed to see.
    pub fn withheld_statement_message(&self) -> Option<String> {
        self.statement_result_withheld.then(|| crate::execution::approval::result_withheld().message)
    }
}

struct Owner {
    effect: watch::Sender<Effect>,
    evidence: Mutex<Evidence>,
    settle: Option<Box<dyn FnOnce(RequestSettlement) + Send + Sync>>,
}

impl Drop for Owner {
    fn drop(&mut self) {
        if let Some(settle) = self.settle.take() {
            let evidence = self.evidence.get_mut().unwrap();
            settle(RequestSettlement {
                receipt: evidence.receipt,
                query_log_linked: evidence.query_log_linked,
                failure: evidence.failure.take(),
                pending_approval: evidence.pending_approval,
                commit_started: *self.effect.borrow() == Effect::Committing,
                presentation_failed: evidence.presentation_failed,
                statement_result_withheld: evidence.statement_result_withheld,
                workers_admitted: evidence.workers_admitted(),
            });
        }
    }
}

#[derive(Clone)]
pub struct RequestOperation(Arc<Owner>);

impl Default for RequestOperation {
    fn default() -> Self {
        Self::observed(|_| {})
    }
}

impl RequestOperation {
    /// The observer runs once, after the last request or blocking worker has settled, including runtime teardown.
    pub fn observed(settle: impl FnOnce(RequestSettlement) + Send + Sync + 'static) -> Self {
        Self(Arc::new(Owner {
            effect: watch::channel(Effect::Open).0,
            evidence: Mutex::default(),
            settle: Some(Box::new(settle)),
        }))
    }

    pub async fn scope<T>(&self, work: impl Future<Output = T>) -> T {
        CURRENT.scope(self.clone(), work).await
    }

    pub(crate) fn current() -> Option<Self> {
        CURRENT.try_with(Clone::clone).ok()
    }

    pub(crate) fn in_worker<T>(&self, work: impl FnOnce() -> T) -> T {
        self.0.evidence.lock().unwrap().workers = WorkerAdmission::Admitted;
        CURRENT.sync_scope(self.clone(), work)
    }

    pub fn workers_admitted(&self) -> bool {
        self.0.evidence.lock().unwrap().workers_admitted()
    }

    pub(crate) fn require_worker(&self) {
        let mut evidence = self.0.evidence.lock().unwrap();
        if evidence.workers == WorkerAdmission::Unneeded {
            evidence.workers = WorkerAdmission::Waiting;
        }
    }

    fn update(change: impl FnOnce(&mut Evidence)) {
        let _ = CURRENT.try_with(|request| change(&mut request.0.evidence.lock().unwrap()));
    }

    pub(crate) fn record(receipt: EffectReceipt) {
        Self::update(|evidence| evidence.receipt = Some(receipt));
    }

    /// Save the result while the effect owner still has it, even if its async caller has gone away.
    pub(crate) fn record_result<T>(result: Result<T>, receipt: EffectReceipt) -> Result<T> {
        match &result {
            Ok(_) => Self::record(receipt),
            Err(error) => Self::update(|evidence| evidence.failure = Some(error.clone())),
        }
        result
    }

    pub(crate) fn statement_dispatched() {
        Self::update(|evidence| evidence.statement_dispatched = true);
    }

    /// Withhold the result only when this request passed the statement to its provider.
    pub fn withhold_dispatched_statement() {
        Self::update(|evidence| {
            evidence.statement_result_withheld = evidence.statement_dispatched;
        });
    }

    /// A file scan can publish connection metadata before its report. Later report writes remain cancellable.
    pub(crate) fn query_log_linked() {
        Self::update(|evidence| {
            evidence.query_log_linked = true;
            evidence.receipt = Some(EffectReceipt::AwaitingReport);
        });
    }

    pub(crate) fn check_cancellation() -> Result<()> {
        if Self::current().is_some_and(|request| *request.0.effect.borrow() == Effect::Cancelled) {
            return Err(CollectionStop::Cancelled.error());
        }
        Ok(())
    }

    pub(crate) fn expect_reports(count: usize) {
        Self::update(|evidence| evidence.remaining_reports = count);
    }

    pub(crate) fn report_indexed() {
        Self::update(|evidence| {
            evidence.remaining_reports = evidence.remaining_reports.saturating_sub(1);
            if evidence.remaining_reports == 0 {
                evidence.receipt = Some(EffectReceipt::ReportSaved);
            }
        });
    }

    pub(crate) fn approval_pending(&self, pending: bool) {
        self.0.evidence.lock().unwrap().pending_approval = pending;
    }

    /// The completed result failed while being shaped, before the final wire envelope.
    pub fn presentation_failed() {
        Self::update(|evidence| evidence.presentation_failed = true);
    }

    pub fn cancel_before_commit(&self) -> bool {
        self.claim(Effect::Cancelled)
    }

    fn claim(&self, decision: Effect) -> bool {
        self.0.effect.send_if_modified(|effect| {
            if *effect == Effect::Open {
                *effect = decision;
                true
            } else {
                false
            }
        });
        *self.0.effect.borrow() == decision
    }

    pub(crate) fn begin_commit() -> Result<()> {
        if Self::current().is_some_and(|request| !request.claim(Effect::Committing)) {
            return Err(CollectionStop::Cancelled.error());
        }
        Ok(())
    }

    pub async fn cancelled(&self) {
        let mut receiver = self.0.effect.subscribe();
        let _ = receiver.wait_for(|effect| *effect == Effect::Cancelled).await;
    }

    pub(crate) async fn current_cancelled() {
        if let Some(request) = Self::current() {
            request.cancelled().await;
        } else {
            std::future::pending::<()>().await;
        }
    }
}
