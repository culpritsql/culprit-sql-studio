use super::*;
use culprit_protocol::lost_read::{RecordedSession, StatementKind};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use tokio::time::advance;

const S: fn(u64) -> Duration = Duration::from_secs;

/// Whoever admits the read. Its disk takes 30 seconds for the record, and its permission ends with this check.
struct Owner {
    ends_with: u32,
    checks: AtomicU32,
    saved: AtomicU32,
}
impl Owner {
    fn whose_permission_ends_with(check: u32) -> Self {
        Self { ends_with: check, checks: AtomicU32::new(0), saved: AtomicU32::new(0) }
    }
}
#[async_trait::async_trait]
impl Admits for Owner {
    fn recheck(&self) -> Result<()> {
        if self.checks.fetch_add(1, SeqCst) + 1 >= self.ends_with {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }
    async fn save(&self) -> Result<()> {
        advance(S(30)).await;
        self.saved.fetch_add(1, SeqCst);
        Ok(())
    }
}

fn reason<T: std::fmt::Debug>(result: Result<T>) -> CollectionStop {
    CollectionStop::from_error(&result.unwrap_err())
}

#[tokio::test(start_paused = true)]
async fn a_slow_write_costs_a_read_nothing_of_its_window_and_everything_is_checked_after_it() {
    let (owner, budget) = (Owner::whose_permission_ends_with(u32::MAX), CollectionBudget::default());
    let admission = ReadAdmission::asked_of(&owner);
    assert_eq!(reason(admission.window()), CollectionStop::AdmissionExpired, "nobody has admitted it yet");
    let window = admission.admit(&budget).await.unwrap();
    assert_eq!(window.start_before(), Instant::now() + SOURCE_ADMISSION_START_WINDOW);
    assert_eq!((owner.checks.load(SeqCst), owner.saved.load(SeqCst)), (2, 1));
    // Another write, for the record of the connection.
    advance(S(30)).await;
    assert_eq!(reason(admission.window().unwrap().check_start()), CollectionStop::AdmissionExpired);
    admission.renew(&budget).unwrap().check_start().unwrap();
    assert_eq!(admission.window().unwrap().start_before(), Instant::now() + SOURCE_ADMISSION_START_WINDOW);
    assert_eq!((owner.checks.load(SeqCst), owner.saved.load(SeqCst)), (3, 1), "it is checked again, but saved once");
}

#[tokio::test(start_paused = true)]
async fn a_read_that_loses_its_permission_has_no_window_whenever_that_is_noticed() {
    let budget = CollectionBudget::default();
    for (check, saved) in [(1, 0), (2, 1), (3, 1)] {
        let owner = Owner::whose_permission_ends_with(check);
        let admission = ReadAdmission::asked_of(&owner);
        let mut admitted = admission.admit(&budget).await;
        if check == 3 {
            admitted.unwrap();
            admitted = admission.renew(&budget);
        }
        assert_eq!(reason(admitted), CollectionStop::SourceChanged, "check {check}");
        assert_eq!(reason(admission.window()), CollectionStop::AdmissionExpired, "check {check}");
        assert_eq!(owner.saved.load(SeqCst), saved, "check {check}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_window_that_somebody_else_granted_is_never_made_longer() {
    let budget = CollectionBudget::default();
    let granted = CollectionAdmissionWindow::new(Instant::now(), &budget).unwrap();
    let admission = ReadAdmission::granted(granted);
    advance(SOURCE_ADMISSION_START_WINDOW).await;
    for window in [admission.admit(&budget).await, admission.renew(&budget), admission.window()] {
        assert_eq!(reason(window.unwrap().check_start()), CollectionStop::AdmissionExpired);
    }
}

/// It has waited so many seconds for its disk.
#[derive(Default)]
struct SlowRecord(AtomicU64);
#[async_trait::async_trait]
impl SessionJournal for SlowRecord {
    async fn opening(&self) -> Result<()> {
        unreachable!()
    }
    async fn opened(&self, _: Option<RecordedSession>) -> Result<()> {
        unreachable!()
    }
    async fn sending(&self, _: &RecordedSession, _: StatementKind) -> Result<()> {
        unreachable!()
    }
    async fn nothing_sent(&self) {
        unreachable!()
    }
    fn names(&self, _: &RecordedSession) -> bool {
        unreachable!()
    }
    fn waited(&self) -> Duration {
        S(self.0.load(SeqCst))
    }
}

/// A read that ends too early shows nothing of a busy server, and one that ends too late goes on burdening it.
#[tokio::test(start_paused = true)]
async fn a_read_has_its_whole_time_and_the_waits_for_its_record_on_top() {
    let (started, record) = (Instant::now(), SlowRecord::default());
    time_is_over(started + S(10), None).await;
    assert_eq!(started.elapsed(), S(10));
    record.0.store(3, SeqCst);
    let slow_disk = async {
        tokio::time::sleep(S(5)).await;
        record.0.store(7, SeqCst);
    };
    tokio::join!(time_is_over(started + S(20), Some(&record)), slow_disk);
    assert_eq!(started.elapsed(), S(24), "what it waited before counts for an earlier read");
}
