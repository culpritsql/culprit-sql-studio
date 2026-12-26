//! How long a read may take on its server.
use crate::SessionRecord;
use culprit_protocol::CollectionBudget;
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::time::Instant;

/// The total time of one read. Its limit protects the server, so what the collector does on its own disk doesn't count.
/// It begins with the first request, when it's saved that the read may be running. The wait for the record of a new
/// connection comes on top. Everything that belongs to the read shares it.
#[derive(Clone)]
pub struct ReadTime {
    total: Duration,
    record: SessionRecord,
    began: Arc<OnceLock<Began>>,
}

struct Began {
    at: Instant,
    /// How long this operation had waited for its record until then.
    waited: Duration,
}

impl ReadTime {
    pub fn new(budget: &CollectionBudget, record: SessionRecord) -> Self {
        Self { total: Duration::from_millis(budget.total_timeout_ms.into()), record, began: Arc::default() }
    }

    /// When the time is over, as far as anybody knows now. Whoever asks first is about to send the first request.
    pub fn end(&self) -> Instant {
        let waited = self.waited();
        let began = self.began.get_or_init(|| Began { at: Instant::now(), waited });
        began.at + self.total + waited.saturating_sub(began.waited)
    }

    /// Zero once the time is over.
    pub fn remaining(&self) -> Duration {
        self.end().saturating_duration_since(Instant::now())
    }

    /// How much of it is over. A wait that comes on top doesn't count.
    pub fn elapsed(&self) -> Duration {
        self.total.saturating_sub(self.remaining())
    }

    /// Does one step of the read. None if it takes longer than this, without the wait for a record that it writes.
    pub async fn limit<T>(&self, limit: Duration, step: impl Future<Output = T>) -> Option<T> {
        let (began, before) = (Instant::now(), self.waited());
        let end = || began + limit + self.waited().saturating_sub(before);
        tokio::pin!(step);
        loop {
            if let Ok(result) = tokio::time::timeout_at(end(), &mut step).await {
                return Some(result);
            }
            if Instant::now() >= end() {
                return None;
            }
        }
    }

    fn waited(&self) -> Duration {
        self.record.journal().map_or(Duration::ZERO, |journal| journal.waited())
    }
}

/// A record on a slow disk, for the tests of everybody who reads.
#[cfg(any(test, feature = "test-support"))]
pub mod slow_record {
    use super::*;
    use culprit_model::Result;
    use culprit_protocol::lost_read::{RecordedSession, SessionJournal, StatementKind};
    use std::{any::Any, sync::Mutex};

    pub struct SlowRecord {
        takes: Duration,
        known: Mutex<Vec<RecordedSession>>,
        /// How long the writes took that have ended, and when the running one began.
        waited: Mutex<(Duration, Option<Instant>)>,
    }

    impl SlowRecord {
        /// Each session takes so long to write down.
        pub fn taking(takes: Duration) -> Arc<Self> {
            Arc::new(Self { takes, known: Mutex::default(), waited: Mutex::default() })
        }
    }

    #[async_trait::async_trait]
    impl SessionJournal for SlowRecord {
        async fn opening(&self) -> Result<()> {
            Ok(())
        }
        async fn opened(&self, session: Option<RecordedSession>) -> Result<()> {
            self.waited.lock().unwrap().1 = Some(Instant::now());
            tokio::time::sleep(self.takes).await;
            let waited = self.waited();
            *self.waited.lock().unwrap() = (waited, None);
            self.known.lock().unwrap().extend(session);
            Ok(())
        }
        /// Only the names of the sessions take time here.
        async fn sending(&self, _: &RecordedSession, _: StatementKind) -> Result<()> {
            Ok(())
        }
        async fn nothing_sent(&self) {
            unreachable!("every login to a scripted server succeeds")
        }
        fn names(&self, session: &RecordedSession) -> bool {
            self.known.lock().unwrap().contains(session)
        }
        fn lock(&self) -> Option<Arc<dyn Any + Send + Sync>> {
            Some(Arc::new(()))
        }
        fn waited(&self) -> Duration {
            let (ended, running) = *self.waited.lock().unwrap();
            ended + running.map_or(Duration::ZERO, |since| since.elapsed())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{slow_record::SlowRecord, *};
    use culprit_protocol::lost_read::SessionJournal;

    const S: fn(u64) -> Duration = Duration::from_secs;

    fn ten_seconds(takes: Duration) -> (ReadTime, Arc<SlowRecord>) {
        let (record, disk) = (SessionRecord::default(), SlowRecord::taking(takes));
        record.keep_in(disk.clone());
        let budget = CollectionBudget { total_timeout_ms: 10_000, ..Default::default() };
        (ReadTime::new(&budget, record), disk)
    }

    #[tokio::test(start_paused = true)]
    async fn it_begins_with_the_first_request_and_every_part_of_the_read_shares_it() {
        let (time, _) = ten_seconds(S(0));
        let part = time.clone();
        tokio::time::sleep(S(60)).await;
        assert_eq!((time.remaining(), time.elapsed()), (S(10), S(0)));
        tokio::time::sleep(S(4)).await;
        assert_eq!((part.remaining(), part.elapsed()), (S(6), S(4)));
        tokio::time::sleep(S(7)).await;
        assert_eq!((time.remaining(), part.remaining()), (S(0), S(0)));
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_for_a_record_comes_on_top_and_the_servers_own_time_does_not() {
        let (time, disk) = ten_seconds(S(30));
        disk.opened(None).await.unwrap();
        assert_eq!(time.remaining(), S(10), "an earlier record is no part of this read");
        let connect = async |server: Duration| {
            tokio::time::sleep(server).await;
            disk.opened(None).await.unwrap();
        };
        assert_eq!(time.limit(time.remaining(), connect(S(3))).await, Some(()));
        assert_eq!(time.remaining(), S(7));
        let began = Instant::now();
        assert_eq!(time.limit(S(2), connect(S(3))).await, None);
        assert_eq!((began.elapsed(), time.remaining()), (S(2), S(5)));
    }
}
