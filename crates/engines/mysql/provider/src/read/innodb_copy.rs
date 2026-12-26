//! When this process last read InnoDB's shared copy of each server. Every connection to it counts, whoever opened it.
use culprit_mysql_knowledge::reads::innodb_copy::RENEWED_AFTER;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    time::Duration,
};
use tokio::time::Instant;

#[derive(Default)]
struct Reads {
    running: u32,
    last_ended: Option<Instant>,
}

#[derive(Clone, Default)]
pub(crate) struct CopyReads(Arc<Mutex<Reads>>);

type Servers = BTreeMap<(String, u16), Weak<Mutex<Reads>>>;
static SERVERS: Mutex<Servers> = Mutex::new(BTreeMap::new());

impl CopyReads {
    pub fn of_server(host: &str, port: u16) -> Self {
        let mut servers = SERVERS.lock().unwrap_or_else(PoisonError::into_inner);
        servers.retain(|_, reads| reads.strong_count() > 0);
        let server = (host.to_ascii_lowercase(), port);
        if let Some(known) = servers.get(&server).and_then(Weak::upgrade) {
            return Self(known);
        }
        let reads = Self::default();
        servers.insert(server, Arc::downgrade(&reads.0));
        reads
    }

    /// Keep it as long as the statement runs.
    pub fn reading(&self) -> Reading {
        self.state().running += 1;
        Reading(self.clone())
    }

    /// Waits until the server makes a new copy for the next read. `false` if it can't be sure of that in time.
    pub async fn until_renewed(&self, at_most: Duration) -> bool {
        let end = Instant::now() + at_most;
        loop {
            let quiet_at = {
                let reads = self.state();
                let last = if reads.running > 0 { Some(Instant::now()) } else { reads.last_ended };
                last.map(|last| last + RENEWED_AFTER).filter(|quiet_at| *quiet_at > Instant::now())
            };
            let Some(quiet_at) = quiet_at else { return true };
            if quiet_at > end {
                return false;
            }
            tokio::time::sleep_until(quiet_at).await;
        }
    }

    fn state(&self) -> MutexGuard<'_, Reads> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) struct Reading(CopyReads);

impl Drop for Reading {
    fn drop(&mut self) {
        let mut reads = self.0.state();
        reads.running -= 1;
        reads.last_ended = Some(Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_mysql_knowledge::reads::innodb_copy::WAITS_AT_MOST;

    async fn waited(copy: &CopyReads) -> (bool, Duration) {
        let began = Instant::now();
        (copy.until_renewed(WAITS_AT_MOST).await, began.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn a_question_waits_only_for_what_is_left_of_the_time_since_the_last_read() {
        let copy = CopyReads::default();
        assert_eq!(waited(&copy).await, (true, Duration::ZERO), "nobody has read it");
        drop(copy.reading());
        tokio::time::sleep(Duration::from_millis(30)).await;
        let (is_renewed, waited_for) = waited(&copy).await;
        let left = RENEWED_AFTER - Duration::from_millis(30);
        assert!(is_renewed && (left..left + Duration::from_millis(5)).contains(&waited_for), "{waited_for:?}");
        assert_eq!(waited(&copy).await, (true, Duration::ZERO));
    }

    /// The poll and a question use connections of their own.
    #[tokio::test(start_paused = true)]
    async fn a_read_of_another_connection_to_the_server_starts_the_time_again() {
        let question = CopyReads::of_server("db.example", 3306);
        let poll = CopyReads::of_server("DB.example", 3306);
        drop(question.reading());
        let polled = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let reading = poll.reading();
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(reading);
        });
        let (is_renewed, waited) = waited(&question).await;
        assert!(is_renewed && waited >= Duration::from_millis(250) + RENEWED_AFTER, "{waited:?}");
        polled.await.unwrap();

        drop(CopyReads::of_server("db.example", 3307).reading());
        assert!(question.until_renewed(Duration::ZERO).await, "another server");
    }

    #[tokio::test(start_paused = true)]
    async fn a_question_that_finds_no_quiet_moment_says_so_in_time() {
        let copy = CopyReads::default();
        let poll = copy.clone();
        let busy = tokio::spawn(async move {
            loop {
                drop(poll.reading());
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        tokio::task::yield_now().await;
        let (is_renewed, waited) = waited(&copy).await;
        assert!(!is_renewed && waited <= WAITS_AT_MOST, "{waited:?}");
        busy.abort();
    }
}
