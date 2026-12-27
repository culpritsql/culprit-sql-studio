//! How long one round of planning or upkeep may hold the slot that all reads share.
use crate::collector::diagnostics::ArchiveWait;
use std::{
    pin::Pin,
    sync::{
        Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{sync::Notify, time::Instant};
use tokio_util::sync::CancellationToken;

/// Enough for a round on a usual disk.
const USUAL: Duration = Duration::from_secs(2);
/// What one round waits for the archive, all its reads together. A little longer than the ten seconds after which an
/// archive that gives no answer counts as silent, because nobody asks a silent one for some minutes.
const ARCHIVE: Duration = Duration::from_secs(12);

/// A round is stopped when its time is up, and what it hadn't finished starts over in the next one. If every round got
/// the same time, work that takes longer than that on a slow disk would never be done. So a round whose own work took all
/// its time before it finished anything gets twice as long the next time. An archive that doesn't answer is no reason for
/// a longer round. And no round gets more time than the polls leave.
pub(in crate::collector::fleet) struct RoundTime {
    usual: Duration,
    /// What the last round needed.
    needs: Mutex<Duration>,
}

impl Default for RoundTime {
    fn default() -> Self {
        Self { usual: USUAL, needs: Mutex::default() }
    }
}

/// What a round that is running knows about its time.
pub(in crate::collector::fleet) struct Round {
    began: Instant,
    /// How long its own work may take.
    limit: Duration,
    /// How long it may take with everything that it waits for.
    at_most: Duration,
    /// Cancelled when the time is up.
    pub stopped: CancellationToken,
    first: OnceLock<Duration>,
    archive: Mutex<Waited>,
    answered: Notify,
    gave_up: AtomicBool,
}

#[derive(Clone, Copy, Default)]
struct Waited {
    before: Duration,
    since: Option<Instant>,
}

impl Waited {
    fn total(self) -> Duration {
        self.before + self.since.map_or(Duration::ZERO, |since| since.elapsed())
    }
}

impl Round {
    /// Something is done that the next round doesn't have to do again.
    pub fn finished_one(&self) {
        if !self.stopped.is_cancelled() {
            self.first.get_or_init(|| self.own_work());
        }
    }

    /// Its time was up while it waited for the archive.
    pub fn gave_the_archive_up(&self) -> bool {
        self.gave_up.load(Ordering::Relaxed)
    }

    fn waited(&self) -> MutexGuard<'_, Waited> {
        self.archive.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn own_work(&self) -> Duration {
        self.began.elapsed().saturating_sub(self.waited().total())
    }

    /// Returns when the time is up.
    async fn is_over(&self) {
        loop {
            let mut left = self.at_most.saturating_sub(self.began.elapsed());
            if self.waited().since.is_none() {
                left = left.min(self.limit.saturating_sub(self.own_work()));
            }
            if left.is_zero() {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(left) => {}
                _ = self.answered.notified() => {}
            }
        }
    }
}

impl ArchiveWait for Round {
    fn cancellation(&self) -> &CancellationToken {
        &self.stopped
    }

    fn begins(&self) -> Duration {
        let mut waited = self.waited();
        let left = ARCHIVE.saturating_sub(waited.before);
        waited.since = (!left.is_zero()).then(Instant::now);
        left
    }

    fn ends(&self, answered: bool) {
        let mut waited = self.waited();
        *waited = Waited { before: waited.total(), since: None };
        drop(waited);
        self.answered.notify_one();
        if !answered && self.stopped.is_cancelled() {
            self.gave_up.store(true, Ordering::Relaxed);
        }
    }
}

impl RoundTime {
    /// For a test whose rounds have to get everything done, also on a computer that is busy with something else.
    #[cfg(test)]
    pub fn of(usual: Duration) -> Self {
        Self { usual, ..Self::default() }
    }

    fn limit(&self) -> Duration {
        self.usual.max(*self.needs.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// `at_most` is what the polls leave.
    pub fn begin(&self, at_most: Duration) -> Round {
        Round {
            began: Instant::now(),
            limit: self.limit(),
            at_most,
            stopped: CancellationToken::new(),
            first: OnceLock::new(),
            archive: Mutex::default(),
            answered: Notify::new(),
            gave_up: AtomicBool::new(false),
        }
    }

    /// Stops the work through the token of its round when the time is up. A cache commit that has begun is awaited, never
    /// dropped to satisfy a timer; there is no detached cancellation task or native source future here.
    /// The work is boxed, because every future around it would otherwise hold a copy of the whole round on the stack.
    pub async fn run<T>(
        &self,
        round: &Round,
        cancellation: &CancellationToken,
        work: Pin<Box<impl Future<Output = T>>>,
    ) -> T {
        let finished = CancellationToken::new();
        let work = async {
            let result = work.await;
            finished.cancel();
            result
        };
        let relay = async {
            tokio::select! { biased;
                _ = cancellation.cancelled() => round.stopped.cancel(),
                _ = round.is_over() => round.stopped.cancel(),
                _ = finished.cancelled() => {},
            }
        };
        let result = tokio::join!(work, relay).0;
        let own_work = round.own_work();
        let needs = match round.first.get() {
            Some(first) => Some(*first * 2),
            None if round.stopped.is_cancelled() && !cancellation.is_cancelled() && own_work >= round.limit => {
                Some(own_work * 2)
            }
            None => None,
        };
        if let Some(needs) = needs {
            *self.needs.lock().unwrap_or_else(PoisonError::into_inner) = needs;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::diagnostics::read_recovery;

    const S: fn(u64) -> Duration = Duration::from_secs;

    /// Rounds of work that always starts over and takes this long. Returns the time that each one could have.
    async fn rounds(time: &RoundTime, at_most: Duration, takes: Duration, count: usize) -> Vec<u64> {
        let mut limits = vec![];
        for _ in 0..count {
            let (round, began) = (time.begin(at_most), Instant::now());
            let work = Box::pin(async {
                tokio::select! {
                    _ = tokio::time::sleep(takes) => round.finished_one(),
                    _ = round.stopped.cancelled() => {}
                }
            });
            time.run(&round, &CancellationToken::new(), work).await;
            assert!(began.elapsed() <= at_most, "{:?} of {at_most:?}", began.elapsed());
            limits.push(round.limit.as_secs());
        }
        limits
    }

    #[tokio::test(start_paused = true)]
    async fn work_that_never_fits_into_a_round_gets_longer_ones_until_it_does() {
        let (time, any) = (RoundTime::default(), Duration::MAX);
        assert_eq!(rounds(&time, any, Duration::from_millis(500), 3).await, [2, 2, 2]);
        assert_eq!(rounds(&time, any, S(13), 5).await, [2, 4, 8, 16, 26]);
        // Once the disk is quick again, so are the rounds.
        assert_eq!(rounds(&time, any, Duration::from_millis(500), 2).await, [26, 2]);
    }

    /// `rounds` itself checks that none of them takes longer than the polls leave.
    #[tokio::test(start_paused = true)]
    async fn no_round_takes_more_time_than_the_polls_leave() {
        let time = RoundTime::default();
        assert_eq!(rounds(&time, S(5), S(13), 100).await[..4], [2, 4, 8, 8]);
        assert_eq!(rounds(&time, S(15), S(13), 2).await, [8, 16], "as soon as they leave enough");
    }

    /// One after the other. Returns how long each round took.
    async fn asks(time: &RoundTime, at_most: Duration, answers_after: Duration, count: usize) -> Vec<(u64, bool)> {
        let mut took = vec![];
        for _ in 0..count {
            let (round, began) = (time.begin(at_most), Instant::now());
            let work = Box::pin(async {
                for _ in 0..3 {
                    let answer = async {
                        tokio::time::sleep(answers_after).await;
                        Ok(())
                    };
                    if read_recovery(answer, &round).await.unwrap().is_some() {
                        round.finished_one();
                    }
                }
            });
            time.run(&round, &CancellationToken::new(), work).await;
            assert_eq!(time.limit(), USUAL, "the archive is no reason for a longer round");
            took.push((began.elapsed().as_secs(), round.gave_the_archive_up()));
        }
        took
    }

    #[tokio::test(start_paused = true)]
    async fn an_archive_that_never_answers_makes_no_round_longer() {
        let time = RoundTime::default();
        assert_eq!(asks(&time, Duration::MAX, S(3_600), 100).await, [(12, false); 100]);
        assert_eq!(asks(&time, S(5), S(3_600), 100).await, [(5, true); 100]);
        // A slow one has the same time for all that a round asks.
        assert_eq!(asks(&time, Duration::MAX, S(3), 1).await, [(9, false)]);
        assert_eq!(asks(&time, Duration::MAX, S(5), 1).await, [(12, false)]);
    }

    #[tokio::test(start_paused = true)]
    async fn own_work_beside_a_slow_archive_has_all_its_time() {
        let time = RoundTime::default();
        let round = time.begin(Duration::MAX);
        let work = Box::pin(async {
            let slow = async {
                tokio::time::sleep(S(9)).await;
                Ok(())
            };
            read_recovery(slow, &round).await.unwrap().unwrap();
            tokio::time::sleep(Duration::from_millis(1_900)).await;
            assert!(!round.stopped.is_cancelled());
            round.stopped.cancelled().await;
        });
        time.run(&round, &CancellationToken::new(), work).await;
        assert_eq!((round.began.elapsed(), time.limit()), (S(11), S(4)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_round_that_was_cancelled_or_had_nothing_to_do_says_nothing_about_the_next_one() {
        let time = RoundTime::default();
        let (round, cancellation) = (time.begin(Duration::MAX), CancellationToken::new());
        let wait = Box::pin(round.stopped.cancelled());
        let cancel = async {
            tokio::time::sleep(S(1)).await;
            cancellation.cancel();
        };
        tokio::join!(time.run(&round, &cancellation, wait), cancel);
        assert_eq!(time.limit(), USUAL);
        let round = time.begin(Duration::MAX);
        time.run(&round, &CancellationToken::new(), Box::pin(async {})).await;
        assert_eq!(time.limit(), USUAL);
    }
}
