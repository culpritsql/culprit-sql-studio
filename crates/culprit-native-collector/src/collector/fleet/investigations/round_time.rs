//! How long one round of planning or upkeep may hold the slot that all reads share.
use std::{
    pin::Pin,
    sync::{Mutex, OnceLock, PoisonError},
    time::Duration,
};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Enough for a round on a usual disk.
const USUAL: Duration = Duration::from_secs(2);

/// A round is stopped when its time is up, and what it hadn't finished starts over in the next one. If every round got
/// the same time, work that takes longer than that on a slow disk or with a slow archive would never be done. So a round
/// that had to stop before it finished anything gets twice as long the next time.
#[derive(Default)]
pub(super) struct RoundTime(Mutex<Duration>);

/// What a round that is running knows about its time.
pub(super) struct Round {
    began: Instant,
    /// Cancelled when the time is up.
    pub stopped: CancellationToken,
    first: OnceLock<Duration>,
}

impl Round {
    /// Something is done that the next round doesn't have to do again.
    pub fn finished_one(&self) {
        if !self.stopped.is_cancelled() {
            self.first.get_or_init(|| self.began.elapsed());
        }
    }
}

impl RoundTime {
    pub fn limit(&self) -> Duration {
        USUAL.max(*self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn begin(&self) -> Round {
        Round { began: Instant::now(), stopped: CancellationToken::new(), first: OnceLock::new() }
    }

    /// Stops the work through the token of its round when the time is up. A cache commit that has begun is awaited, never
    /// dropped to satisfy a timer; there is no detached cancellation task or native source future here.
    /// The work is boxed, because every future around it would otherwise hold a copy of the whole round on the stack.
    pub async fn run<T>(
        &self,
        round: &Round,
        limit: Duration,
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
                _ = tokio::time::sleep(limit) => round.stopped.cancel(),
                _ = finished.cancelled() => {},
            }
        };
        let result = tokio::join!(work, relay).0;
        let needs = match round.first.get() {
            Some(first) => Some(*first * 2),
            None if round.stopped.is_cancelled() && !cancellation.is_cancelled() => {
                // A poll can leave less time than this work may have. That says nothing about more than it had.
                Some(self.limit().max(limit.max(round.began.elapsed()) * 2))
            }
            None => None,
        };
        if let Some(needs) = needs {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner) = needs;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rounds of work that always starts over and takes this long. Returns the time that each one had.
    async fn rounds(time: &RoundTime, takes: Duration, count: usize) -> Vec<u64> {
        let mut limits = vec![];
        for _ in 0..count {
            let (round, limit) = (time.begin(), time.limit());
            let work = Box::pin(async {
                tokio::select! {
                    _ = tokio::time::sleep(takes) => round.finished_one(),
                    _ = round.stopped.cancelled() => {}
                }
            });
            time.run(&round, limit, &CancellationToken::new(), work).await;
            limits.push(limit.as_secs());
        }
        limits
    }

    #[tokio::test(start_paused = true)]
    async fn work_that_never_fits_into_a_round_gets_longer_ones_until_it_does() {
        let time = RoundTime::default();
        assert_eq!(rounds(&time, Duration::from_millis(500), 3).await, [2, 2, 2]);
        assert_eq!(rounds(&time, Duration::from_secs(13), 5).await, [2, 4, 8, 16, 26]);
        // Once the disk is quick again, so are the rounds.
        assert_eq!(rounds(&time, Duration::from_millis(500), 2).await, [26, 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_round_that_a_poll_cuts_short_asks_for_no_more_than_twice_what_it_had() {
        let time = RoundTime::default();
        for (had, next) in [(3, 6), (3, 6), (1, 6), (6, 12)] {
            let round = time.begin();
            let work = Box::pin(round.stopped.cancelled());
            time.run(&round, Duration::from_secs(had), &CancellationToken::new(), work).await;
            assert_eq!(time.limit(), Duration::from_secs(next), "after {had} s");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_round_that_was_cancelled_or_had_nothing_to_do_says_nothing_about_the_next_one() {
        let time = RoundTime::default();
        let (round, cancellation) = (time.begin(), CancellationToken::new());
        let wait = Box::pin(round.stopped.cancelled());
        let cancel = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            cancellation.cancel();
        };
        tokio::join!(time.run(&round, time.limit(), &cancellation, wait), cancel);
        assert_eq!(time.limit(), USUAL);
        let round = time.begin();
        time.run(&round, time.limit(), &CancellationToken::new(), Box::pin(async {})).await;
        assert_eq!(time.limit(), USUAL);
    }
}
