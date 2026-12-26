//! The clock of a run begins at zero, but some reads have waited since before that.
use super::Duration;

/// A moment on the clock of this run, or one before the run began.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Moment {
    at: Duration,
    /// How long before the start it was. `at` is zero then.
    before: Duration,
}

impl Moment {
    /// The moment that was so long before `now`.
    pub(super) fn ago(ago: Duration, now: Duration) -> Self {
        Self { at: now.saturating_sub(ago), before: ago.saturating_sub(now) }
    }

    /// How long ago it is.
    pub(super) fn age(self, now: Duration) -> Duration {
        now.saturating_sub(self.at).saturating_add(self.before)
    }

    /// When so much time has passed since then, or the start if that was earlier.
    pub(super) fn plus(self, time: Duration) -> Duration {
        self.at.saturating_add(time.saturating_sub(self.before))
    }
}

impl From<Duration> for Moment {
    fn from(at: Duration) -> Self {
        Self { at, before: Duration::ZERO }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_moment_before_the_start_keeps_its_age() {
        let seconds = Duration::from_secs;
        let before = Moment::ago(seconds(100), seconds(40));
        assert_eq!([40, 50].map(|now| before.age(seconds(now))), [seconds(100), seconds(110)]);
        assert_eq!([30, 60, 90].map(|time| before.plus(seconds(time))), [0, 0, 30].map(seconds));
        let after = Moment::ago(seconds(100), seconds(140));
        assert_eq!(
            (after, after.age(seconds(150)), after.plus(seconds(5))),
            (seconds(40).into(), seconds(110), seconds(45))
        );
    }
}
