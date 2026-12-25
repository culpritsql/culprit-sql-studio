//! How long a hold lasts whose reads the server ends by its own time limit. The engines say which limit that is and what it
//! ends. This is the only place that makes a wait of it.
use culprit_protocol::lost_read::RecordedSessions;
use std::time::Duration;

/// How often the longest statement fits into the wait, for a limit that a busy server enforces late.
const SAFETY: u32 = 3;
const SHORTEST: Duration = Duration::from_secs(5 * 60);
const LONGEST_REPEATED: Duration = Duration::from_secs(60 * 60);

/// `None` if the server didn't confirm that it ends each of these reads. Then only its answer or a person ends the hold.
pub(super) fn safe(sessions: &RecordedSessions) -> Option<Duration> {
    Some(sessions.longest_statement()?.saturating_mul(SAFETY).max(SHORTEST))
}

/// The wait after contact was lost again in the first read after such a wait, `losses` times in a row. A bad network
/// mustn't pile up reads on the server.
pub(super) fn repeated(wait: Duration, losses: u32) -> Duration {
    let factor = 2_u32.saturating_pow(losses);
    wait.saturating_mul(factor).min(LONGEST_REPEATED).max(wait)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::fleet::holds::tests::{limited, sending};

    #[test]
    fn the_wait_is_three_times_the_longest_statement_and_at_least_five_minutes() {
        for (longest, expected) in [(1, 300), (100, 300), (101, 303), (620, 1_860)] {
            assert_eq!(safe(&limited(longest)), Some(Duration::from_secs(expected)), "{longest} s");
        }
        assert_eq!(safe(&RecordedSessions { unnamed: true, ..limited(1) }), None);
        assert_eq!(safe(&RecordedSessions::default()), None);
    }

    #[test]
    fn a_server_that_goes_on_sending_for_longer_holds_its_group_for_longer() {
        let minutes = |own: u64| safe(&sending(60, own * 60)).map(|wait| wait.as_secs() / 60);
        assert_eq!([0, 1, 4, 20].map(minutes), [5, 6, 15, 63].map(Some));
        let wait = safe(&sending(60, 20 * 60)).unwrap();
        assert_eq!(repeated(wait, 1), wait, "the longest repeated wait doesn't shorten it");
    }

    #[test]
    fn each_loss_in_a_row_doubles_the_wait_up_to_an_hour() {
        let minutes = |wait: u64, losses| repeated(Duration::from_secs(wait * 60), losses).as_secs() / 60;
        assert_eq!([0, 1, 2, 3, 4, 40].map(|losses| minutes(5, losses)), [5, 10, 20, 40, 60, 60]);
        assert_eq!([0, 1].map(|losses| minutes(90, losses)), [90, 90], "it never gets shorter");
    }
}
