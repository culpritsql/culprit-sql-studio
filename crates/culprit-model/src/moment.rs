//! Troubles that were over at once: when that was, and how often the same one came back.
use crate::{UtcInstant, time::parse_clock};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Enough for a time with nanoseconds and an offset.
pub const MAX_CLOCK_BYTES: usize = 40;

/// A finding that was so old when it arrived raises no alert, or else a new version of the rules would tell about weeks of
/// old reads. The answers about its hour have it. It is news again when nobody found it for so long. An incident is told
/// once, and has no such limit if it went on for a while. One that was over in a moment has it, such as a deadlock or a
/// failed job: if its first time was too old, it is told with the first one that isn't.
pub const NEWS_HOURS: u32 = 24;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "clock", content = "time", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum MomentTime {
    Utc(UtcInstant),
    /// The server only counts it. So it happened between two reads, once or more often.
    Between {
        after: UtcInstant,
        until: UtcInstant,
    },
    /// The server doesn't say in which time zone. It can't be compared with any other time.
    OfServer(String),
}

impl MomentTime {
    pub fn is_valid(&self) -> bool {
        match self {
            Self::OfServer(time) => is_clock(time),
            Self::Between { after, until } => after < until,
            Self::Utc(_) => true,
        }
    }

    /// The times of one log are all on the same clock.
    pub fn is_no_later_than(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Utc(one), Self::Utc(other)) => one <= other,
            (Self::OfServer(one), Self::OfServer(other)) => one <= other,
            _ => false,
        }
    }
}

pub fn is_clock(time: &str) -> bool {
    time.len() <= MAX_CLOCK_BYTES && parse_clock(time).is_some()
}

/// What was over at once. It can happen again and then have an incident of its own.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct MomentTrouble {
    /// The same for every incident about it.
    pub key: String,
    /// Two deadlocks are the same trouble if they have the same pattern and the same tables.
    pub is_deadlock: bool,
}

/// How often one trouble happened, as the row of its incident says it. The same trouble can have several incidents, and
/// each of them counts its own times.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Happened {
    pub trouble: MomentTrouble,
    pub times: u32,
    /// The last time. `None` if the server records no time for it.
    pub last: Option<MomentTime>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_is_a_time_of_a_length_that_any_server_writes() {
        let with_spaces = |spaces: usize| format!("2026-10-11T12:00:00.123456789{}UTC", " ".repeat(spaces));
        assert_eq!(with_spaces(8).len(), MAX_CLOCK_BYTES);
        assert!(is_clock(&with_spaces(8)) && !is_clock(&with_spaces(9)));
        assert!(!is_clock("yesterday"));
        assert!(MomentTime::OfServer("2026-10-11 12:00:00".into()).is_valid());
        assert!(!MomentTime::OfServer("yesterday".into()).is_valid());
    }

    #[test]
    fn two_times_of_one_clock_have_an_order_and_two_clocks_have_none() {
        let utc = |time: &str| UtcInstant::parse(time).unwrap();
        let [first, second] = ["2026-10-11T12:00:00Z", "2026-10-11T12:00:01Z"].map(utc);
        let between =
            |after: &UtcInstant, until: &UtcInstant| MomentTime::Between { after: after.clone(), until: until.clone() };
        assert!(between(&first, &second).is_valid());
        assert!(!between(&second, &first).is_valid() && !between(&first, &first).is_valid());

        let on_server = ["2026-10-11 12:00:00", "2026-10-11 12:00:01"].map(|time| MomentTime::OfServer(time.into()));
        let in_utc = [first, second].map(MomentTime::Utc);
        for [one, other] in [&on_server, &in_utc] {
            assert!(one.is_no_later_than(other) && one.is_no_later_than(one) && !other.is_no_later_than(one));
        }
        assert!(!on_server[0].is_no_later_than(&in_utc[1]) && !in_utc[0].is_no_later_than(&on_server[1]));
    }
}
