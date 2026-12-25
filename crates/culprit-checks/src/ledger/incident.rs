//! What an hour changes in the incident of a statement. There's one incident as long as the statement needs that much.
use super::{DAYS_WITH_HOURS, HeavyHour, HoursBefore, Ledger, first_open_hour};
use crate::query_family::recorded::TEXT_RULES;
use culprit_model::{
    ledger::UtcHour,
    workload::heavy::{HeavyStatement, HeavyWork},
};

/// An old hour can be read later than the ones after it. So many of them can show that it's over already.
const HOURS_AFTER: u16 = 24;
/// If the statement needs that much again within so many hours after the end, nobody has fixed it, and it's still the
/// same incident. Later than that, it's another one.
pub const COMES_BACK_WITHIN: i64 = 24;
/// An ended incident is kept until even an hour that is read late can bring it back.
const _: () =
    assert!(culprit_protocol::diagnostic_revision::HOURS_TO_COME_BACK >= COMES_BACK_WITHIN + HOURS_AFTER as i64);

/// What the ledger has to be opened with to follow the incidents of an hour that was just read.
pub fn hours_to_follow(hour: UtcHour) -> HoursBefore {
    let before = UtcHour(hour.0 + 1 + i64::from(HOURS_AFTER));
    HoursBefore { before, hours: DAYS_WITH_HOURS * 24 + HOURS_AFTER }
}

/// What an incident says about the hour that opened it. `None` if so much work is normal for the statement, if nobody
/// knows that yet, or if later hours say that it's over already.
pub fn opening(heavy: &HeavyStatement, ledger: &Ledger) -> Option<HeavyStatement> {
    let work: Vec<HeavyWork> = heavy.work.iter().filter(|work| work.is_unusual).cloned().collect();
    if work.is_empty() {
        return None;
    }
    let hour = UtcHour::containing(&heavy.hour);
    let later = UtcHour(hour.0 + 1)..UtcHour(hour.0 + 1 + i64::from(HOURS_AFTER));
    let measures = work.iter().map(|work| work.measure);
    let is_over = HeavyHour::LIMIT.over_since(ledger, &heavy.statement, measures, later).is_some();
    (!is_over).then(|| HeavyStatement { work, ..heavy.clone() })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfterHour {
    GoesOn,
    /// This is the first of the quiet hours.
    Over {
        since: UtcHour,
    },
    /// Its ID was made with other rules, so nobody can tell any more which statement it is.
    Lost,
    /// It hasn't been quiet for long enough, or too little of the hours was read.
    Undecided,
}

/// `heavy` are the statements with a large part of this hour. The hour itself is already in the ledger. `started` is the
/// hour in which the incident opened, or in which it last came back: a pause before that can't end it again.
pub fn after_hour(
    opened: &HeavyStatement,
    started: UtcHour,
    hour: UtcHour,
    heavy: &[HeavyStatement],
    ledger: &Ledger,
) -> AfterHour {
    if opened.text_rules != TEXT_RULES {
        return AfterHour::Lost;
    }
    if hour <= started {
        return AfterHour::Undecided;
    }
    if heavy.iter().any(|now| is_same_work(opened, now)) {
        return AfterHour::GoesOn;
    }
    let measures = opened.work.iter().map(|work| work.measure);
    let since_then = UtcHour(started.0 + 1)..UtcHour(hour.0 + 1);
    let over = HeavyHour::LIMIT.over_since(ledger, &opened.statement, measures, since_then);
    over.map_or(AfterHour::Undecided, |since| AfterHour::Over { since })
}

/// Whether an incident that is over goes on with this hour. `quiet_since` is the first of the hours that ended it, and
/// `now` comes from [`opening`], so the hour is far above what is normal.
pub fn comes_back(ended: &HeavyStatement, quiet_since: UtcHour, now: &HeavyStatement) -> bool {
    let pause = UtcHour::containing(&now.hour).0 - quiet_since.0;
    ended.text_rules == now.text_rules && is_same_work(ended, now) && (1..=COMES_BACK_WITHIN).contains(&pause)
}

/// Whether what an open incident is about is the normal level by now. Once the hours of the day in which it started are
/// closed, there's nothing from before it any more that an hour is compared with. `now` is the last hour it went on in.
pub fn is_normal_by_now(started: UtcHour, now: UtcHour) -> bool {
    started < first_open_hour(now)
}

/// The same statement with at least one kind of work that the incident is about.
fn is_same_work(opened: &HeavyStatement, now: &HeavyStatement) -> bool {
    let is_measured = |work: &HeavyWork| opened.work.iter().any(|other| other.measure == work.measure);
    opened.statement == now.statement && now.work.iter().any(is_measured)
}

#[cfg(test)]
mod tests;
