//! What an hour changes in the incident of a statement. There's one incident as long as the statement needs that much.
use super::{DAYS_WITH_HOURS, HeavyHour, HoursBefore, Ledger};
use crate::query_family::recorded::TEXT_RULES;
use culprit_model::{
    ledger::UtcHour,
    workload::heavy::{HeavyStatement, HeavyWork},
};

/// An old hour can be read later than the ones after it. So many of them can show that it's over already.
const HOURS_AFTER: u16 = 24;

/// What the ledger has to be opened with to follow the incidents of an hour that was just read.
pub fn hours_to_follow(hour: UtcHour) -> HoursBefore {
    let before = UtcHour(hour.0 + 1 + i64::from(HOURS_AFTER));
    HoursBefore { before, hours: DAYS_WITH_HOURS * 24 + HOURS_AFTER }
}

/// What an incident says about the hour that opened it. `None` if so much work is normal for the statement, if nobody
/// knows that yet, or if later hours say that it's over already.
pub fn opening(heavy: &HeavyStatement, ledger: &Ledger) -> Option<HeavyStatement> {
    let work: Vec<HeavyWork> = heavy.work.iter().filter(|work| work.is_unusual).copied().collect();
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

/// `heavy` are the statements with a large part of this hour. The hour itself is already in the ledger.
pub fn after_hour(opened: &HeavyStatement, hour: UtcHour, heavy: &[HeavyStatement], ledger: &Ledger) -> AfterHour {
    if opened.text_rules != TEXT_RULES {
        return AfterHour::Lost;
    }
    let opened_in = UtcHour::containing(&opened.hour);
    if hour <= opened_in {
        return AfterHour::Undecided;
    }
    let measures = || opened.work.iter().map(|work| work.measure);
    let now = heavy.iter().find(|now| now.statement == opened.statement);
    if now.is_some_and(|now| now.work.iter().any(|work| measures().any(|measure| measure == work.measure))) {
        return AfterHour::GoesOn;
    }
    let since_then = UtcHour(opened_in.0 + 1)..UtcHour(hour.0 + 1);
    let over = HeavyHour::LIMIT.over_since(ledger, &opened.statement, measures(), since_then);
    over.map_or(AfterHour::Undecided, |since| AfterHour::Over { since })
}

#[cfg(test)]
mod tests;
