//! What an hour changes in the incident of a statement. There's one incident as long as the statement needs that much.
use super::{
    DAYS_WITH_HOURS, HoursBefore, Ledger, first_open_hour,
    heavy_hour::{HeavyHour, quiet_after},
};
use crate::query_family::recorded::TEXT_RULES;
use culprit_model::{
    UtcInstant,
    ledger::UtcHour,
    workload::heavy::{HeavyStatement, HeavyWork},
};
use culprit_protocol::RecordedHour;
use std::ops::Range;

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
    let is_over = quiet_after(ledger, &heavy.statement, measures, later).is_some();
    (!is_over).then(|| HeavyStatement { work, ..heavy.clone() })
}

/// An incident that isn't over.
#[derive(Clone, Copy)]
pub struct OpenIncident<'a> {
    pub opened: &'a HeavyStatement,
    /// The hour in which it opened, or in which it last came back. An hour before that says nothing about it.
    pub since: &'a UtcInstant,
    /// How far the statement was read when it last needed that much. Only a later hour can be quiet. An hour that is
    /// captured again can have more of what the others did, so the ledger can call it light although the incident went on
    /// in it.
    pub last_seen_at: &'a UtcInstant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AfterHour {
    GoesOn,
    /// It goes on, and an earlier read of this hour, which isn't over yet, has said so already.
    Known,
    /// It ended with these hours.
    Over {
        quiet: Range<UtcHour>,
    },
    /// Its ID was made with other rules, so nobody can tell any more which statement it is.
    Lost,
    /// The recovery window was read, but the statement's share is still uncertain.
    Inconclusive,
    /// Too few hours have been read to assess recovery.
    Undecided,
}

/// `read` is an hour, or the part of it that was read so far. It's already in the ledger.
pub fn after_hour(incident: OpenIncident<'_>, read: &RecordedHour, ledger: &Ledger) -> AfterHour {
    let OpenIncident { opened, since, last_seen_at } = incident;
    if opened.text_rules != TEXT_RULES {
        return AfterHour::Lost;
    }
    let (since, hour) = (UtcHour::containing(since), UtcHour::containing(&read.hour));
    if hour < since {
        return AfterHour::Undecided;
    }
    if let Some(now) = read.heavy.iter().find(|now| is_same_work(opened, now)) {
        // A whole hour is captured again when texts that it lacked have arrived, and then it can say more than before.
        let is_known = now.so_far.is_some() && *last_seen_at > read.hour;
        return if is_known { AfterHour::Known } else { AfterHour::GoesOn };
    }
    let measures = opened.work.iter().map(|work| work.measure);
    let since_then = UtcHour::starting_from(last_seen_at)..UtcHour(hour.0 + 1);
    if let Some(quiet) = quiet_after(ledger, &opened.statement, measures, since_then.clone()) {
        return AfterHour::Over { quiet };
    }
    if hour.end().as_ref() == Some(&read.until) && reviewed_since(ledger, since_then) {
        return AfterHour::Inconclusive;
    }
    AfterHour::Undecided
}

/// A retry of a read, a gap or a second source for the same hour cannot advance the review.
fn reviewed_since(ledger: &Ledger, hours: Range<UtcHour>) -> bool {
    let required = HeavyHour::LIMIT.quiet_hours;
    !hours.is_empty()
        && ledger.pages.values().any(|pages| {
            let closed =
                pages.range(hours.clone()).filter(|(_, page)| page.text_rules == Some(TEXT_RULES) && page.is_whole());
            closed.take(required).count() == required
        })
}

/// What the hour that opened an incident was in the end, if it wasn't over by then. Empty if this read isn't the end of
/// that hour. The share can be below the limit by now, but the incident stays: the statement still did far more than usual.
pub fn whole_hour(opened: &HeavyStatement, read: &RecordedHour) -> Vec<HeavyWork> {
    let is_it = opened.hour == read.hour && opened.so_far.is_some();
    let mut finished = read.finished.iter().filter(|_| is_it);
    let of_statement =
        finished.find(|other| other.statement == opened.statement && other.text_rules == opened.text_rules);
    let work = of_statement.into_iter().flat_map(|finished| &finished.work);
    work.filter(|work| is_measured(opened, work)).cloned().collect()
}

/// Whether an incident that is over goes on with this hour. `quiet_since` is the first of the hours that ended it, and
/// `now` comes from [`opening`], so the hour is far above what is normal.
pub fn comes_back(ended: &HeavyStatement, quiet_since: UtcHour, now: &HeavyStatement) -> bool {
    let pause = UtcHour::containing(&now.hour).0 - quiet_since.0;
    ended.text_rules == now.text_rules && is_same_work(ended, now) && (1..=COMES_BACK_WITHIN).contains(&pause)
}

/// Whether the statement already has an incident for this work on another server. Each server counts only what ran on
/// itself, and nobody adds them up. But a statement that needs too much on several of them has to be corrected only once.
/// When the other incident is over and this server still has so much of it, the next hour opens one.
pub fn is_known_beside<'a>(now: &HeavyStatement, open: impl IntoIterator<Item = &'a HeavyStatement>) -> bool {
    open.into_iter().any(|open| open.text_rules == now.text_rules && is_same_work(open, now))
}

/// Whether what an open incident is about is the normal level by now. Once the hours of the day in which it started are
/// closed, there's nothing from before it any more that an hour is compared with. `now` is the last hour it went on in.
pub fn is_normal_by_now(started: UtcHour, now: UtcHour) -> bool {
    started < first_open_hour(now)
}

/// The same statement with at least one kind of work that the incident is about.
fn is_same_work(opened: &HeavyStatement, now: &HeavyStatement) -> bool {
    opened.statement == now.statement && now.work.iter().any(|work| is_measured(opened, work))
}

fn is_measured(opened: &HeavyStatement, work: &HeavyWork) -> bool {
    opened.work.iter().any(|other| other.measure == work.measure)
}

#[cfg(test)]
mod tests;
