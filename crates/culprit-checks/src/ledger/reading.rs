//! What a page proves about one number.
use super::pages::combine;
use crate::query_family::recorded::{TEXT_RULES, can_be_one_statement};
use culprit_model::{
    cause::CauseSubject,
    ledger::{
        Combined, DayPage, HourPage, HoursOfDay, LedgerKey, LedgerMeasure, LedgerValue, LeftOut, NotRead, Reading, Rest,
    },
    workload::family::{FollowedAs, StatementId, WorkExtent},
};
use std::collections::{BTreeMap, BTreeSet};

/// What an hour and a day have in common.
pub(super) struct Page<'a> {
    epoch: &'a str,
    /// Its statements have the IDs that they would have now.
    same_ids: bool,
    /// What nobody read. `None` when nobody measured it at all.
    rest: Option<Rest>,
    entries: &'a BTreeMap<LedgerKey, LedgerValue>,
    left_out: &'a BTreeMap<LedgerMeasure, LeftOut>,
    /// The sum of a day already says it.
    partly_listed: Option<&'a BTreeSet<LedgerKey>>,
    /// A day has none, because its statements have the IDs under which they go on.
    followed: Option<&'a BTreeMap<StatementId, FollowedAs>>,
}

impl<'a> Page<'a> {
    pub fn of_hour(page: &'a HourPage, measure: LedgerMeasure) -> Self {
        Self {
            epoch: &page.epoch,
            same_ids: page.text_rules == Some(TEXT_RULES),
            rest: page.measured.contains(&measure).then(|| page.rest()),
            entries: &page.entries,
            left_out: &page.left_out,
            partly_listed: Some(&page.partly_listed),
            followed: Some(&page.followed).filter(|followed| !followed.is_empty()),
        }
    }

    /// `missing` says whether a later read can still bring the hours that the day doesn't have.
    pub fn of_day(page: &'a DayPage, measure: LedgerMeasure, missing: Rest) -> Self {
        Self {
            epoch: &page.epoch,
            same_ids: page.text_rules == Some(TEXT_RULES),
            rest: page.measured.get(&measure).map(|&hours| match hours == HoursOfDay::ALL {
                true => Rest::Nothing,
                false => missing,
            }),
            entries: &page.entries,
            left_out: &page.left_out,
            partly_listed: None,
            followed: None,
        }
    }

    /// The number of a key. Its statement is named by the ID under which it goes on, and this hour can have others.
    fn own(&self, key: &LedgerKey) -> Option<LedgerValue> {
        if self.followed.is_none() {
            return self.entries.get(key).copied();
        }
        let own = self.entries.iter().filter(|(other, _)| self.is_own(key, other));
        own.map(|(_, value)| *value).reduce(|one, other| combine(one, other, true))
    }

    fn is_partly_listed(&self, key: &LedgerKey) -> bool {
        self.partly_listed.is_some_and(|partly| partly.iter().any(|named| self.is_own(key, named)))
    }

    fn is_own(&self, key: &LedgerKey, named: &LedgerKey) -> bool {
        self.both_are(key, named, |one, other| self.goes_on(one, other))
    }

    /// What of the other numbers can belong to this key too.
    fn doubtful(&self, key: &LedgerKey) -> impl Iterator<Item = f64> {
        let listed = self.entries.iter().filter(move |(other, _)| {
            self.both_are(key, other, |one, other| self.can_be(one, other)) && !self.is_own(key, other)
        });
        listed.map(|(_, value)| value.size())
    }

    fn both_are(&self, key: &LedgerKey, other: &LedgerKey, is: impl Fn(&CauseSubject, &CauseSubject) -> bool) -> bool {
        other.measure == key.measure
            && is(&key.subject, &other.subject)
            && match (&key.by, &other.by) {
                (None, None) => true,
                (Some(by), Some(other)) => is(by, other),
                _ => false,
            }
    }

    /// Whether this hour's name of a statement, or of an error of it, goes on under that ID.
    fn goes_on(&self, wanted: &CauseSubject, named: &CauseSubject) -> bool {
        use CauseSubject::{Error, Statement};
        let is = |id: &StatementId, wanted: &StatementId| match self.followed.and_then(|followed| followed.get(id)) {
            Some(followed) => followed.is(wanted),
            None => id == wanted,
        };
        match (named, wanted) {
            (Statement { id }, Statement { id: wanted }) => is(id, wanted),
            (Error { code, statement: Some(id) }, Error { code: other, statement: Some(wanted) }) => {
                code == other && is(id, wanted)
            }
            _ => named == wanted,
        }
    }

    fn can_be(&self, one: &CauseSubject, other: &CauseSubject) -> bool {
        use CauseSubject::{Error, Statement};
        one == other
            || match (one, other) {
                (Statement { id }, Statement { id: other }) => can_be_one_statement(id, other, self.same_ids),
                (Error { code, statement: Some(id) }, Error { code: second, statement: Some(other) }) => {
                    code == second && can_be_one_statement(id, other, self.same_ids)
                }
                _ => false,
            }
    }

    /// How much of what there was no room for can belong to a key, and whether that is all that can.
    fn left_out(&self, key: &LedgerKey, is_listed: bool) -> (f64, Rest) {
        // Who else caused a number isn't kept, but it can't be more than the number itself.
        let whole = key.by.is_some().then(|| self.own(&LedgerKey { by: None, ..key.clone() })).flatten();
        let left = match (whole, self.left_out.get(&key.measure)) {
            (Some(whole), _) => return (if is_listed { 0.0 } else { whole.size() }, Rest::Nothing),
            (None, None) => return (0.0, Rest::Nothing),
            (None, Some(left)) => left,
        };
        let all = |value: LedgerValue| if value.is_at_least() { Rest::Lost } else { Rest::Nothing };
        let is_complete = is_listed && !self.is_partly_listed(key);
        match key.measure.combined() {
            Combined::Sum if is_complete && !is_statement(&key.subject) => (0.0, Rest::Nothing),
            Combined::Sum if is_complete && self.same_ids => (left.unidentified.size(), all(left.unidentified)),
            // It can be the largest one, and those without a name can be parts of it.
            Combined::Sum if self.same_ids => {
                ((left.highest + left.unidentified.size()).min(left.value.size()), all(left.value))
            }
            // Under other rules, several of them can be this one. And of a highest value or a level, another part of the
            // hour can have left out a higher one, even if it's listed.
            _ => (left.value.size(), all(left.value)),
        }
    }
}

pub(super) fn read(page: Option<Page<'_>>, epoch: Option<&str>, key: &LedgerKey) -> Reading {
    let Some(page) = page else { return Reading::NotRead(NotRead::NoPage) };
    if epoch != Some(page.epoch) {
        return Reading::NotRead(NotRead::EarlierEpoch);
    }
    let Some(rest) = page.rest else { return Reading::NotRead(NotRead::NotMeasured) };
    if matches!(key.measure, LedgerMeasure::SecondsNearLimit | LedgerMeasure::SecondsAtLimit)
        && !page.entries.contains_key(&LedgerKey { measure: LedgerMeasure::SecondsRead, ..key.clone() })
    {
        return Reading::NotRead(NotRead::NotMeasured);
    }
    let own = page.own(key);
    let combined = key.measure.combined();
    let Some(least) = own.or_else(|| nothing(combined)) else { return Reading::NotRead(NotRead::NotMeasured) };
    let (left_out, of_left_out) = page.left_out(key, own.is_some());
    let others = page.doubtful(key).chain([left_out]);
    let most = match combined {
        Combined::Sum => least.size() + others.sum::<f64>(),
        Combined::Highest => others.fold(least.size(), f64::max),
        Combined::Level => least.size(),
    };
    // The source itself can have lost a part of the sum.
    let lost = if least.is_at_least() { Rest::Lost } else { of_left_out };
    Reading::Read { least, most, rest: rest.max(lost) }
}

fn is_statement(subject: &CauseSubject) -> bool {
    matches!(subject, CauseSubject::Statement { .. } | CauseSubject::Error { statement: Some(_), .. })
}

/// What a source says when nothing happened. A level always has a value.
fn nothing(combined: Combined) -> Option<LedgerValue> {
    match combined {
        Combined::Sum => Some(LedgerValue::Sum { amount: 0.0, extent: WorkExtent::Exact }),
        Combined::Highest => Some(LedgerValue::Highest { value: 0.0 }),
        Combined::Level => None,
    }
}

/// Several sources read one shared thing, such as the databases of one pool.
pub(super) fn together(readings: impl Iterator<Item = Reading>) -> Reading {
    readings.reduce(both).unwrap_or(Reading::NotRead(NotRead::NoPage))
}

fn both(one: Reading, other: Reading) -> Reading {
    match (one, other) {
        (Reading::NotRead(why), Reading::NotRead(_)) => Reading::NotRead(why),
        // One source of a level is enough. Of everything else, the missing one can have seen more.
        (Reading::Read { least, most, rest }, Reading::NotRead(_))
        | (Reading::NotRead(_), Reading::Read { least, most, rest }) => {
            let rest = if least.combined() == Combined::Level { rest } else { Rest::ToCome };
            Reading::Read { least, most, rest }
        }
        (
            Reading::Read { least, most, rest },
            Reading::Read { least: other_least, most: other_most, rest: other_rest },
        ) => {
            let (least, most) = match (least, other_least) {
                (LedgerValue::Sum { amount, extent }, LedgerValue::Sum { amount: more, extent: other }) => {
                    (LedgerValue::Sum { amount: amount + more, extent: extent.max(other) }, most + other_most)
                }
                // All sources see the same level, and what is highest for one of them is highest for all.
                (one, other) => (if other.size() > one.size() { other } else { one }, most.max(other_most)),
            };
            // One of them saw the level all the time.
            let is_seen = least.combined() == Combined::Level && rest.min(other_rest) == Rest::Nothing;
            Reading::Read { least, most, rest: if is_seen { Rest::Nothing } else { rest.max(other_rest) } }
        }
    }
}

#[cfg(test)]
mod tests;
