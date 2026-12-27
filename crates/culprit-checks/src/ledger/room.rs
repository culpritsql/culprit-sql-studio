//! What goes first when the pages of one scope need more space than they have.
use super::{pages::keep_counted_matches, plans::keep_largest_plans};
use culprit_model::{
    cause::CauseSubject,
    ledger::{Combined, HourPage, LedgerKey, LedgerMeasure, LedgerValue, LeftOut, UtcHour},
    workload::family::{StatementId, WorkExtent},
};
use std::collections::{BTreeMap, BTreeSet};

/// An old hour with fewer subjects still says what the largest ones did. With fewer than these, it's gone.
const LEAST_SUBJECTS: usize = 8;

/// What to do next to save space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Saving<'a> {
    /// Keep only this many subjects of the page.
    Thin { page: &'a PageSize, keep: usize },
    /// Remove the page. A reader says that nobody read the hour.
    Drop { page: &'a PageSize },
}

/// A saved page of an hour, in the order in which they go.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PageSize {
    pub hour: UtcHour,
    pub source: String,
    pub subjects: usize,
}

/// `pages` are all hours of one scope. `None` when there is nothing left to save: the newest hour always stays.
pub fn next_saving(pages: &[PageSize]) -> Option<Saving<'_>> {
    let newest = pages.iter().map(|page| page.hour).max()?;
    if let Some(page) = pages.iter().filter(|page| page.subjects > LEAST_SUBJECTS).min() {
        return Some(Saving::Thin { page, keep: (page.subjects / 2).max(LEAST_SUBJECTS) });
    }
    pages.iter().filter(|page| page.hour != newest).min().map(|page| Saving::Drop { page })
}

pub fn subjects(page: &HourPage) -> usize {
    page.entries.keys().map(|key| &key.subject).collect::<BTreeSet<_>>().len()
}

/// Makes a page smaller: of its plans the largest ones stay, and of its subjects the ones with the largest parts.
pub fn thin(page: &mut HourPage, keep: usize) {
    keep_largest_plans(page);
    keep_largest(page, keep);
}

/// Keeps the subjects with the largest part of any measure and says how much the others had. The database itself comes
/// first, and so does one that had a large part of the hour at some time.
pub(super) fn keep_largest(page: &mut HourPage, keep: usize) {
    let mut whole = BTreeMap::<LedgerMeasure, f64>::new();
    let alone = || page.entries.iter().filter(|(key, _)| key.by.is_none());
    for (key, value) in alone() {
        *whole.entry(key.measure).or_default() += value.size();
    }
    let mut parts = BTreeMap::<&CauseSubject, f64>::new();
    for (key, value) in alone() {
        let part = if whole[&key.measure] > 0.0 { value.size() / whole[&key.measure] } else { 0.0 };
        let largest = parts.entry(&key.subject).or_default();
        *largest = largest.max(part);
    }
    for key in &page.large_so_far {
        parts.insert(&key.subject, f64::INFINITY);
    }
    // The others are compared with it, whatever its own number is.
    if let Some(part) = parts.get_mut(&CauseSubject::Database) {
        *part = f64::INFINITY;
    }
    let mut ranked: Vec<_> = parts.into_iter().collect();
    ranked.sort_by(|(one, first), (other, second)| second.total_cmp(first).then_with(|| one.cmp(other)));
    let gone: BTreeSet<_> = ranked.into_iter().skip(keep).map(|(subject, _)| subject.clone()).collect();
    let entries = std::mem::take(&mut page.entries);
    for (key, value) in entries {
        if !gone.contains(&key.subject) {
            page.entries.insert(key, value);
        } else if key.by.is_none() {
            leave_out(&mut page.left_out, &key, value);
        }
    }
    let entries = &page.entries;
    page.partly_listed.retain(|key| entries.contains_key(key));
    page.large_so_far.retain(|key| entries.contains_key(key));
    page.events.retain(|subject, _| !gone.contains(subject));
    keep_counted_matches(page);
}

pub(super) fn leave_out(left_out: &mut BTreeMap<LedgerMeasure, LeftOut>, key: &LedgerKey, value: LedgerValue) {
    let left = left_out.entry(key.measure).or_insert_with(|| LeftOut {
        subjects: 0,
        value: nothing(value),
        highest: 0.0,
        unidentified: nothing(value),
    });
    left.subjects = left.subjects.saturating_add(1);
    left.value = with(left.value, value);
    left.highest = left.highest.max(value.size());
    if is_unidentified(&key.subject) {
        left.unidentified = with(left.unidentified, value);
    }
}

fn with(known: LedgerValue, new: LedgerValue) -> LedgerValue {
    match (known, new) {
        (LedgerValue::Sum { amount, extent }, LedgerValue::Sum { amount: more, extent: other }) => {
            LedgerValue::Sum { amount: amount + more, extent: extent.max(other) }
        }
        (known, new) if new.size() > known.size() => new,
        (known, _) => known,
    }
}

/// Such work can belong to another statement of the page.
fn is_unidentified(subject: &CauseSubject) -> bool {
    use CauseSubject::{Error, Statement};
    matches!(
        subject,
        Statement { id: StatementId::HashOnly { .. } } | Error { statement: Some(StatementId::HashOnly { .. }), .. }
    )
}

pub(super) fn nothing(like: LedgerValue) -> LedgerValue {
    match like.combined() {
        Combined::Sum => LedgerValue::Sum { amount: 0.0, extent: WorkExtent::Exact },
        Combined::Highest => LedgerValue::Highest { value: 0.0 },
        Combined::Level => like,
    }
}

#[cfg(test)]
mod tests;
