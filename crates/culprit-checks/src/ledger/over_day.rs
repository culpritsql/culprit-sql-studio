//! The share of a statement over the hours of a day. Each hour has another one, and their average isn't that of the day.
use super::{
    Ledger,
    heavy_hour::{own_key, whole_key},
};
use culprit_model::{
    ledger::{LedgerKey, Reading},
    workload::{
        family::{StatementId, WorkExtent},
        share::{RecordedShare, ShareOf, WorkMeasure},
    },
};

const HOURS: usize = 24;

/// Ends with the ledger's last hour. Both sums have the same hours, those that were read as a whole. `None` if that is
/// only one hour, or if the last one isn't one of them.
pub(super) fn share_over_day(
    ledger: &Ledger,
    statement: &StatementId,
    measure: WorkMeasure,
    also_in_callers: bool,
) -> Option<RecordedShare> {
    let keys = [own_key(statement, measure), whole_key(statement, measure), LedgerKey::calls_of(statement.clone())];
    let [own, whole, calls] = keys.each_ref().map(|key| ledger.hours(key).collect::<Vec<_>>());
    let hours = own.iter().zip(&whole).zip(&calls).rev().take(HOURS).rev();
    let read = hours.filter(|((own, whole), _)| own.1.is_whole() && whole.1.is_whole());
    let read: Vec<_> = read.map(|((own, whole), calls)| (own.0, own.1, whole.1, calls.1)).collect();
    let (first, last) = (read.first()?.0, read.last()?.0);
    if read.len() < 2 || last != own.last()?.0 {
        return None;
    }
    let (own, own_extent) = sum(read.iter().map(|(_, own, ..)| *own))?;
    let (whole, whole_extent) = sum(read.iter().map(|(_, _, whole, _)| *whole))?;
    let share = RecordedShare {
        measure,
        own,
        own_extent,
        of: ShareOf::RecordedStatements,
        whole,
        whole_extent,
        whole_unread: None,
        from: first.start()?.to_string(),
        until: last.end()?.to_string(),
        periods: u32::try_from(read.len()).ok()?,
        expected_periods: u32::try_from(last.0 - first.0 + 1).ok()?,
        calls: read.iter().map(|(.., calls)| Some(calls.exact()?.size())).sum(),
        also_in_callers,
        earlier: None,
    };
    share.is_valid().then_some(share)
}

/// `AtLeast` if one of the hours can have had more than it says.
fn sum(hours: impl Iterator<Item = Reading>) -> Option<(f64, WorkExtent)> {
    let (mut amount, mut extent) = (0.0, WorkExtent::Exact);
    for hour in hours {
        if hour.exact().is_none() {
            extent = WorkExtent::AtLeast;
        }
        amount += hour.proven()?;
    }
    Some((amount, extent))
}

#[cfg(test)]
mod tests;
