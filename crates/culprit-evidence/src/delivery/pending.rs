//! What the archive still owes: ranges that the warehouse doesn't have, and captures without their first diagnosis.
//! Historical native commits remain retained after analytical publication.
use super::{
    contract::{Contract, valid_digest},
    evidence::range_id_for,
    recovery::RecoveryOrder,
};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::DiagnosticCaptureRef;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{Excluded, Included};

/// New captures wait at this many rows. An outage of the warehouse makes one, and so does each range that was set aside.
pub const MAX_UNPUBLISHED_ROWS: usize = 20_000;
const MAX_UNDIAGNOSED: usize = 20_000;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingRanges {
    /// The first and the last commit of each row without a gap. `commits/…` says which range a commit was.
    unpublished: BTreeMap<u64, u64>,
    /// The range of each capture that waits for its first diagnosis, by its commit. The range names the capture.
    undiagnosed: BTreeMap<u64, String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    store_id: String,
    upper: u64,
    after: u64,
    order: RecoveryOrder,
    phase: PendingPhase,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum PendingPhase {
    Publication,
    Diagnostics,
}

impl PendingRanges {
    pub fn validate(&self) -> Result<()> {
        // Two rows without a published range between them would be one.
        let mut first_possible = 1;
        let rows = self.unpublished.iter().all(|(first, last)| {
            let is_row = first_possible <= *first && first <= last;
            first_possible = last.saturating_add(2);
            is_row
        });
        let mut ids = BTreeSet::new();
        let undiagnosed = self
            .undiagnosed
            .iter()
            .all(|(order, range_id)| *order != 0 && valid_digest(range_id) && ids.insert(range_id));
        if !rows || !undiagnosed || self.undiagnosed.len() > MAX_UNDIAGNOSED {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.pending_ranges.entries"));
        }
        Ok(())
    }
    pub fn is_empty(&self) -> bool {
        self.unpublished.is_empty() && self.undiagnosed.is_empty()
    }
    /// How many commits the warehouse doesn't have.
    pub fn unpublished(&self) -> u64 {
        self.unpublished.iter().map(|(first, last)| last - first + 1).sum()
    }
    pub fn diagnostic_input_pending(&self, contract: &Contract, input: &DiagnosticCaptureRef) -> Result<bool> {
        self.validate()?;
        if !input.is_valid() {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        let input = range_id_for(contract, &input.capture)?;
        Ok(self.undiagnosed.values().any(|range_id| *range_id == input))
    }
    pub fn latest_order(&self) -> u64 {
        let unpublished = self.unpublished.last_key_value().map_or(0, |(_, last)| *last);
        unpublished.max(self.undiagnosed.last_key_value().map_or(0, |(order, _)| *order))
    }
    /// Commits come in their order, so a new one makes the last row longer or begins the next.
    pub fn insert(&mut self, order: u64) -> Result<()> {
        if order <= self.latest_order() {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.pending_insert.order"));
        }
        if let Some(mut row) = self.unpublished.last_entry().filter(|row| *row.get() == order - 1) {
            row.insert(order);
            return Ok(());
        }
        if self.unpublished.len() >= MAX_UNPUBLISHED_ROWS {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        self.unpublished.insert(order, order);
        Ok(())
    }
    /// The warehouse has it. That is never refused, even when it splits a row and there are as many as may be.
    pub fn retire(&mut self, order: u64) {
        let row = self.unpublished.range(..=order).next_back().map(|(first, last)| (*first, *last));
        let Some((first, last)) = row.filter(|(_, last)| order <= *last) else { return };
        self.unpublished.remove(&first);
        if first < order {
            self.unpublished.insert(first, order - 1);
        }
        if order < last {
            self.unpublished.insert(order + 1, last);
        }
    }
    pub fn observe<D: super::range::RangeDomain>(
        &mut self,
        order: u64,
        manifest: &super::range::RangeManifest<D>,
        diagnostic_eligible: bool,
        completed_parent: Option<&DiagnosticCaptureRef>,
    ) -> Result<()> {
        self.insert(order)?;
        if diagnostic_eligible {
            if self.undiagnosed.len() >= MAX_UNDIAGNOSED {
                return Err(locate_error!(DeliveryProblem::Capacity.error()));
            }
            self.undiagnosed.insert(order, manifest.range_id.clone());
        }
        if let Some(parent) = completed_parent {
            let parent = range_id_for(&manifest.contract, &parent.capture)?;
            self.undiagnosed.retain(|_, range_id| *range_id != parent);
        }
        self.validate()
    }
    /// The next commits that the warehouse doesn't have.
    pub fn page(
        &self,
        cursor: Option<&str>,
        limit: u32,
        store_id: &str,
        committed_order: u64,
        order: RecoveryOrder,
    ) -> Result<(Vec<u64>, Option<String>)> {
        let cursor = self.cursor(cursor, limit, store_id, committed_order, order, PendingPhase::Publication)?;
        let (after, upper) = (cursor.after, cursor.upper);
        match order {
            RecoveryOrder::OldestFirst => {
                let rows = self.unpublished.iter();
                cut(cursor, limit, rows.flat_map(|(first, last)| (*first).max(after + 1)..=(*last).min(upper)), |at| at)
            }
            RecoveryOrder::NewestFirst => {
                let upper = if after == 0 { upper } else { after - 1 };
                let rows = self.unpublished.iter().rev();
                cut(cursor, limit, rows.flat_map(|(first, last)| (*first..=(*last).min(upper)).rev()), |at| at)
            }
        }
    }
    pub fn diagnostic_page(
        &self,
        cursor: Option<&str>,
        limit: u32,
        store_id: &str,
        committed_order: u64,
    ) -> Result<(Vec<String>, Option<String>)> {
        let (order, phase) = (RecoveryOrder::OldestFirst, PendingPhase::Diagnostics);
        let cursor = self.cursor(cursor, limit, store_id, committed_order, order, phase)?;
        let waiting = self.undiagnosed.range((Excluded(cursor.after), Included(cursor.upper))).map(|(order, _)| *order);
        cut(cursor, limit, waiting, |order| self.undiagnosed[&order].clone())
    }
    fn cursor(
        &self,
        cursor: Option<&str>,
        limit: u32,
        store_id: &str,
        committed_order: u64,
        order: RecoveryOrder,
        phase: PendingPhase,
    ) -> Result<Cursor> {
        self.validate()?;
        if !(1..=128).contains(&limit) {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        if !valid_digest(store_id) || self.latest_order() > committed_order {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        match cursor {
            Some(text) if text.len() <= 512 => {
                let cursor: Cursor =
                    serde_json::from_str(text).map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
                if cursor.store_id != store_id
                    || cursor.order != order
                    || cursor.phase != phase
                    || cursor.upper > committed_order
                    || cursor.after > cursor.upper
                    || (order == RecoveryOrder::OldestFirst && cursor.after == cursor.upper)
                {
                    return Err(locate_error!(DeliveryProblem::Integrity.error()));
                }
                Ok(cursor)
            }
            Some(_) => Err(locate_error!(DeliveryProblem::Capacity.error())),
            None => Ok(Cursor { store_id: store_id.into(), upper: committed_order, after: 0, order, phase }),
        }
    }
}

fn cut<T>(
    cursor: Cursor,
    limit: u32,
    mut orders: impl Iterator<Item = u64>,
    entry: impl Fn(u64) -> T,
) -> Result<(Vec<T>, Option<String>)> {
    let page = orders.by_ref().take(limit as usize).collect::<Vec<_>>();
    let after = page.last().copied().filter(|_| orders.next().is_some());
    let next = after.map(|after| serde_json::to_string(&Cursor { after, ..cursor })).transpose();
    let next = next.map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
    Ok((page.into_iter().map(entry).collect(), next))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::digest;

    fn after(commits: u64) -> PendingRanges {
        let mut pending = PendingRanges::default();
        (1..=commits).for_each(|order| pending.insert(order).unwrap());
        pending
    }
    fn page(pending: &PendingRanges, cursor: Option<&str>, order: RecoveryOrder) -> (Vec<u64>, Option<String>) {
        pending.page(cursor, 1, &digest(b"store"), 9, order).unwrap()
    }

    #[test]
    fn the_list_stays_complete_whatever_order_the_warehouse_takes_the_ranges_in() {
        // Every order in which five ranges can finish: at each step the next one is any of those that are left.
        fn finish(pending: &PendingRanges, left: &BTreeSet<u64>) {
            pending.validate().unwrap();
            let read: PendingRanges = serde_json::from_str(&serde_json::to_string(pending).unwrap()).unwrap();
            assert_eq!(read.unpublished, pending.unpublished);
            for (order, expected) in [
                (RecoveryOrder::OldestFirst, left.iter().copied().collect::<Vec<_>>()),
                (RecoveryOrder::NewestFirst, left.iter().rev().copied().collect()),
            ] {
                assert_eq!(pending.page(None, 128, &digest(b"store"), 9, order).unwrap(), (expected, None));
            }
            assert_eq!(pending.unpublished(), left.len() as u64);
            for done in left {
                let mut next = PendingRanges { unpublished: read.unpublished.clone(), ..Default::default() };
                next.retire(*done);
                next.retire(*done);
                finish(&next, &left.iter().copied().filter(|order| order != done).collect());
            }
        }
        finish(&after(5), &(1..=5).collect());
    }

    #[test]
    fn a_commit_behind_a_published_one_begins_a_row_and_none_is_taken_twice() {
        let mut pending = after(3);
        assert_eq!(pending.unpublished, BTreeMap::from([(1, 3)]));
        pending.retire(3);
        pending.insert(4).unwrap();
        assert_eq!(pending.unpublished, BTreeMap::from([(1, 2), (4, 4)]));
        assert!(
            pending.insert(4).is_err() && pending.insert(2).is_err() && PendingRanges::default().insert(0).is_err()
        );
        for rows in [[(1, 2), (3, 4)], [(1, 3), (3, 4)], [(0, 1), (3, 4)], [(2, 1), (3, 4)]] {
            let broken = PendingRanges { unpublished: rows.into(), ..Default::default() };
            assert!(broken.validate().is_err(), "{rows:?}");
        }
    }

    #[test]
    fn only_that_many_rows_make_new_captures_wait_and_never_a_range_that_the_warehouse_took() {
        let mut pending = after(2 * MAX_UNPUBLISHED_ROWS as u64 + 3);
        (1..=MAX_UNPUBLISHED_ROWS as u64 + 1).for_each(|order| pending.retire(2 * order));
        assert_eq!(pending.unpublished.len(), MAX_UNPUBLISHED_ROWS + 2);
        pending.validate().unwrap();
        let next = pending.latest_order() + 1;
        pending.insert(next).unwrap();
        pending.retire(next);
        let detail = pending.insert(next + 1).unwrap_err().detail;
        assert_eq!(detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Capacity)));
    }

    #[test]
    fn as_many_captures_as_may_wait_leave_most_of_the_root_free() {
        use crate::delivery::object_store::state::MAX_ROOT_BYTES;
        let most = MAX_UNDIAGNOSED.max(MAX_UNPUBLISHED_ROWS) as u64;
        // Each wait is a row of its own, and the numbers are as long as those of an archive with a billion commits.
        let orders = (1..=most).map(|order| 1_000_000_000 + 2 * order);
        let pending = PendingRanges {
            unpublished: orders.clone().map(|order| (order, order)).collect(),
            undiagnosed: orders.map(|order| (order, digest(&order.to_le_bytes()))).collect(),
        };
        pending.validate().unwrap();
        let bytes = serde_json::to_vec(&pending).unwrap().len();
        assert!(bytes < MAX_ROOT_BYTES / 3, "each commit writes these {bytes} bytes");
    }

    #[test]
    fn newest_first_pages_are_frozen_and_remain_valid_after_retirement() {
        let mut pending = after(3);
        let (first, cursor) = pending.page(None, 1, &digest(b"store"), 3, RecoveryOrder::NewestFirst).unwrap();
        assert_eq!(first, [3]);
        pending.retire(3);
        pending.insert(4).unwrap();
        let (second, cursor) = page(&pending, cursor.as_deref(), RecoveryOrder::NewestFirst);
        assert_eq!(second, [2]);
        assert!(pending.page(cursor.as_deref(), 1, &digest(b"store"), 9, RecoveryOrder::OldestFirst).is_err());
        pending.retire(2);
        assert_eq!(page(&pending, cursor.as_deref(), RecoveryOrder::NewestFirst), (vec![1], None));
        assert_eq!(page(&pending, None, RecoveryOrder::NewestFirst).0, [4]);
    }

    #[test]
    fn retirement_during_recovery_keeps_the_cursor_valid_and_new_commits_wait_for_the_next_traversal() {
        let store = digest(b"store");
        assert_eq!(page(&PendingRanges::default(), None, RecoveryOrder::OldestFirst), (vec![], None));
        let mut pending = after(2);
        let (first, cursor) = pending.page(None, 1, &store, 2, RecoveryOrder::OldestFirst).unwrap();
        assert_eq!(first, [1]);
        pending.retire(1);
        pending.insert(3).unwrap();
        let second = page(&pending, cursor.as_deref(), RecoveryOrder::OldestFirst);
        assert_eq!(second, (vec![2], None), "a later append cannot extend a frozen recovery traversal");
        let other = digest(b"different store");
        assert!(pending.page(cursor.as_deref(), 1, &other, 3, RecoveryOrder::OldestFirst).is_err());
        let (_, cursor) = page(&pending, None, RecoveryOrder::OldestFirst);
        pending.retire(2);
        assert_eq!(page(&pending, cursor.as_deref(), RecoveryOrder::OldestFirst), (vec![3], None));
    }
}
