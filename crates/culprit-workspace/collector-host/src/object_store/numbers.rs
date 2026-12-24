//! Which range each commit was, as far as this process has seen it. That never changes.
use std::{collections::BTreeMap, sync::Mutex};

pub(super) struct CommitNumbers {
    /// Without room for more, the archive is asked again for the others.
    pub room: usize,
    ranges: Mutex<BTreeMap<u64, [u128; 2]>>,
}
impl Default for CommitNumbers {
    /// As many as delivery can hold on this machine, in about 5 MB.
    fn default() -> Self {
        Self { room: 100_000, ranges: Mutex::default() }
    }
}
impl CommitNumbers {
    pub fn range_id(&self, order: u64) -> Option<String> {
        let [high, low] = *self.ranges.lock().ok()?.get(&order)?;
        Some(format!("{high:032x}{low:032x}"))
    }
    pub fn keep(&self, order: u64, range_id: &str) {
        let half = |half: Option<&str>| u128::from_str_radix(half?, 16).ok();
        let halves = (half(range_id.get(..32)), half(range_id.get(32..)));
        if let ((Some(high), Some(low)), Ok(mut ranges)) = (halves, self.ranges.lock())
            && ranges.len() < self.room
        {
            ranges.insert(order, [high, low]);
        }
    }
    pub fn forget(&self, order: u64) {
        if let Ok(mut ranges) = self.ranges.lock() {
            ranges.remove(&order);
        }
    }
}
