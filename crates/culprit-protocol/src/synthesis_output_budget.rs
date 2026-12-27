//! Bound projected output independently of the read budget and of native record representation.
use culprit_model::{Result, error_detail::DeliveryProblem, serialization::json_size};
use serde::Serialize;

/// Reserve future decimal growth on the actual wire shape, including zero and omitted counts.
fn count_growth(count: u32) -> usize {
    (u32::MAX.ilog10() - count.checked_ilog10().unwrap_or_default()) as usize
}

/// Appending later evaluations can widen both counters, even when their detail is omitted.
pub fn evaluations_fit(inventory: &crate::derived_diagnosis::DerivedFindingEvaluations) -> bool {
    use crate::derived_diagnosis::MAX_DERIVED_EVALUATION_BYTES;
    let reserved = count_growth(inventory.assessment_count) + count_growth(inventory.omitted_assessments);
    json_size(inventory, MAX_DERIVED_EVALUATION_BYTES - reserved).is_ok()
}

pub struct OutputBudget {
    capacity: usize,
    row_limit: usize,
    record_limit: usize,
    remaining: usize,
    rows: usize,
}

impl OutputBudget {
    /// Reserve the original empty envelope and the maximum growth of the three decimal counters.
    pub fn for_replay(empty: &impl Serialize) -> Result<Self> {
        use crate::derived_diagnosis::{MAX_DERIVED_RECORD_BYTES, MAX_DERIVED_ROWS};
        let count_growth = 3 * count_growth(0);
        Self::new(empty, crate::MAX_DERIVED_OUTPUT_BYTES, MAX_DERIVED_ROWS, MAX_DERIVED_RECORD_BYTES, count_growth)
    }

    pub fn new(
        header: &impl Serialize,
        capacity_bytes: usize,
        row_limit: usize,
        record_limit: usize,
        reserved_header_bytes: usize,
    ) -> Result<Self> {
        let used = charge(header, capacity_bytes)?;
        let remaining = capacity_bytes
            .checked_sub(used)
            .and_then(|bytes| bytes.checked_sub(reserved_header_bytes))
            .ok_or_else(capacity)?;
        Ok(Self { capacity: capacity_bytes, row_limit, record_limit, remaining, rows: 0 })
    }

    pub fn admit_header_growth(&mut self, previous: &impl Serialize, current: &impl Serialize) -> Result<()> {
        let before = charge(previous, self.capacity)?;
        let after = charge(current, self.capacity)?;
        self.remaining = self.remaining.checked_sub(after.saturating_sub(before)).ok_or_else(capacity)?;
        Ok(())
    }

    /// Keep the first rows while there is room, and return the others behind them. A row that is too large costs only
    /// itself. The caller puts the most important ones first.
    pub fn fit<Row: Serialize>(&mut self, rows: Vec<Row>) -> (Vec<Row>, Vec<Row>) {
        rows.into_iter().partition(|row| self.admit(row).is_ok())
    }

    pub fn admit(&mut self, row: &impl Serialize) -> Result<()> {
        if self.rows >= self.row_limit {
            return Err(capacity());
        }
        // One separator is conservatively charged for each retained item.
        let available = self.remaining.checked_sub(1).ok_or_else(capacity)?;
        let bytes = charge(row, available.min(self.record_limit))?;
        self.remaining = available.checked_sub(bytes).ok_or_else(capacity)?;
        self.rows += 1;
        Ok(())
    }
}

fn charge(value: &impl Serialize, limit: usize) -> Result<usize> {
    json_size(value, limit).map_err(|_| capacity())
}

fn capacity() -> culprit_model::Error {
    DeliveryProblem::Capacity.error()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_reservation_exactly_covers_future_wire_counts() {
        for count in [0, 1, 9, 10, 99, 100, 4_000_000_000, u32::MAX] {
            assert_eq!(count_growth(count) + count.to_string().len(), u32::MAX.to_string().len());
        }
    }

    #[test]
    fn refusing_a_row_leaves_capacity_for_small_rows() {
        let mut budget = OutputBudget::new(&[0_u8; 0], 12, 2, 4, 2).unwrap();
        assert!(budget.admit(&"large").is_err());
        budget.admit(&"a").unwrap();
        budget.admit(&"b").unwrap();
        assert!(budget.admit(&"c").is_err());
    }

    #[test]
    fn the_first_rows_are_kept_while_there_is_room_and_a_large_one_costs_only_itself() {
        let fit = |capacity, row_limit, record_limit| {
            let mut budget = OutputBudget::new(&0, capacity, row_limit, record_limit, 0).unwrap();
            // Each takes three bytes and its comma, and the large one six.
            budget.fit(vec!["d", "long", "c", "b"])
        };
        assert_eq!(fit(100, 10, 10), (vec!["d", "long", "c", "b"], vec![]));
        assert_eq!(fit(100, 10, 5), (vec!["d", "c", "b"], vec!["long"]));
        assert_eq!(fit(100, 2, 5), (vec!["d", "c"], vec!["long", "b"]));
        assert_eq!(fit(1 + 4 * 2, 10, 5), (vec!["d", "c"], vec!["long", "b"]));
    }

    #[test]
    fn header_growth_and_rows_share_the_same_budget() {
        let mut budget = OutputBudget::new(&"", 7, 4, 7, 1).unwrap();
        budget.admit_header_growth(&"", &"a").unwrap();
        budget.admit(&0).unwrap();
        assert!(budget.admit(&0).is_err());
    }
}
