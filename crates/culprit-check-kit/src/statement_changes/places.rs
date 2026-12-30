//! How many statements a read lists, and how many of them each kind of work brings.
//!
//! A statement can be expensive in several ways: by the time it takes, by how often it runs, and by what it reads or
//! writes. So every kind of work has places of its own.
use culprit_protocol::{CollectionBudget, MAX_BLOCK_STATEMENTS};

/// The most statements that one read lists.
pub const MAX_LISTED: u32 = 5_000;
/// The kinds of work besides time.
pub const OTHER_WORK: usize = 4;
/// Time comes first.
pub const KINDS_OF_WORK: usize = 1 + OTHER_WORK;

/// How many statements a read with this budget lists. A budget limits the records that the collector takes, and one record
/// carries up to a hundred statements. One stays free for the sums of all statements, and one
/// for the SQL of some.
pub fn listed_within(budget: &CollectionBudget) -> u32 {
    // Statements of two batches never share a record.
    let records_of_a_batch = budget.page_rows.div_ceil(MAX_BLOCK_STATEMENTS as u32).max(1);
    let records = budget.max_snapshot_rows.saturating_sub(2);
    records.saturating_mul(budget.page_rows / records_of_a_batch).min(MAX_LISTED)
}

/// How many statements each kind of work brings into a read of this many. An engine can count more kinds than the others.
pub fn places<const KINDS: usize>(listed: u32) -> [u32; KINDS] {
    let other = listed / 10;
    let mut places = [other; KINDS];
    places[0] = listed - other * (KINDS as u32 - 1);
    places
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_lists_as_many_statements_as_fit_into_the_records_of_its_budget() {
        let listed = |max_snapshot_rows, page_rows| {
            listed_within(&CollectionBudget { max_snapshot_rows, page_rows, ..Default::default() })
        };
        assert_eq!(listed_within(&CollectionBudget::default()), MAX_LISTED, "the standard budget is enough for all");
        assert_eq!([listed(52, 500), listed(51, 500), listed(4, 500)], [5_000, 4_900, 200]);
        assert_eq!([listed(4, 100), listed(4, 101), listed(4, 5)], [200, 100, 10], "batches never share a record");
        assert_eq!(
            [listed(2, 500), listed(0, 500), listed(4, 0)],
            [0; 3],
            "one record is for the sums, one for the SQL"
        );
    }

    #[test]
    fn every_kind_of_work_has_places_and_together_they_fit_into_the_read() {
        assert_eq!(places(MAX_LISTED), [3_000, 500, 500, 500, 500]);
        assert_eq!(places(500), [300, 50, 50, 50, 50]);
        assert_eq!(places(9), [9, 0, 0, 0, 0], "a tiny read lists the longest ones");
        for listed in [1, 9, 10, 11, 499, 500, MAX_LISTED] {
            assert_eq!(places::<KINDS_OF_WORK>(listed).iter().sum::<u32>(), listed);
            assert_eq!(places::<{ KINDS_OF_WORK + 1 }>(listed).iter().sum::<u32>(), listed);
        }
    }
}
