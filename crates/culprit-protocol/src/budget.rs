use crate::CollectionStop;
use culprit_model::{Error, Result, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CollectionBudget {
    pub page_rows: u32,
    pub max_snapshot_rows: u32,
    pub page_bytes: u32,
    pub total_bytes: u32,
    pub max_sql_bytes: u32,
    pub max_plan_bytes: u32,
    pub max_pages: u32,
    pub max_queries: u32,
    pub statement_timeout_ms: u32,
    pub total_timeout_ms: u32,
}

/// What a made-up session still lets a read send. It refuses the next statement as a driver does, and it remembers that even
/// if the read goes on without the answer.
#[cfg(feature = "native-test-support")]
pub struct QueryAllowance {
    left: u32,
    refused: bool,
}

#[cfg(feature = "native-test-support")]
impl QueryAllowance {
    pub fn of(queries: u32) -> Self {
        Self { left: queries, refused: false }
    }

    /// The next read begins. What an earlier one was refused stays known.
    pub fn renew(&mut self, queries: u32) {
        self.left = queries;
    }

    pub fn charge(&mut self, queries: u32) -> Result<()> {
        let left = self.left.checked_sub(queries);
        self.refused |= left.is_none();
        self.left = left.ok_or_else(|| CollectionStop::QueryLimit.error())?;
        Ok(())
    }

    pub fn left(&self) -> u32 {
        self.left
    }

    /// Whether the read wanted to send more than it may.
    pub fn refused(&self) -> bool {
        self.refused
    }
}

impl Default for CollectionBudget {
    fn default() -> Self {
        Self {
            page_rows: 500,
            max_snapshot_rows: crate::activity::MOST_SESSIONS,
            page_bytes: 4 * 1024 * 1024,
            total_bytes: 64 * 1024 * 1024,
            max_sql_bytes: 256 * 1024,
            max_plan_bytes: 2 * 1024 * 1024,
            max_pages: 32,
            max_queries: 128,
            statement_timeout_ms: 5_000,
            total_timeout_ms: 60_000,
        }
    }
}

impl CollectionBudget {
    /// The validated protocol ceiling, not a suggested collection profile or a production cost qualification.
    /// Provider-owned limits clamp this envelope; an actual read still intersects its caller's budget.
    pub const fn upper_limits() -> Self {
        Self {
            page_rows: 10_000,
            max_snapshot_rows: culprit_model::limits::MAX_CAPTURE_ROWS,
            page_bytes: 8 * 1024 * 1024,
            total_bytes: 1024 * 1024 * 1024,
            max_sql_bytes: 4 * 1024 * 1024,
            max_plan_bytes: 4 * 1024 * 1024,
            max_pages: 10_000,
            max_queries: 100_000,
            statement_timeout_ms: 60_000,
            total_timeout_ms: 900_000,
        }
    }
    /// The most that the collector takes with one read. Its configuration can allow more, because a long list of tables
    /// or indexes needs more. Such a list declares a limit of its own.
    pub const fn ordinary_read() -> Self {
        Self {
            max_snapshot_rows: 10_000,
            total_bytes: 64 * 1024 * 1024,
            max_pages: 64,
            max_queries: 128,
            ..Self::upper_limits()
        }
    }
    pub fn validate(&self) -> Result<()> {
        let upper = Self::upper_limits();
        if !(1..=upper.max_snapshot_rows).contains(&self.max_snapshot_rows)
            || !(1..=upper.page_rows).contains(&self.page_rows)
            || !(1024..=upper.page_bytes).contains(&self.page_bytes)
            || self.total_bytes < self.page_bytes
            || self.total_bytes > upper.total_bytes
            || !(1024..=upper.max_sql_bytes).contains(&self.max_sql_bytes)
            || !(1024..=upper.max_plan_bytes).contains(&self.max_plan_bytes)
            || !(1..=upper.max_pages).contains(&self.max_pages)
            || !(1..=upper.max_queries).contains(&self.max_queries)
            || !(1..=upper.statement_timeout_ms).contains(&self.statement_timeout_ms)
            || self.total_timeout_ms < self.statement_timeout_ms
            || self.total_timeout_ms > upper.total_timeout_ms
        {
            return Err(Error::invalid(t!("collection.invalid_budget")));
        }
        Ok(())
    }
}
impl CollectionBudget {
    /// Neither an invalid request nor a malformed ceiling can establish budget admission.
    pub fn fits_within(&self, ceiling: &Self) -> bool {
        self.validate().is_ok() && ceiling.validate().is_ok() && self.intersection(ceiling) == *self
    }

    /// Native profile envelopes and caller limits both apply; intersect every independently enforced dimension.
    pub fn intersection(&self, other: &Self) -> Self {
        Self {
            page_rows: self.page_rows.min(other.page_rows),
            max_snapshot_rows: self.max_snapshot_rows.min(other.max_snapshot_rows),
            page_bytes: self.page_bytes.min(other.page_bytes),
            total_bytes: self.total_bytes.min(other.total_bytes),
            max_sql_bytes: self.max_sql_bytes.min(other.max_sql_bytes),
            max_plan_bytes: self.max_plan_bytes.min(other.max_plan_bytes),
            max_pages: self.max_pages.min(other.max_pages),
            max_queries: self.max_queries.min(other.max_queries),
            statement_timeout_ms: self.statement_timeout_ms.min(other.statement_timeout_ms),
            total_timeout_ms: self.total_timeout_ms.min(other.total_timeout_ms),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::{MAX_QUESTION_TEXT_BYTES, MOST_SESSIONS};

    #[test]
    fn admission_requires_two_valid_budgets_and_observes_each_limit() {
        let requested = CollectionBudget::default();
        let ceiling = CollectionBudget::upper_limits();
        assert!(requested.fits_within(&ceiling));
        assert!(requested.fits_within(&requested));
        assert!(!ceiling.fits_within(&requested));
        let narrower = CollectionBudget { max_queries: requested.max_queries - 1, ..ceiling.clone() };
        assert!(!requested.fits_within(&narrower));
        let invalid = CollectionBudget { total_timeout_ms: 0, ..requested.clone() };
        assert!(!invalid.fits_within(&ceiling));
        assert!(!requested.fits_within(&invalid));
        assert!(!invalid.fits_within(&invalid));
    }

    /// The sessions of a list share one page for their statements. A longer list would leave each of them less than a
    /// question about its request takes along.
    #[test]
    fn the_standard_budget_takes_a_full_list_of_sessions_with_their_statements() {
        let budget = CollectionBudget::default();
        assert!(budget.max_snapshot_rows >= MOST_SESSIONS);
        assert!((budget.page_bytes / MOST_SESSIONS) as usize >= MAX_QUESTION_TEXT_BYTES);
    }
}

/// Whole-response bounds are independent of page boundaries and native row representation.
pub struct ReadBudget {
    rows: usize,
    bytes: usize,
    max_rows: usize,
    max_bytes: usize,
}
impl ReadBudget {
    pub fn new(max_rows: usize, max_bytes: usize) -> Self {
        Self { rows: 0, bytes: 0, max_rows, max_bytes }
    }
    pub fn row_started(&mut self) -> Result<()> {
        if self.rows >= self.max_rows {
            return Err(CollectionStop::RowLimit.error());
        }
        self.rows += 1;
        Ok(())
    }
    pub fn charge_values(&mut self, bytes: usize) -> Result<()> {
        let total = self
            .bytes
            .checked_add(bytes)
            .filter(|total| *total <= self.max_bytes)
            .ok_or_else(|| CollectionStop::ByteLimit.error())?;
        self.bytes = total;
        Ok(())
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;
    #[test]
    fn response_limits_accumulate_across_pages_and_allow_the_exact_boundary() {
        let mut budget = ReadBudget::new(2, 10);
        budget.row_started().unwrap();
        budget.charge_values(4).unwrap();
        budget.row_started().unwrap();
        budget.charge_values(6).unwrap();
        assert_eq!(CollectionStop::from_error(&budget.row_started().unwrap_err()), CollectionStop::RowLimit);
        assert_eq!(CollectionStop::from_error(&budget.charge_values(1).unwrap_err()), CollectionStop::ByteLimit);
    }
    #[test]
    fn accounting_overflow_is_a_limit_failure_even_with_the_largest_budget() {
        let mut budget = ReadBudget::new(1, usize::MAX);
        budget.charge_values(usize::MAX).unwrap();
        assert_eq!(CollectionStop::from_error(&budget.charge_values(1).unwrap_err()), CollectionStop::ByteLimit);
        assert_eq!(
            CollectionStop::from_error(&ReadBudget::new(0, 0).row_started().unwrap_err()),
            CollectionStop::RowLimit
        );
    }

    #[test]
    fn intersection_preserves_both_native_envelope_and_stricter_callers_in_every_dimension() {
        let native = CollectionBudget::default();
        let strict = CollectionBudget {
            page_rows: 1,
            max_snapshot_rows: 2,
            page_bytes: 1024,
            total_bytes: 2048,
            max_sql_bytes: 1024,
            max_plan_bytes: 2048,
            max_pages: 1,
            max_queries: 2,
            statement_timeout_ms: 10,
            total_timeout_ms: 20,
        };
        assert!(strict.validate().is_ok());
        assert_eq!(native.intersection(&strict), strict);
        assert_eq!(strict.intersection(&native), strict);
        let high = CollectionBudget {
            page_rows: 10_000,
            max_snapshot_rows: 100_000,
            page_bytes: 8 * 1024 * 1024,
            total_bytes: 1024 * 1024 * 1024,
            max_sql_bytes: 4 * 1024 * 1024,
            max_plan_bytes: 4 * 1024 * 1024,
            max_pages: 10_000,
            max_queries: 100_000,
            statement_timeout_ms: 60_000,
            total_timeout_ms: 900_000,
        };
        assert!(high.validate().is_ok());
        assert_eq!(CollectionBudget::upper_limits(), high);
        assert_eq!(native.intersection(&high), native);
        let mut invalid = strict;
        invalid.max_queries = 0;
        assert!(
            native.intersection(&invalid).validate().is_err(),
            "intersection never repairs a forbidden caller limit"
        );
    }

    #[test]
    fn every_protocol_budget_ceiling_is_enforced_independently_of_caller_defaults() {
        let upper = CollectionBudget::upper_limits();
        assert!(upper.validate().is_ok());
        assert_eq!(upper.intersection(&CollectionBudget::default()), CollectionBudget::default());
        for field in [
            "page_rows",
            "max_snapshot_rows",
            "page_bytes",
            "total_bytes",
            "max_sql_bytes",
            "max_plan_bytes",
            "max_pages",
            "max_queries",
            "statement_timeout_ms",
            "total_timeout_ms",
        ] {
            let mut outside = upper.clone();
            match field {
                "page_rows" => outside.page_rows += 1,
                "max_snapshot_rows" => outside.max_snapshot_rows += 1,
                "page_bytes" => outside.page_bytes += 1,
                "total_bytes" => outside.total_bytes += 1,
                "max_sql_bytes" => outside.max_sql_bytes += 1,
                "max_plan_bytes" => outside.max_plan_bytes += 1,
                "max_pages" => outside.max_pages += 1,
                "max_queries" => outside.max_queries += 1,
                "statement_timeout_ms" => outside.statement_timeout_ms += 1,
                "total_timeout_ms" => outside.total_timeout_ms += 1,
                _ => unreachable!(),
            }
            assert!(outside.validate().is_err(), "{field}");
        }
    }
}
