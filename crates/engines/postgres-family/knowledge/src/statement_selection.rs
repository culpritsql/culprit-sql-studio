//! Which statements a read lists when a server keeps more of them than the read may return.
//!
//! The most expensive ones have to arrive, and a statement can be expensive in several ways: by the time it takes, by how
//! often it runs, by the blocks it reads, by the log or by the temporary files it writes. So every kind of work has places
//! of its own.
//!
//! A survey asks for the smallest amounts that don't get a place any more. The listing then only has to compare. For each
//! of the two the server goes through its statements once. PostgreSQL 18.6 took this long in the median:
//!
//! | statements | survey and listing | a read of 5,000 without a choice |
//! |---|---|---|
//! | 10,000 | 24 ms | 17 ms |
//! | 20,000 | 46 ms | 23 ms |
//! | 50,000 | 144 ms | 55 ms |
//! | 98,000 | 261 ms | 86 ms |
use crate::{
    QuotedRelation,
    statements::{clock_column, integer, nonnegative},
};
use culprit_model::{MeasurementScope, ResetMarker, Result, UtcInstant};
use culprit_protocol::{
    CollectionBudget, CollectionStop, MAX_BLOCK_STATEMENTS, NativeRow, StatementCounter, StatementPopulation,
};

/// The most statements that one read lists.
pub const MAX_LISTED: u32 = 5_000;
/// The kinds of work besides time.
pub const OTHER_WORK: usize = 4;

/// How many statements a read with this budget lists. A budget limits the records that the collector takes, and one record
/// carries up to a hundred statements. One stays free for the sums of all statements.
pub fn listed_within(budget: &CollectionBudget) -> u32 {
    // Statements of two batches never share a record.
    let records_of_a_batch = budget.page_rows.div_ceil(MAX_BLOCK_STATEMENTS as u32).max(1);
    let records = budget.max_snapshot_rows.saturating_sub(1);
    records.saturating_mul(budget.page_rows / records_of_a_batch).min(MAX_LISTED)
}

/// How an engine measures the work of a statement, as expressions over the row `s` of `pg_stat_statements`.
pub struct Work {
    pub time: String,
    pub others: [String; OTHER_WORK],
}

/// The statements that a read lists on a server with more of them, and what all of them did.
pub struct Selection {
    pub condition: String,
    pub population: StatementPopulation,
}

impl Work {
    /// Every kind of work, and how many statements it brings into a read of this many.
    fn places(&self, listed: u32) -> impl Iterator<Item = (usize, &String, u32)> {
        let other = listed / 10;
        let by_time = listed - other * OTHER_WORK as u32;
        let others = self.others.iter().map(move |amount| (amount, other));
        std::iter::once((&self.time, by_time))
            .chain(others)
            .enumerate()
            .map(|(at, (amount, places))| (at, amount, places))
    }

    /// One row: how many statements there are, the first amount of each kind without a place, and the sums of these
    /// columns.
    pub fn survey_sql(&self, function: &QuotedRelation, database_oid: u32, listed: u32, sums: &[&str]) -> String {
        let (mut amounts, mut least, mut result) = (vec![], vec![], vec!["count(*)::text AS statements".to_owned()]);
        for (at, amount, places) in self.places(listed) {
            amounts.push(format!("({amount})::float8 AS w{at}"));
            least.push(format!("(SELECT w{at} FROM k ORDER BY 1 DESC NULLS LAST OFFSET {places} LIMIT 1) AS w{at}"));
            result.push(format!("(SELECT w{at}::text FROM least) AS w{at}"));
        }
        amounts.extend(sums.iter().map(|column| format!("s.{column}")));
        result.extend(sums.iter().map(|column| format!("sum(k.{column})::text AS {column}")));
        result.push(clock_column("pg_catalog.clock_timestamp()", "observed_at"));
        format!(
            "WITH k AS (SELECT {} FROM {function}(false) s WHERE s.dbid={database_oid}), least AS (SELECT {}) SELECT {} FROM k",
            amounts.join(","),
            least.join(","),
            result.join(","),
        )
    }

    /// None if the server has no more statements than the read may list.
    pub fn selection(
        &self,
        survey: &impl NativeRow,
        listed: u32,
        scope: MeasurementScope,
        totals: Vec<StatementCounter>,
    ) -> Result<Option<Selection>> {
        let invalid = || CollectionStop::InvalidPage.error();
        let statements = integer(survey, "statements")?.ok_or_else(invalid)?;
        let statements = u32::try_from(statements.get()).map_err(|_| invalid())?;
        if statements <= listed {
            return Ok(None);
        }
        let observed_at = survey.value("observed_at").flatten().ok_or_else(invalid)?;
        let observed_at = UtcInstant::parse(observed_at).map_err(|_| invalid())?;
        let (reset, removals, since) = (ResetMarker::Unknown, None, None);
        let population = StatementPopulation { scope, observed_at, reset, removals, statements, totals, since };
        if !population.is_valid() {
            return Err(invalid());
        }
        Ok(Some(Selection { condition: self.condition(survey)?, population }))
    }

    /// The condition for a place, from the row of the survey.
    fn condition(&self, survey: &impl NativeRow) -> Result<String> {
        self.above(|at| nonnegative(survey, &format!("w{at}")))
    }

    /// The condition as a read declares it before any survey. Only the amounts differ from the one that it sends.
    pub fn declared_condition(&self) -> Result<String> {
        self.above(|_| Ok(Some(0.)))
    }

    fn above(&self, least: impl Fn(usize) -> Result<Option<f64>>) -> Result<String> {
        let mut conditions = vec![];
        for (at, amount, _) in self.places(MAX_LISTED) {
            conditions.push(match least(at)? {
                Some(least) => format!("({amount})::float8>{least}::float8"),
                // Fewer statements have such an amount than there are places for it.
                None => format!("({amount}) IS NOT NULL"),
            });
        }
        Ok(format!("({})", conditions.join(" OR ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Survey([Option<&'static str>; 5]);
    impl NativeRow for Survey {
        fn value(&self, name: &str) -> Option<Option<&str>> {
            self.0.get(name.strip_prefix('w')?.parse::<usize>().ok()?).copied()
        }
    }

    fn work() -> Work {
        Work { time: "s.time".into(), others: ["s.calls", "s.read + s.written", "s.log", "s.temp"].map(str::to_owned) }
    }

    #[test]
    fn a_read_lists_as_many_statements_as_fit_into_the_records_of_its_budget() {
        let listed = |max_snapshot_rows, page_rows| {
            listed_within(&CollectionBudget { max_snapshot_rows, page_rows, ..Default::default() })
        };
        assert_eq!(listed_within(&CollectionBudget::default()), MAX_LISTED, "the standard budget is enough for all");
        assert_eq!([listed(51, 500), listed(50, 500), listed(3, 500)], [5_000, 4_900, 200]);
        assert_eq!([listed(3, 100), listed(3, 101), listed(3, 5)], [200, 100, 10], "batches never share a record");
        assert_eq!([listed(1, 500), listed(0, 500), listed(3, 0)], [0; 3], "one record is for the sums");
    }

    #[test]
    fn every_kind_of_work_has_places_and_together_they_fit_into_the_read() {
        let places = |listed| work().places(listed).map(|(_, _, places)| places).collect::<Vec<_>>();
        assert_eq!(places(MAX_LISTED), [3_000, 500, 500, 500, 500]);
        assert_eq!(places(500), [300, 50, 50, 50, 50]);
        assert_eq!(places(9), [9, 0, 0, 0, 0], "a tiny read lists the longest ones");
        for listed in [1, 9, 10, 11, 499, 500, MAX_LISTED] {
            assert_eq!(places(listed).iter().sum::<u32>(), listed);
        }
    }

    #[test]
    fn a_read_declares_its_condition_with_every_kind_of_work_and_no_amounts() {
        let sent = work().condition(&Survey([Some("0"); 5])).unwrap();
        assert_eq!(work().declared_condition().unwrap(), sent);
        assert_eq!(sent.matches("::float8>0::float8").count(), 1 + OTHER_WORK);
    }

    #[test]
    fn a_survey_reads_the_statements_once_and_never_their_texts() {
        let function =
            QuotedRelation::qualified(&culprit_yugabyte_portable::PROFILE, "stats", "pg_stat_statements").unwrap();
        let sql = work().survey_sql(&function, 23, 500, &["calls", "wal_bytes"]);
        assert_eq!(sql.matches("\"stats\".\"pg_stat_statements\"(false) s WHERE s.dbid=23").count(), 1);
        assert!(sql.contains("(s.read + s.written)::float8 AS w2,"));
        assert!(sql.contains("(SELECT w0 FROM k ORDER BY 1 DESC NULLS LAST OFFSET 300 LIMIT 1) AS w0"));
        assert!(sql.contains("(SELECT w4 FROM k ORDER BY 1 DESC NULLS LAST OFFSET 50 LIMIT 1) AS w4"));
        assert!(sql.contains("sum(k.calls)::text AS calls,sum(k.wal_bytes)::text AS wal_bytes"));
        assert!(!sql.contains("query"));
    }

    #[test]
    fn a_statement_gets_a_place_by_any_kind_of_work_that_exceeds_the_survey() {
        let sql = work().condition(&Survey([Some("0.1"), Some("12"), Some("0"), None, Some("1e+20")])).unwrap();
        assert_eq!(
            sql,
            "((s.time)::float8>0.1::float8 OR (s.calls)::float8>12::float8 OR (s.read + s.written)::float8>0::float8 \
             OR (s.log) IS NOT NULL OR (s.temp)::float8>100000000000000000000::float8)"
        );
        for forged in ["-1", "NaN", "1); DROP TABLE t --"] {
            assert!(work().condition(&Survey([Some(forged), None, None, None, None])).is_err(), "{forged}");
        }
    }
}
