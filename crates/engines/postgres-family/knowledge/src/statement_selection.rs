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
    statements::{integer, nonnegative},
};
use culprit_check_kit::statement_changes::{KINDS_OF_WORK, MAX_LISTED, OTHER_WORK, SurveyedStatements, places};
use culprit_model::{
    Result,
    native_counters::MeasurementValue,
    runtime_measurement::{RuntimeMetricKey, StatementCounter},
};
use culprit_protocol::{CollectionStop, NativeRow};

/// The columns of `pg_stat_statements` whose sum is one kind of work, each with its counter in a record. A kind without a
/// column brings no statement into a read.
pub type Amount = Vec<(&'static str, RuntimeMetricKey)>;

/// How an engine measures the work of a statement.
#[derive(Clone)]
pub struct Work {
    pub time: Amount,
    pub others: [Amount; OTHER_WORK],
}

/// The statements that a read lists on a server with more of them, and what all of them did.
pub struct Selection {
    pub condition: String,
    pub all: SurveyedStatements,
}

fn expression(amount: &Amount) -> String {
    let columns: Vec<_> = amount.iter().map(|(column, _)| format!("s.{column}")).collect();
    if columns.is_empty() { "0".into() } else { columns.join("+") }
}

impl Work {
    fn kinds(&self) -> [&Amount; KINDS_OF_WORK] {
        let [calls, blocks, log, temporary] = &self.others;
        [&self.time, calls, blocks, log, temporary]
    }

    /// The amounts of a statement, for a question that adds up its entries `s`. [`listing`] chooses by them.
    pub fn sums(&self) -> String {
        let amounts = self.kinds().into_iter().enumerate();
        amounts
            .map(|(at, amount)| format!("sum({})::float8 AS w{at}", expression(amount)))
            .collect::<Vec<_>>()
            .join(",")
    }

    /// The same amounts from the counters of a statement.
    pub(crate) fn of(&self, totals: &[StatementCounter]) -> [f64; KINDS_OF_WORK] {
        self.kinds().map(|amount| {
            let counters = totals.iter().filter(|total| amount.iter().any(|(_, key)| *key == total.key));
            counters
                .map(|counter| match &counter.total {
                    MeasurementValue::Integer(count) => count.get() as f64,
                    MeasurementValue::Real(value) => *value,
                })
                .sum()
        })
    }

    /// Every kind of work, and how many statements it brings into a read of this many.
    fn places(&self, listed: u32) -> impl Iterator<Item = (usize, String, u32)> {
        let kinds = self.kinds().into_iter().zip(places::<KINDS_OF_WORK>(listed)).enumerate();
        kinds.map(|(at, (amount, places))| (at, expression(amount), places))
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
        totals: Vec<StatementCounter>,
    ) -> Result<Option<Selection>> {
        let invalid = || CollectionStop::InvalidPage.error();
        let statements = integer(survey, "statements")?.ok_or_else(invalid)?;
        let statements = u32::try_from(statements.get()).map_err(|_| invalid())?;
        if statements <= listed {
            return Ok(None);
        }
        Ok(Some(Selection { condition: self.condition(survey)?, all: SurveyedStatements { statements, totals } }))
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

/// The listing of a question that has all statements in `statements` anyway, with their [`Work::sums`]. It needs no survey.
/// The places that no statement takes go to those that took the most time.
pub fn listing(statements: &str, listed: u32) -> String {
    let (mut ranks, mut has_place) = (vec![], vec![]);
    for (at, places) in places::<KINDS_OF_WORK>(listed).into_iter().enumerate() {
        ranks.push(format!("row_number() OVER (ORDER BY w{at} DESC,w0 DESC,id) AS place{at}"));
        has_place.push(format!("w{at}>0 AND place{at}<={places}"));
    }
    format!(
        "SELECT * FROM (SELECT *,{} FROM {statements}) ranked ORDER BY ({}) DESC,w0 DESC,id LIMIT {listed}",
        ranks.join(","),
        has_place.join(" OR "),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::runtime_measurement::RuntimeMetricUnit;

    struct Survey([Option<&'static str>; 5]);
    impl NativeRow for Survey {
        fn value(&self, name: &str) -> Option<Option<&str>> {
            self.0.get(name.strip_prefix('w')?.parse::<usize>().ok()?).copied()
        }
    }

    #[test]
    fn a_read_selects_only_if_the_server_has_more_statements_than_it_lists() {
        struct Counted(&'static str);
        impl NativeRow for Counted {
            fn value(&self, name: &str) -> Option<Option<&str>> {
                Some(Some(if name == "statements" { self.0 } else { "5" }))
            }
        }
        let selected = |statements| {
            let selection = work().selection(&Counted(statements), 500, vec![]).unwrap();
            selection.map(|selection| selection.all.statements)
        };
        assert_eq!([selected("499"), selected("500"), selected("501")], [None, None, Some(501)]);
    }

    fn work() -> Work {
        let native = |column: &'static str| (column, RuntimeMetricKey::Native(format!("fixture.{column}")));
        Work {
            time: vec![native("time")],
            others: [
                vec![("calls", RuntimeMetricKey::Executions)],
                vec![native("read"), native("written")],
                vec![native("log")],
                vec![],
            ],
        }
    }

    #[test]
    fn the_counters_of_a_statement_give_the_amounts_that_the_server_compares() {
        let counter = |key, total| StatementCounter { key, unit: RuntimeMetricUnit::Count, total };
        let native = |key: &str| RuntimeMetricKey::Native(format!("fixture.{key}"));
        let totals = [
            counter(native("written"), MeasurementValue::count(30)),
            counter(native("time"), MeasurementValue::Real(1.5)),
            counter(native("read"), MeasurementValue::count(4)),
            counter(native("hit"), MeasurementValue::count(1_000)),
            counter(RuntimeMetricKey::Executions, MeasurementValue::count(2)),
        ];
        assert_eq!(
            work().of(&totals),
            [1.5, 2.0, 34.0, 0.0, 0.0],
            "a missing counter and a missing column are no work"
        );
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
        assert!(sql.contains("(s.read+s.written)::float8 AS w2,(s.log)::float8 AS w3,(0)::float8 AS w4,"));
        assert!(sql.contains("(SELECT w0 FROM k ORDER BY 1 DESC NULLS LAST OFFSET 300 LIMIT 1) AS w0"));
        assert!(sql.contains("(SELECT w4 FROM k ORDER BY 1 DESC NULLS LAST OFFSET 50 LIMIT 1) AS w4"));
        assert!(sql.contains("sum(k.calls)::text AS calls,sum(k.wal_bytes)::text AS wal_bytes"));
        assert!(!sql.contains("query"));
    }

    #[test]
    fn a_listing_without_a_survey_has_the_same_places_and_gives_the_free_ones_to_the_longest() {
        assert!(
            work().sums().starts_with("sum(s.time)::float8 AS w0,sum(s.calls)::float8 AS w1,sum(s.read+s.written)")
        );
        assert!(work().sums().ends_with("sum(0)::float8 AS w4"), "without a column there is no such work");
        let sql = listing("counted", 60);
        assert!(sql.contains("row_number() OVER (ORDER BY w3 DESC,w0 DESC,id) AS place3"));
        assert!(sql.ends_with(
            "ORDER BY (w0>0 AND place0<=36 OR w1>0 AND place1<=6 OR w2>0 AND place2<=6 OR w3>0 AND place3<=6 \
             OR w4>0 AND place4<=6) DESC,w0 DESC,id LIMIT 60"
        ));
    }

    #[test]
    fn a_statement_gets_a_place_by_any_kind_of_work_that_exceeds_the_survey() {
        let sql = work().condition(&Survey([Some("0.1"), Some("12"), Some("0"), None, Some("1e+20")])).unwrap();
        assert_eq!(
            sql,
            "((s.time)::float8>0.1::float8 OR (s.calls)::float8>12::float8 OR (s.read+s.written)::float8>0::float8 \
             OR (s.log) IS NOT NULL OR (0)::float8>100000000000000000000::float8)"
        );
        for forged in ["-1", "NaN", "1); DROP TABLE t --"] {
            assert!(work().condition(&Survey([Some(forged), None, None, None, None])).is_err(), "{forged}");
        }
    }
}
