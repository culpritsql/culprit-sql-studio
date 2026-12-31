//! Which digests a read lists when a schema has more of them than the read may return, and what the server says about
//! all of them.
//!
//! Before and after its list, a read goes through the table of digests once. That says whether the table is full and since
//! when the server counts. Only if the schema has too many digests, one more pass ranks them by each kind of work, and the
//! list takes the ones above these amounts.
//!
//! What one read cost the server in the median, on a busy Mac, so rather too high. A read runs every five minutes:
//!
//! | server | digests | before and after | ranks | list | whole read | of one core |
//! |---|---|---|---|---|---|---|
//! | MySQL 8.4.11 | 10,000, all of them listed | 30 ms each | none | 21 ms | 81 ms | 0.03% |
//! | MySQL 8.4.11 | 10,000 | 30 ms each | 48 ms | 50 ms | 158 ms | 0.05% |
//! | MySQL 8.4.11 | 40,000 | 114 ms each | 162 ms | 115 ms | 505 ms | 0.17% |
//! | MariaDB 11.8.9 | 10,000 | 21 ms each | 25 ms | 22 ms | 89 ms | 0.03% |
//! | MariaDB 11.8.9 | 40,000 | 91 ms each | 104 ms | 68 ms | 354 ms | 0.12% |
//!
//! With the SQL of the digests that did most, and on one of GitHub's machines, a whole read took 360 ms with 9,000 digests
//! and 1.7 s with 45,000 on MySQL 8.4, and 104 and 479 ms on MariaDB 10.11.
//!
//! After a read that took the server longer than half a second, the next ones use the same amounts until every digest is
//! listed again. Then they cost no ranks.
use super::reading::DigestCounter;
use crate::{
    invalid,
    reads::{NativeEvidenceRow, row_integer, row_text},
    workload::{DISK_TABLES, EXECUTED_DIGEST, SORT_MERGE_PASSES, SUMMARY, native_digest},
};
use chrono::DateTime;
use culprit_check_kit::statement_changes::{
    CountedStatements, CounterEpoch, KINDS_OF_WORK, ListLimits, SurveyedStatements, places,
};
use culprit_model::{
    Counter, NativeQueryIdentity, ResetMarker, Result, UtcInstant,
    native_counters::MeasurementValue,
    runtime_measurement::{RuntimeMetricUnit, StatementCounter},
};
use std::{collections::BTreeSet, time::Duration};

/// The same kinds as on every engine, and the runs that failed, which only these servers count. A cheap statement that
/// always fails has no other way into a list that is full.
pub(crate) const KINDS: usize = KINDS_OF_WORK + 1;

/// The columns whose sum is one kind of work. Time comes first.
const WORK: [&[(&str, DigestCounter)]; KINDS] = [
    &[("SUM_TIMER_WAIT", DigestCounter::ElapsedPicoseconds)],
    &[("COUNT_STAR", DigestCounter::Executions)],
    &[("SUM_ROWS_EXAMINED", DigestCounter::RowsExamined)],
    &[("SUM_ROWS_AFFECTED", DigestCounter::RowsAffected)],
    &[(DISK_TABLES, DigestCounter::DiskTables), (SORT_MERGE_PASSES, DigestCounter::SortMergePasses)],
    &[("SUM_ERRORS", DigestCounter::Errors)],
];

/// A statement of the server began at NOW(6), and SYSDATE(6) is the time of the row.
pub(crate) const TOOK: &str = "TIMESTAMPDIFF(MICROSECOND,NOW(6),SYSDATE(6))";

/// The columns of a kind that this server has. Without one, the kind brings no digest into a read.
fn known(kind: usize, columns: &BTreeSet<String>) -> impl Iterator<Item = (&'static str, DigestCounter)> {
    WORK[kind].iter().copied().filter(|(column, _)| columns.contains(*column))
}

fn amount(kind: usize, columns: &BTreeSet<String>) -> String {
    let columns: Vec<_> = known(kind, columns).map(|(column, _)| column).collect();
    if columns.is_empty() { "0".into() } else { columns.join("+") }
}

fn took(row: &impl NativeEvidenceRow) -> Result<Duration> {
    // Without a row nothing took any time.
    Ok(Duration::from_micros(row.unsigned("took_us")?.unwrap_or(0)))
}

pub(crate) fn took_until_the_last(rows: &[impl NativeEvidenceRow]) -> Result<Duration> {
    rows.last().map_or(Ok(Duration::ZERO), took)
}

/// What the server says about all of its digests in one pass.
#[derive(Clone, Debug, PartialEq)]
pub struct DigestOverview {
    /// How many digests the schema has.
    pub statements: u32,
    /// The calls that belong to no digest, because the table was full. They are of all schemas together.
    pub calls_without_entry: u64,
    /// The first entry of all schemas. The server never removes a single one, so it began to count then.
    pub counted_since: ResetMarker,
    /// The sums of the schema for each kind of work.
    totals: Vec<StatementCounter>,
    pub took: Duration,
}

impl DigestOverview {
    /// Bind the schema.
    pub fn sql(columns: &BTreeSet<String>) -> String {
        let work: Vec<_> = (0..KINDS).flat_map(|kind| known(kind, columns)).map(|(column, _)| column).collect();
        let sums: String = work
            .iter()
            .map(|column| format!("CAST(COALESCE(SUM(IF(own,{column},0)),0) AS CHAR) AS {column},"))
            .collect();
        let (since, first_seen) = if columns.contains("FIRST_SEEN") {
            ("CAST(UNIX_TIMESTAMP(MIN(IF(COUNT_STAR>0,FIRST_SEEN,NULL)))*1000000 AS UNSIGNED)", "FIRST_SEEN,")
        } else {
            ("NULL", "")
        };
        format!(
            "/* culprit */ SELECT CAST(COALESCE(SUM(own),0) AS UNSIGNED) AS statements,\
             CAST(COALESCE(SUM(IF(DIGEST IS NULL,COUNT_STAR,0)),0) AS UNSIGNED) AS calls,{since} AS counted_since_us,{sums}\
             CAST(GREATEST(MAX({TOOK}),0) AS UNSIGNED) AS took_us \
             FROM (SELECT {EXECUTED_DIGEST} AS own,DIGEST,{first_seen}{} FROM {SUMMARY}) digests",
            work.join(",")
        )
    }

    pub fn decode(row: &impl NativeEvidenceRow, columns: &BTreeSet<String>) -> Result<Self> {
        let total = |(column, counter): (&str, DigestCounter)| {
            let (key, unit) = counter.metric();
            let sum = row_text(row, column)?;
            let total = match unit {
                // Together the times of all digests can pass 64 bits.
                RuntimeMetricUnit::Picoseconds => {
                    MeasurementValue::Real(sum.parse().ok().filter(|sum: &f64| sum.is_finite()).ok_or_else(invalid)?)
                }
                _ => MeasurementValue::Integer(Counter::parse(&sum)?),
            };
            Ok(StatementCounter { key, unit, total })
        };
        Ok(Self {
            statements: u32::try_from(row_integer(row, "statements")?).map_err(|_| invalid())?,
            calls_without_entry: row_integer(row, "calls")?,
            counted_since: row.unsigned("counted_since_us")?.map_or(Ok(ResetMarker::Unknown), began)?,
            totals: (0..KINDS).flat_map(|kind| known(kind, columns)).map(total).collect::<Result<_>>()?,
            took: took(row)?,
        })
    }

    /// The server never removes an entry to make room for another one.
    pub fn epoch(&self, counted_since: ResetMarker) -> CounterEpoch {
        CounterEpoch { reset: counted_since, removals: Some(Counter::new(0)) }
    }

    /// For a schema with more digests than a read lists.
    pub fn surveyed(&self) -> SurveyedStatements {
        SurveyedStatements { statements: self.statements, totals: self.totals.clone() }
    }
}

/// The time at which the server made an entry.
pub(super) fn began(micros: u64) -> Result<ResetMarker> {
    let time = i64::try_from(micros).ok().and_then(DateTime::from_timestamp_micros).ok_or_else(invalid)?;
    UtcInstant::from_datetime(time).map(|time| ResetMarker::At(time.into_string()))
}

/// The start of an entry that a later read can recognize. MariaDB records only whole seconds. If somebody empties the
/// table within the second in which a read has seen the entry, the new one has the same start as the old one.
pub(crate) fn counting_since(start: ResetMarker, observed_at: &UtcInstant) -> ResetMarker {
    let earlier = start
        .at()
        .and_then(|start| UtcInstant::parse(start).ok())
        .is_some_and(|start| start.datetime().timestamp() < observed_at.datetime().timestamp());
    if earlier { start } else { ResetMarker::Unknown }
}

/// For each kind of work, the first amount that gets no place any more. None if the schema has fewer digests than places.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeastWork([Option<u64>; KINDS]);

impl LeastWork {
    /// Bind the schema. The server must know window functions.
    pub fn sql(columns: &BTreeSet<String>, listed: u32) -> String {
        let (mut least, mut amounts, mut ranks) = (vec![], vec![], vec![]);
        for (kind, places) in places::<KINDS>(listed).into_iter().enumerate() {
            let amount = amount(kind, columns);
            least.push(format!("MAX(IF(p{kind}={},w{kind},NULL)) AS w{kind}", u64::from(places) + 1));
            ranks.push(format!("ROW_NUMBER() OVER (ORDER BY {amount} DESC) AS p{kind}"));
            amounts.push(format!("{amount} AS w{kind}"));
        }
        format!(
            "/* culprit */ SELECT {},CAST(GREATEST(MAX({TOOK}),0) AS UNSIGNED) AS took_us \
             FROM (SELECT {},{} FROM {SUMMARY} WHERE {EXECUTED_DIGEST}) digests",
            least.join(","),
            amounts.join(","),
            ranks.join(",")
        )
    }

    pub fn decode(row: &impl NativeEvidenceRow) -> Result<(Self, Duration)> {
        let mut least = [None; KINDS];
        for (kind, least) in least.iter_mut().enumerate() {
            *least = row.unsigned(&format!("w{kind}"))?;
        }
        Ok((Self(least), took(row)?))
    }

    /// The condition as a read declares it before it has asked. Only the amounts differ from the one that it sends.
    pub const DECLARED: Self = Self([Some(0); KINDS]);

    fn condition(&self, columns: &BTreeSet<String>) -> String {
        let above = |(kind, least): (usize, &Option<u64>)| match least {
            Some(least) => format!("{}>{least}", amount(kind, columns)),
            None => "TRUE".into(),
        };
        self.0.iter().enumerate().map(above).collect::<Vec<_>>().join(" OR ")
    }
}

/// The digests that a read asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DigestList {
    /// All of them have a place.
    Every,
    /// The ones that did more than this.
    Above(LeastWork),
    /// The ones that have done more than what an earlier read found out. Since then more of them can have done so. The
    /// ones that took the most time come first, so a list that is full lacks those that took the least.
    AboveEarlier(LeastWork),
    /// The ones that took the most time, on a server that can't rank them by every kind of work in one pass.
    Longest,
}

impl DigestList {
    /// The end of a query that has already chosen the schema.
    pub(crate) fn clause(&self, columns: &BTreeSet<String>, limit: u32) -> String {
        match self {
            Self::Every => format!(" LIMIT {limit}"),
            Self::Above(least) => format!(" AND ({}) LIMIT {limit}", least.condition(columns)),
            Self::AboveEarlier(least) => {
                format!(" AND ({}) ORDER BY {} DESC LIMIT {limit}", least.condition(columns), amount(0, columns))
            }
            Self::Longest => format!(" ORDER BY {} DESC LIMIT {limit}", amount(0, columns)),
        }
    }
}

/// How MySQL and MariaDB count statements: one entry for each digest and schema.
#[derive(Clone, Copy, Debug)]
pub struct CountedDigests;

/// The digest. Its schema is the one of the read, and `FIRST_SEEN` says when the server began to count it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DigestEntry([u8; 32]);

/// For each kind of work, how many of the listed digests bring their SQL. An incident names one of them, and a digest that
/// opens one did much of its kind.
pub(crate) const LEADING_PLACES: [usize; KINDS] = [20, 5, 5, 5, 5, 5];
const PLACES_OF_OTHER_WORK: usize = 20;
const PLACES_BY_TIME: usize = 600 - (KINDS - 1) * PLACES_OF_OTHER_WORK;

impl CountedStatements for CountedDigests {
    type Entry = DigestEntry;
    /// The server counts a digest once for each schema, whoever runs it.
    type Statement = DigestEntry;

    fn entry(identity: &NativeQueryIdentity) -> Result<DigestEntry> {
        let text = &identity.query_id;
        if !native_digest(text) {
            return Err(invalid());
        }
        let mut digest = [0; 32];
        for (at, byte) in digest.iter_mut().enumerate().take(text.len() / 2) {
            *byte = u8::from_str_radix(&text[2 * at..2 * at + 2], 16).map_err(|_| invalid())?;
        }
        Ok(DigestEntry(digest))
    }

    fn statement(entry: DigestEntry) -> DigestEntry {
        entry
    }

    /// The statements of a procedure, a function or a trigger have no digest. Only the one that called them has.
    fn is_nested(_: &NativeQueryIdentity) -> bool {
        false
    }

    fn work(&self, totals: &[StatementCounter]) -> Vec<f64> {
        let amount = |counter: DigestCounter| counter.exact(totals).map_or(0.0, |total| total.get() as f64);
        WORK.iter().map(|kind| kind.iter().map(|(_, counter)| amount(*counter)).sum()).collect()
    }

    fn limits(&self) -> ListLimits {
        LIMITS
    }

    fn leading_places(&self) -> &'static [usize] {
        &LEADING_PLACES
    }
}

pub const LIMITS: ListLimits = ListLimits {
    places: &{
        let mut places = [PLACES_OF_OTHER_WORK; KINDS];
        places[0] = PLACES_BY_TIME;
        places
    },
    every_statement_after: Duration::from_secs(2 * 60 * 60),
    remembered_bytes: 8 * 1024 * 1024,
};

#[cfg(test)]
mod tests;
