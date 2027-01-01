//! What each query did in an hour, from the log of finished queries. A report reads the last minutes of the log. In each
//! full five minutes of them it has all work that finished, and twelve such parts are an hour.
use crate::{
    evidence::{CLICKHOUSE_OPERATIONAL_SOURCE, ClickHouseLoggedWork, ClickHousePopulationPart, ClickHouseQueryFamily},
    reads::{DeclaredRead, HISTORY_MINUTES, Window, instant, query_families::QueryFamilies},
};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_check_kit::recorded_statement::{
    CallLevel, FoundQueries, RecordedName, RecordedPlan, RecordedStatements, SeenRunning, StatementHash,
    StatementIdentity, TextKey,
};
use culprit_model::{
    NativePlanIdentity, SourceState, StateSourceCoverage, TelemetryInterval, UtcInstant,
    coverage::UnreadLog,
    derived_diagnosis::CollectedQueryPopulation,
    workload::{
        RecordedTotals,
        family::{RecordedQuery, RecordedWork, UnreadWork, WorkExtent},
        share::WorkMeasure,
    },
};
use culprit_protocol::{
    CountedHistory, CountedNumbers, CountedSource, DiagnosticInputIneligibility, LoggedParts, QueryIdGeneration,
    SourcePartition,
    saved_scan::{LoggedPart, LoggedWork, StatementRow},
};
use std::{collections::BTreeMap, ops::Range};

/// `workload.sql` has the same length, and room for as many parts.
const PART: TimeDelta = TimeDelta::minutes(5);
/// A quarter of an hour that doesn't begin with a part has no more full ones. The last one of three isn't written yet.
const MOST_PARTS: usize = 2;
/// A server writes its log every 7.5 seconds unless somebody changed that. Each part counts once, so a run that isn't in the
/// log yet would never count.
const WRITTEN_AFTER: TimeDelta = TimeDelta::minutes(1);

static HOURS: CountedSource = CountedSource {
    name: CLICKHOUSE_OPERATIONAL_SOURCE,
    history: |partition| match partition {
        // The target names the database and its node, and the log is that node's own.
        SourcePartition::Target => Ok(CountedHistory {
            population: CollectedQueryPopulation::Unpartitioned,
            query_ids: QueryIdGeneration::InTarget,
        }),
        _ => Err(DiagnosticInputIneligibility::DatabaseReadOwnerUnavailable),
    },
    numbers: CountedNumbers::InParts(LoggedParts { log: QueryFamilies::READ.source.name, of_read: parts_of_read }),
};

/// The full parts in a time, by their number since 1970.
pub(crate) fn full_parts(window: &Window) -> Range<i64> {
    let number = |at: DateTime<Utc>| at.timestamp().div_euclid(PART.num_seconds());
    let (from, until) = (number(window.start), number(window.end - WRITTEN_AFTER));
    let from = if begins(from) == Some(window.start) { from } else { from + 1 };
    from..until.clamp(from, from + MOST_PARTS as i64)
}

fn begins(part: i64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(part.checked_mul(PART.num_seconds())?, 0)
}

/// The parts that a report has. A report that had to look back less far can have none.
fn parts_of_read(report: &UtcInstant, log: &StateSourceCoverage) -> Vec<TelemetryInterval> {
    let from = match log.unread_log.as_deref() {
        None => Ok(None),
        Some(UnreadLog::Before { time }) => culprit_model::parse_utc_instant(time).map(Some),
        Some(_) => return Vec::new(),
    };
    let (Ok(from), Ok(whole)) = (from, Window::ending(report.datetime(), HISTORY_MINUTES)) else { return Vec::new() };
    if matches!(log.state, SourceState::Unavailable | SourceState::NotApplicable) {
        return Vec::new();
    }
    let parts = full_parts(&Window { start: from.unwrap_or(whole.start), ..whole });
    let parts = parts.filter_map(|part| Some((instant(begins(part)?), instant(begins(part + 1)?))));
    parts.map(|(from, until)| TelemetryInterval { native_id: format!("{from}/{until}"), from, until }).collect()
}

/// The numbers of one query. `workload.sql` returns the runs of each part, then their time, their processor time, and how
/// many of them have no profile.
pub(crate) fn work_in_parts(numbers: &[u64], parts: usize) -> Option<Vec<ClickHouseLoggedWork>> {
    let number = |of: usize, part: usize| numbers.get(of * MOST_PARTS + part).copied();
    let work = |part| {
        Some(ClickHouseLoggedWork {
            executions: number(0, part)?,
            elapsed_ms: number(1, part)?,
            cpu_us: number(2, part)?,
            without_profile: number(3, part)?,
        })
    };
    (0..parts).map(work).collect()
}

/// The same for all queries together, and then how many different ones ran.
pub(crate) fn population_in_parts(numbers: &[u64], parts: usize) -> Option<Vec<ClickHousePopulationPart>> {
    let work = work_in_parts(numbers, parts)?.into_iter().enumerate();
    let with_families =
        |(part, work)| Some(ClickHousePopulationPart { families: *numbers.get(4 * MOST_PARTS + part)?, work });
    work.map(with_families).collect()
}

impl ClickHouseLoggedWork {
    /// `None` if the other one isn't a part of this.
    pub(crate) fn without(self, other: Self) -> Option<Self> {
        Some(Self {
            executions: self.executions.checked_sub(other.executions)?,
            elapsed_ms: self.elapsed_ms.checked_sub(other.elapsed_ms)?,
            cpu_us: self.cpu_us.checked_sub(other.cpu_us)?,
            without_profile: self.without_profile.checked_sub(other.without_profile)?,
        })
    }

    fn recorded(self) -> RecordedWork {
        let cpu_ms = self.cpu_us as f64 / 1_000.0;
        let without_profile = u32::try_from(self.without_profile).unwrap_or(u32::MAX);
        let unread = UnreadWork { measure: WorkMeasure::Cpu, rows: without_profile, known: cpu_ms };
        RecordedWork {
            extent: WorkExtent::Exact,
            calls: self.executions as f64,
            elapsed_ms: Some(self.elapsed_ms as f64),
            longest_ms: None,
            longest_normal_ms: None,
            // The log opens the cases of failures itself, with the reason of each one.
            failed_calls: None,
            cpu_ms: (without_profile == 0).then_some(cpu_ms),
            totals: RecordedTotals::default(),
            unread: Some(unread).filter(|unread| unread.rows > 0).into_iter().collect(),
        }
    }
}

/// What the queries of a report did in its parts. `None` if its rows don't say it.
pub(crate) fn logged_work(
    report: &UtcInstant,
    log: &StateSourceCoverage,
    families: &[&ClickHouseQueryFamily],
    statements: Vec<StatementRow>,
) -> Option<LoggedWork> {
    let part = |(at, interval): (usize, TelemetryInterval)| {
        let listed: Vec<_> = families.iter().map(|family| family.parts.get(at).copied()).collect::<Option<_>>()?;
        // Nothing ran if there's no row.
        let all =
            families.first().map_or(Some(Default::default()), |family| family.population.parts.get(at).copied())?;
        let others = listed.iter().try_fold(all.work, |others, own| others.without(*own))?;
        let listed_ran = listed.iter().filter(|own| own.executions > 0).count() as u64;
        Some(LoggedPart {
            interval,
            listed: listed.into_iter().map(ClickHouseLoggedWork::recorded).collect(),
            others: u32::try_from(all.families.checked_sub(listed_ran)?).ok()?,
            work_of_others: others.recorded(),
        })
    };
    let parts = parts_of_read(report, log).into_iter().enumerate().map(part).collect::<Option<_>>()?;
    Some(LoggedWork { statements, parts })
}

/// The server makes the hash from the whole text of a query without its values.
pub struct QueryHashes;

impl RecordedStatements for QueryHashes {
    fn identify<'q>(&self, recorded: &RecordedQuery<'q>) -> Option<StatementIdentity<'q>> {
        let RecordedQuery { query, text, .. } = *recorded;
        Some(StatementIdentity {
            // The same text means other tables in another database, and the hash is still the same.
            hash: StatementHash::OfText {
                hash: &query.query_id,
                schema: query.qualifiers.get("database").map(String::as_str),
            },
            text_key: TextKey::IsTheHash,
            text,
            told_apart_by: BTreeMap::new(),
            object: None,
            object_lookup: None,
            // The log also has the queries that a server sends to itself or to others for this one. They don't count.
            level: CallLevel::TopLevel,
        })
    }

    fn counted_source(&self) -> Option<&'static CountedSource> {
        Some(&HOURS)
    }

    /// The process list has no hash of a query, so nobody can find it in the log.
    fn find(&self, _: &SeenRunning<'_>, _: &[RecordedName<'_>], _: bool) -> FoundQueries {
        FoundQueries::Unknown
    }

    /// The log says it for a run and not for all of them.
    fn plan_of<'p>(&self, _: &SeenRunning<'_>, _: &'p NativePlanIdentity) -> Option<RecordedPlan<'p>> {
        None
    }
}

#[cfg(test)]
mod tests;
