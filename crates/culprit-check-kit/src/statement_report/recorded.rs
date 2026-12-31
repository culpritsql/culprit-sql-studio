//! What each statement did in an interval, so that the shared rule can rank them by every kind of work.
use super::{CountedServer, exact_calls, window::Definitions};
use crate::statement_changes::{ChangedStatement, CountedStatements, StatementInterval};
use culprit_model::{
    Result, TelemetryInterval,
    runtime_measurement::{RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
    time::canonical_time,
    workload::{
        RecordedTotals,
        family::{RecordedInterval, RecordedPeriod, RecordedQuery, RecordedWork, UndescribedQuery, WorkExtent},
        share::OmittedStatements,
    },
};
use culprit_protocol::{StatementQueryMetrics, UnlistedStatements};

/// `None` when the work of one statement can't be counted, because then the others would look larger than they are.
///
/// The server counts the work of a nested statement in the statement that called it too. So it can be ranked, but it isn't
/// a part of the whole.
pub fn recorded<'a, Server: CountedServer>(
    interval: &'a StatementInterval<'_>,
    definitions: &Definitions<'a>,
) -> Result<Option<RecordedInterval<'a>>> {
    let Some(unlisted) = not_listed::<Server>(interval) else { return Ok(None) };
    let mut whole = RecordedWork { extent: interval.extent, ..RecordedWork::nothing() };
    whole.add(&unlisted.work);
    let (mut queries, mut undescribed) = (vec![], vec![]);
    for (key, ChangedStatement { sample, extent, .. }) in &interval.statements {
        let definition = definitions.entries.get(key);
        if definition.is_some_and(|definition| definition.origin.excludes_application_work()) {
            continue;
        }
        let (Some(calls), Some(times)) = (exact_calls(sample), StatementQueryMetrics::from_sample(sample)?) else {
            return Ok(None);
        };
        let work = work::<Server>(calls as f64, &sample.totals, times.max_time_ms, *extent);
        let top_level = !Server::Statements::is_nested(&sample.identity);
        if top_level {
            whole.add(&work);
        }
        match definition.filter(|definition| Server::is_application(definition)) {
            Some(definition) => queries.push(RecordedQuery {
                query: &sample.identity,
                context: definition.context,
                text: definition.sql.whole_text(),
                plans: vec![],
                work,
            }),
            None => undescribed.push(UndescribedQuery { query: Some(&sample.identity), work, is_nested: !top_level }),
        }
    }
    let (from, until) = (canonical_time(interval.from.as_str())?, canonical_time(interval.until.as_str())?);
    let interval = TelemetryInterval { native_id: format!("{from}/{until}"), from, until };
    let whole = RecordedPeriod::one(interval, whole);
    let unlisted = (unlisted.statements > 0).then_some(unlisted);
    Ok(Some(RecordedInterval { whole, queries, undescribed, unlisted }))
}

/// Nobody knows which statements these are. So each of them can have more entries among the listed ones, such as those of
/// another user, but none of them did more than the highest.
fn not_listed<Server: CountedServer>(interval: &StatementInterval<'_>) -> Option<OmittedStatements> {
    let (work, unidentified) = all_and_highest::<Server>(interval.unlisted)?;
    let (nested, unidentified_nested) = all_and_highest::<Server>(interval.nested)?;
    // The same statement can have run on its own and for another one.
    let mut highest = unidentified.clone();
    highest.add(&unidentified_nested);
    let statements = interval.unlisted.statements.saturating_add(interval.nested.statements);
    Some(OmittedStatements {
        statements,
        work,
        unidentified,
        nested,
        unidentified_nested,
        highest,
        same_hash: Vec::new(),
    })
}

fn all_and_highest<Server: CountedServer>(rest: &UnlistedStatements) -> Option<(RecordedWork, RecordedWork)> {
    if rest.statements == 0 {
        return Some((RecordedWork::nothing(), RecordedWork::nothing()));
    }
    Some((sum::<Server>(&rest.totals, rest.extent)?, sum::<Server>(&rest.highest, rest.extent)?))
}

fn sum<Server: CountedServer>(totals: &[StatementCounter], extent: WorkExtent) -> Option<RecordedWork> {
    Some(match totals.iter().find(|counter| counter.key == RuntimeMetricKey::Executions) {
        Some(calls) => work::<Server>(calls.total.exact_real()?, totals, None, extent),
        // Nobody knows how much of their totals is new.
        None => RecordedWork { extent: WorkExtent::AtLeast, ..RecordedWork::nothing() },
    })
}

pub(super) fn work<Server: CountedServer>(
    calls: f64,
    totals: &[StatementCounter],
    longest_ms: Option<f64>,
    extent: WorkExtent,
) -> RecordedWork {
    let counter = |key: RuntimeMetricKey| totals.iter().find(|counter| counter.key == key);
    let ms = |key| counter(key).and_then(StatementCounter::milliseconds);
    let bytes = |key| {
        let counter = counter(key)?;
        let one = match counter.unit {
            RuntimeMetricUnit::Bytes => 1.0,
            RuntimeMetricUnit::Pages { bytes_per_page } => f64::from(bytes_per_page),
            _ => return None,
        };
        Some(counter.total.exact_real()? * one)
    };
    let count = |key| counter(key).and_then(|counter| counter.total.exact_real());
    // A run that ends during the read can be in only one of the two counters.
    let failed_calls = count(RuntimeMetricKey::Errors).map(|failed| failed.min(calls));
    let files = Server::data_files(totals);
    RecordedWork {
        extent,
        calls,
        elapsed_ms: ms(RuntimeMetricKey::Duration),
        longest_ms,
        // A server without a number of failed runs counts only those that ended normally. Any other one doesn't say of
        // which kind the longest was.
        longest_normal_ms: longest_ms.filter(|_| failed_calls.is_none()),
        failed_calls,
        cpu_ms: ms(RuntimeMetricKey::CpuTime),
        totals: RecordedTotals {
            rows: count(RuntimeMetricKey::Rows),
            logical_reads: files.logical_reads,
            physical_reads: files.physical_reads,
            log_bytes: bytes(RuntimeMetricKey::LogBytes),
            temporary_bytes: bytes(RuntimeMetricKey::TemporaryBlocksWritten),
            planning_ms: Server::PLANNING.and_then(|name| ms(RuntimeMetricKey::Native(name.into()))),
            io_ms: files.wait_ms,
            waits: Server::recorded_waits(totals),
        },
        unread: Vec::new(),
    }
}
