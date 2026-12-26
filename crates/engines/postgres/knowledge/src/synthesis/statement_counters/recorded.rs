//! What each statement did in an interval, so that the shared rule can rank them by every kind of work.
use super::{
    exact_calls, io_wait_ms, postgres_sample_metrics,
    window::{Definitions, Interval, Work},
};
use crate::statements::is_top_level;
use culprit_model::{
    Result, TelemetryInterval,
    plan::DefinitionPayload,
    runtime_measurement::{RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
    time::canonical_time,
    workload::{
        RecordedTotals, StatementOrigin,
        family::{RecordedInterval, RecordedPeriod, RecordedQuery, RecordedWork, WorkExtent},
        share::OmittedStatements,
    },
};
use culprit_protocol::{StatementQueryMetrics, UnlistedStatements};

/// `None` when the work of one statement can't be counted, because then the others would look larger than they are.
///
/// The server counts the work of a nested statement in the statement that called it too. So it can be ranked, but it isn't
/// a part of the whole.
pub(super) fn recorded<'a>(
    interval: &'a Interval<'_>,
    definitions: &Definitions<'a>,
) -> Result<Option<RecordedInterval<'a>>> {
    let Some(mut unlisted) = not_listed(interval) else { return Ok(None) };
    let mut whole = RecordedWork { extent: interval.extent, ..RecordedWork::nothing() };
    whole.add(&unlisted.work);
    let (mut queries, mut undescribed) = (vec![], vec![]);
    for (key, Work { sample, extent, .. }) in &interval.statements {
        let definition = definitions.entries.get(key);
        if definition.is_some_and(|definition| definition.origin.excludes_application_work()) {
            continue;
        }
        let (Some(calls), Some(times)) = (exact_calls(sample), StatementQueryMetrics::from_sample(sample)?) else {
            return Ok(None);
        };
        let work = work(calls as f64, &sample.totals, times.max_time_ms, *extent);
        let top_level = is_top_level(&sample.identity);
        if top_level {
            whole.add(&work);
        }
        match definition.filter(|definition| definition.origin == StatementOrigin::Application) {
            Some(definition) => queries.push(RecordedQuery {
                query: &sample.identity,
                context: definition.context,
                text: match definition.sql {
                    DefinitionPayload::Available { text, .. } => Some(text),
                    DefinitionPayload::Unavailable { .. } => None,
                },
                plans: vec![],
                work,
            }),
            None if top_level => undescribed.push(work),
            None => unlisted.add_nested(&work, false),
        }
    }
    let (from, until) = (canonical_time(interval.from.as_str())?, canonical_time(interval.until.as_str())?);
    let interval = TelemetryInterval { native_id: format!("{from}/{until}"), from, until };
    let whole = RecordedPeriod::one(interval, whole);
    let unlisted = (unlisted.statements > 0).then_some(unlisted);
    Ok(Some(RecordedInterval { whole, queries, undescribed, unlisted }))
}

/// Each of them can be another entry of a listed statement, such as the one of another user.
fn not_listed(interval: &Interval<'_>) -> Option<OmittedStatements> {
    let (work, nested) = (sum(interval.unlisted)?, sum(interval.nested)?);
    Some(OmittedStatements {
        statements: interval.unlisted.statements.saturating_add(interval.nested.statements),
        unidentified: work.clone(),
        work,
        unidentified_nested: nested.clone(),
        nested,
        same_hash: vec![],
    })
}

fn sum(rest: &UnlistedStatements) -> Option<RecordedWork> {
    if rest.statements == 0 {
        return Some(RecordedWork::nothing());
    }
    Some(match rest.totals.iter().find(|counter| counter.key == RuntimeMetricKey::Executions) {
        Some(calls) => work(calls.total.exact_real()?, &rest.totals, None, rest.extent),
        // Nobody knows how much of their totals is new.
        None => RecordedWork { extent: WorkExtent::AtLeast, ..RecordedWork::nothing() },
    })
}

fn work(calls: f64, totals: &[StatementCounter], longest_ms: Option<f64>, extent: WorkExtent) -> RecordedWork {
    let counter = |key: RuntimeMetricKey| totals.iter().find(|counter| counter.key == key);
    let ms = |key| counter(key).and_then(|counter| counter.unit.milliseconds(counter.total.exact_real()?));
    let bytes = |key| {
        let counter = counter(key)?;
        let one = match counter.unit {
            RuntimeMetricUnit::Bytes => 1.0,
            RuntimeMetricUnit::Pages { bytes_per_page } => f64::from(bytes_per_page),
            _ => return None,
        };
        Some(counter.total.exact_real()? * one)
    };
    let blocks = postgres_sample_metrics(totals);
    RecordedWork {
        extent,
        calls,
        elapsed_ms: ms(RuntimeMetricKey::Duration),
        longest_ms,
        // The view counts only runs that ended normally, and never the others.
        longest_normal_ms: longest_ms,
        failed_calls: None,
        cpu_ms: None,
        totals: RecordedTotals {
            rows: counter(RuntimeMetricKey::Rows).and_then(|counter| counter.total.exact_real()),
            logical_reads: blocks.logical_reads,
            physical_reads: blocks.physical_reads,
            log_bytes: bytes(RuntimeMetricKey::LogBytes),
            temporary_bytes: bytes(RuntimeMetricKey::TemporaryBlocksWritten),
            planning_ms: ms(RuntimeMetricKey::Native("postgres.planning-duration".into())),
            io_ms: io_wait_ms(totals),
            waits: None,
        },
    }
}
