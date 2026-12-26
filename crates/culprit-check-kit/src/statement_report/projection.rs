//! A measured statement population over guarded points and exact SQL definitions.
//! The caller owns receipt validation and binding to its concrete snapshot and report.
use super::{
    CountedServer, exact_calls,
    recorded::recorded,
    window::{CounterPoint, Definition, Definitions, Intervals, attach_baseline},
};
use crate::statement_changes::{CountedStatements, StatementInterval, entry_key};
use culprit_model::{
    LocalizedText, NativeQueryIdentity, OriginalDigest, Result, WorkloadKind,
    derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation},
    i18n::MessageValue,
    message,
    native_counters::MAX_EXACT_COUNT,
    runtime_measurement::RuntimeMetricKey,
    time::canonical_time,
    workload::{
        QueryStat, StatementOrigin, Workload,
        family::{RecordedInterval, WorkExtent},
        share::{RankedStatements, RecognizedStatements},
    },
};
use culprit_protocol::{StatementContribution, StatementCounterSample, StatementQueryMetrics, UnlistedStatements};
use std::{borrow::Cow, collections::HashMap};

pub struct Population<Costs> {
    pub workload: Option<Workload>,
    /// The ranking of an interval that has no workload, such as one in which nothing ran.
    pub ranked: Option<RankedStatements>,
    /// One for each query of the workload.
    pub costs: Vec<Option<Costs>>,
    pub limitations: Vec<CollectedAnalysisLimitation>,
    pub partial: bool,
    /// Says that the server removed statements in the interval, and what that means for the ranking.
    pub removed: Option<LocalizedText>,
    pub evidence: Vec<StatementContribution>,
}

pub fn project_population<Server: CountedServer>(
    primary: CounterPoint<'_, Server>,
    definitions: &Definitions<'_>,
    intervals: &Intervals<'_>,
    scoped_id: impl Fn(&NativeQueryIdentity) -> Result<String>,
    rank: impl Fn(RecordedInterval<'_>) -> Option<RecognizedStatements>,
) -> Result<Population<Server::Costs>> {
    let mut limitations = Vec::new();
    let mut partial = false;
    let mut removed = None;
    let mut denominator = Some(ApplicationTotals::default());
    if let Some(interval) = &intervals.current {
        // They count in every share. Nobody knows whose they are, so the collector's own are among them.
        denominator = denominator.and_then(|totals| totals.add_unlisted(interval.unlisted));
        if interval.extent == WorkExtent::AtLeast {
            limitations.push(CollectedAnalysisLimitation::new(None, CollectedAnalysisLimit::CountersLost));
            partial = true;
            let times = interval.removals.filter(|times| *times > 0);
            removed = times.map(|times| {
                message!("evidence.statements_removed", n = times, count = MessageValue::Digits(times.to_string()))
                    .into()
            });
        }
    }
    let mut queries = Vec::new();
    let mut costs = Vec::new();
    let mut evidence = Vec::new();

    for row in primary.rows.iter().filter(|row| !Server::Statements::is_nested(&row.sample.identity)) {
        let key = entry_key(&row.sample.identity);
        let joined = definitions.entries.get(&key);
        if joined.is_some_and(|def| def.origin.excludes_application_work()) {
            continue;
        }
        let effective_sample = match &intervals.current {
            Some(interval) => match interval.statements.get(&key) {
                Some(work) => &work.sample,
                // Nobody knows which part of its totals is new. The interval says that work is missing.
                None => continue,
            },
            None => row.sample,
        };
        let Some(metrics) = StatementQueryMetrics::from_sample(effective_sample)? else {
            limitations.push(CollectedAnalysisLimitation::new(
                row.record_id.map(OriginalDigest::from),
                StatementQueryMetrics::unavailable_reason(effective_sample),
            ));
            denominator = None;
            partial = true;
            record_definition_gap(&mut limitations, row.record_id.map(OriginalDigest::from), joined.copied());
            continue;
        };
        let Some(calls) = exact_calls(effective_sample) else {
            limitations.push(CollectedAnalysisLimitation::new(
                row.record_id.map(OriginalDigest::from),
                CollectedAnalysisLimit::CounterPrecision,
            ));
            denominator = None;
            partial = true;
            continue;
        };
        // An unknown definition can hide the query, but never its measured work.
        denominator = denominator.and_then(|totals| totals.add(calls, metrics.total_time_ms));
        let Some((def, text)) = joined.copied().and_then(application_text::<Server>) else {
            record_definition_gap(&mut limitations, row.record_id.map(OriginalDigest::from), joined.copied());
            partial = true;
            continue;
        };
        if calls == 0 {
            continue;
        }
        let id = scoped_id(&effective_sample.identity)?;
        let mut query = build_query_stat::<Server>(id.clone(), text.into_owned(), metrics, effective_sample)?;
        query.text_is_cut = def.sql.is_cut();
        let record_id = row.record_id.map(OriginalDigest::from);
        limitations
            .extend(doubts::<Server>(def).map(|doubt| CollectedAnalysisLimitation::new(record_id.clone(), doubt)));
        let preceding =
            intervals.previous.as_ref().map(|interval| attach_baseline::<Server>(interval, &key, &mut query));
        let preceding = preceding.transpose()?.flatten();
        evidence.push(StatementContribution { id, counter: row.position, definition: def.position, preceding });
        queries.push(query);
        costs.push(Server::costs(&effective_sample.totals));
    }

    let mut workload = if queries.is_empty() {
        None
    } else if let Some(totals) = denominator.filter(|totals| totals.time_ms > 0.0) {
        let (windowed, window_start, window_end, window_hours) = match &intervals.current {
            Some(StatementInterval { from, until, hours, .. }) => {
                (true, Some(canonical_time(from.as_str())?), Some(canonical_time(until.as_str())?), Some(*hours))
            }
            None => (false, None, Some(canonical_time(&primary.context.observed_until)?), None),
        };
        Some(Workload {
            population: None,
            population_catalog: None,
            source: Server::SOURCE.into(),
            kind: Some(WorkloadKind::StatementStats),
            windowed,
            log: None,
            window_start,
            window_end,
            window_hours,
            total_time_ms: totals.time_ms,
            total_cpu_ms: None,
            recorded_totals: None,
            contributors: None,
            total_executions: totals.executions as f64,
            query_count: totals.active_entries as f64,
            queries,
            timeline: None,
            untracked_time_ms: None,
            hourly_time_ms: None,
            min_logged_ms: None,
            history_inputs: vec![],
            counter_set: None,
            eviction_rounds: None,
            source_label: Server::source_label(primary.context).map(LocalizedText::new),
        })
    } else {
        limitations.push(CollectedAnalysisLimitation::new(None, CollectedAnalysisLimit::RuntimeDenominatorUnavailable));
        None
    };

    let mut ranked = None;
    if let Some(interval) = &intervals.current
        && let Some(recorded) = recorded::<Server>(interval, definitions)?
    {
        let totals = recorded.whole.work.totals.clone();
        let identities: Vec<_> = recorded.queries.iter().map(|query| query.query).collect();
        let found = rank(recorded);
        if let Some(workload) = &mut workload {
            workload.recorded_totals = Some(totals);
            if let Some(found) = found {
                let ids: HashMap<_, _> = identities.into_iter().zip(found.ids).collect();
                for query in &mut workload.queries {
                    query.statement = query.native_identity.as_ref().and_then(|native| ids.get(native)?.clone());
                }
                workload.contributors = Some(found.ranked);
            }
        } else {
            ranked = found.map(|found| found.ranked);
        }
    }
    if workload.is_none() {
        costs.clear();
    }
    Ok(Population { workload, ranked, costs, limitations, partial, removed, evidence })
}

#[derive(Default)]
struct ApplicationTotals {
    executions: u64,
    time_ms: f64,
    active_entries: usize,
}

impl ApplicationTotals {
    /// None if a number of the others is missing or too large to be exact.
    fn add_unlisted(self, unlisted: &UnlistedStatements) -> Option<Self> {
        // The ones that nobody can compare have no totals. The extent of the interval says so.
        if unlisted.totals.is_empty() {
            return Some(self);
        }
        let total = |key| unlisted.totals.iter().find(|counter| counter.key == key);
        let calls = total(RuntimeMetricKey::Executions)?.total.integer()?;
        let elapsed_ms = total(RuntimeMetricKey::Duration)?.milliseconds()?;
        let others = unlisted.statements as usize;
        let mut sum = self.add(calls, elapsed_ms)?;
        sum.active_entries += others - usize::from(calls > 0);
        Some(sum)
    }

    fn add(self, calls: u64, elapsed_ms: f64) -> Option<Self> {
        let executions = self.executions.checked_add(calls).filter(|sum| *sum <= MAX_EXACT_COUNT)?;
        let time_ms = self.time_ms + elapsed_ms;
        time_ms.is_finite().then_some(Self {
            executions,
            time_ms,
            active_entries: self.active_entries + usize::from(calls > 0),
        })
    }
}

fn application_text<Server: CountedServer>(definition: Definition<'_>) -> Option<(Definition<'_>, Cow<'_, str>)> {
    let text = definition.sql.shown_text()?;
    Server::is_application(&definition).then_some((definition, text))
}

/// What the SQL of a listed statement can still differ in from the one that ran.
fn doubts<Server: CountedServer>(definition: Definition<'_>) -> impl Iterator<Item = CollectedAnalysisLimit> {
    let cut = definition.sql.is_cut().then_some(CollectedAnalysisLimit::QueryTextCut);
    let of_another_user =
        Server::is_text_of_another_user(definition.context).then_some(CollectedAnalysisLimit::QueryTextOfAnotherUser);
    cut.into_iter().chain(of_another_user)
}

fn record_definition_gap(
    limitations: &mut Vec<CollectedAnalysisLimitation>,
    record_id: Option<OriginalDigest>,
    def: Option<Definition<'_>>,
) {
    match def {
        None => {
            limitations.push(CollectedAnalysisLimitation::new(
                record_id.clone(),
                CollectedAnalysisLimit::MissingQueryDefinition,
            ));
            limitations
                .push(CollectedAnalysisLimitation::new(record_id, CollectedAnalysisLimit::UnknownStatementOrigin));
        }
        Some(def) => {
            if def.origin == StatementOrigin::Unknown {
                limitations.push(CollectedAnalysisLimitation::new(
                    record_id.clone(),
                    CollectedAnalysisLimit::UnknownStatementOrigin,
                ));
            }
            if !def.sql.is_available() {
                limitations
                    .push(CollectedAnalysisLimitation::new(record_id, CollectedAnalysisLimit::QueryTextUnavailable));
            }
        }
    }
}

fn build_query_stat<Server: CountedServer>(
    id: String,
    text: String,
    metrics: StatementQueryMetrics,
    sample: &StatementCounterSample,
) -> Result<QueryStat> {
    let costs = Server::parallel_workers(&sample.totals).map(Into::into);
    let mut query = metrics.into_query(id, text, costs);
    query.native_identity = Some(sample.identity.clone());
    query.temporary_work = sample.temporary_work(Server::SOURCE)?.into_iter().next();
    let files = Server::data_files(&sample.totals);
    query.physical_reads = files.physical_reads;
    // The engine's profile says which of the two its reads are.
    query.logical_reads = files.logical_reads.or_else(|| Server::rows_examined(&sample.totals));
    query.rows_affected = Server::rows_changed(&sample.totals);
    query.waits.extend(Server::wait(&sample.totals));
    Ok(query)
}

#[cfg(test)]
mod tests;
