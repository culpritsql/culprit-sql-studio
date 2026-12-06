//! Native cumulative waits. Export keeps nonzero native types; app projections choose relevant categories.
use crate::read::{NativeRead, ReadResult, invalid_data};
use culprit_core::{WaitStat, telemetry::WaitCounterObservation};
use culprit_model::{MeasurementScope, ResetMarker, waits::WaitMechanism};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::activity::waits::COMPILATION_ADMISSION_WAIT;
pub(crate) use culprit_mssql_knowledge::activity::waits::{
    BENIGN_WAITS, activity_wait_class, is_lock_wait_type, mechanism, wait_type_category,
};

pub(crate) type WaitTotals = HashMap<String, (f64, f64, f64)>;
pub(crate) const MAX_WAIT_TYPES: usize = 4096;

pub(crate) use culprit_mssql_knowledge::activity::WaitScope as Scope;

fn measurement(scope: Scope) -> MeasurementScope {
    match scope {
        Scope::Database => MeasurementScope::Database,
        Scope::Server => MeasurementScope::Server,
        Scope::ElasticPool => MeasurementScope::Pool,
    }
}
pub(crate) async fn read<R: NativeRead>(
    reader: &mut R,
    scope: Scope,
    limit: usize,
) -> ReadResult<Vec<WaitCounterObservation>> {
    let pool = matches!(scope, Scope::ElasticPool);
    if pool && limit == 0 {
        return Err(crate::read::ReadError::Stopped(culprit_protocol::CollectionStop::RowLimit));
    }
    let sql = culprit_mssql_knowledge::activity::waits_sql(scope);
    let (parameters, row_limit) = if pool {
        let lookahead = limit.min(MAX_WAIT_TYPES) + 1;
        (vec![crate::read::Parameter::Integer(lookahead as i64)], lookahead)
    } else {
        (vec![], limit)
    };
    let rows = reader.query(&sql, parameters, row_limit).await?;
    if matches!(scope, Scope::ElasticPool) && rows.len() > limit.min(MAX_WAIT_TYPES) {
        return Err(crate::read::ReadError::Stopped(culprit_protocol::CollectionStop::RowLimit));
    }
    let mut seen = BTreeSet::new();
    rows.iter()
        .map(|row| {
            let native = culprit_mssql_knowledge::activity::WaitSample::decode(row)?;
            let observation = WaitCounterObservation {
                mechanism: mechanism(&native.name),
                source: culprit_mssql_knowledge::read_sources::activity::WAITS.id.into(),
                wait_type: native.name,
                scope: measurement(scope),
                // SQLPERF can reset waits independently of server/database startup; the view exposes no reset generation.
                reset: ResetMarker::Unknown,
                waiting_tasks_count: native.waiting_tasks_count.get().to_string(),
                wait_time_ms: native.wait_time_ms.get().to_string(),
                signal_wait_time_ms: native.signal_wait_time_ms.get().to_string(),
                max_wait_time_ms: native.max_wait_time_ms.get().to_string(),
            };
            if !observation.is_valid_for(culprit_mssql_knowledge::ID) || !seen.insert(observation.wait_type.clone()) {
                return Err(invalid_data().into());
            }
            Ok(observation)
        })
        .collect()
}

pub(crate) fn totals(rows: &[WaitCounterObservation]) -> WaitTotals {
    rows.iter()
        .filter(|row| relevant(&row.wait_type) && number(&row.wait_time_ms) > 0.0)
        .map(|row| {
            (
                row.wait_type.clone(),
                (number(&row.wait_time_ms), number(&row.signal_wait_time_ms), number(&row.waiting_tasks_count)),
            )
        })
        .collect()
}
/// A regression anywhere in a complete native snapshot invalidates the whole short sample.
/// A reset that catches up between reads remains unknowable: exported observations keep Unknown reset evidence.
pub(crate) fn deltas(
    before: &[WaitCounterObservation],
    after: &[WaitCounterObservation],
) -> culprit_model::Result<WaitTotals> {
    let by_type: HashMap<_, _> = after.iter().map(|row| (&row.wait_type, row)).collect();
    for previous in before {
        let Some(current) = by_type.get(&previous.wait_type) else {
            return Err(culprit_protocol::CollectionStop::SourceChanged.error());
        };
        if previous.scope != current.scope
            || previous.reset != current.reset
            || previous.mechanism != current.mechanism
            || values(previous).into_iter().zip(values(current)).any(|(old, new)| new < old)
        {
            return Err(culprit_protocol::CollectionStop::SourceChanged.error());
        }
    }
    let previous: HashMap<_, _> = before.iter().map(|row| (&row.wait_type, values(row))).collect();
    Ok(after
        .iter()
        .filter(|row| relevant(&row.wait_type))
        .filter_map(|row| {
            let old = previous.get(&row.wait_type).copied().unwrap_or_default();
            let new = values(row);
            let [tasks, ms, signal, _] = std::array::from_fn::<_, 4, _>(|index| new[index] - old[index]);
            (ms > 0).then_some((row.wait_type.clone(), (ms as f64, signal as f64, tasks as f64)))
        })
        .collect())
}
fn values(row: &WaitCounterObservation) -> [u64; 4] {
    [&row.waiting_tasks_count, &row.wait_time_ms, &row.signal_wait_time_ms, &row.max_wait_time_ms]
        .map(|value| value.parse().expect("validated native count"))
}

fn number(value: &str) -> f64 {
    value.parse::<u64>().expect("native counters were validated") as f64
}
pub(crate) fn relevant(wait: &str) -> bool {
    !BENIGN_WAITS.contains(&wait) && !wait.starts_with("SLEEP_")
}

#[derive(Default)]
struct CategoryTotals {
    wait_ms: f64,
    tasks: f64,
    top_wait: String,
    top_wait_ms: f64,
}
impl CategoryTotals {
    fn record(&mut self, wait_type: &str, wait_ms: f64, tasks: f64) {
        self.wait_ms += wait_ms;
        self.tasks += tasks;
        if wait_ms > self.top_wait_ms
            || (wait_ms == self.top_wait_ms && (self.top_wait.is_empty() || wait_type < self.top_wait.as_str()))
        {
            self.top_wait = wait_type.to_owned();
            self.top_wait_ms = wait_ms;
        }
    }
}

pub(crate) fn categories(totals: &WaitTotals) -> Vec<WaitStat> {
    let mut categories: BTreeMap<(&str, Option<WaitMechanism>), CategoryTotals> = BTreeMap::new();
    for (wait_type, (ms, _, tasks)) in totals {
        let entry = categories.entry((wait_type_category(wait_type), mechanism(wait_type))).or_default();
        entry.record(wait_type, *ms, *tasks);
    }
    let mut result: Vec<_> = categories
        .into_iter()
        .map(|((category, mechanism), totals)| WaitStat {
            mechanism,
            category: category.into(),
            wait_type: Some(totals.top_wait),
            wait_ms: Some(totals.wait_ms),
            tasks: Some(totals.tasks),
        })
        .collect();
    result.sort_by(|a, b| b.compare_duration(a).then_with(|| a.category.cmp(&b.category)));
    result
}

#[cfg(test)]
pub(crate) mod tests;
