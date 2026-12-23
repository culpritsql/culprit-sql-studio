//! Interpret SQL Server row and page lock counters within their proved reset population.

use std::{collections::BTreeMap, sync::LazyLock};

use super::pressure_checks as kit;
use crate::catalog::index_operations::contention::{
    history::{ContentionBaseline, IndexPopulation},
    workload::IndexWorkload,
};
use culprit_check_kit::{
    CheckDecl, Contributed, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::requirements::Requirement,
    query_health::per_execution, workload_finding::total_wait,
};
use culprit_model::{
    CheckId, EngineOwners, Fix, Result, Severity, Unit,
    finding::{
        Actionability, CatalogObjectRef, Category, Confidence, FindingCause, QueryRef, SubjectKind, VerificationBasis,
        WorkloadDependency,
    },
    format, key, t,
    workload::{PER_DAY_MIN_HOURS, RATE_MIN_HOURS},
};

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    kit::declaration(
        CheckId::parse("hot-rows").expect("declared check ID"),
        Category::Indexes,
        &[Requirement::IndexCatalog, Requirement::Source(crate::read_sources::catalog::INDEX_CONTENTION.id)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.hot_rows.info.title"),
            description: culprit_model::t!("check.hot_rows.info.description"),
        },
    )
});

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ContentionRead {
    taken_at: String,
    earlier: Option<String>,
    minutes: Option<u32>,
    indexes: Vec<IndexWaits>,
    pub statements: Vec<LockedStatement>,
}

impl ContentionRead {
    pub fn observe(
        current: &IndexPopulation<'_>,
        earlier: Option<&ContentionBaseline>,
        minutes: Option<u32>,
        workload: &IndexWorkload<'_>,
    ) -> Self {
        let mut tables = std::collections::BTreeSet::new();
        let indexes = current
            .observed()
            .map(|(index, counters)| {
                tables.insert((index.schema.as_str(), index.table.as_str()));
                IndexWaits {
                    schema: index.schema.clone(),
                    table: index.table.clone(),
                    name: index.name.clone(),
                    waits: counters.lock_waits(),
                    wait_ms: counters.lock_wait_ms(),
                    escalations: counters.lock_escalations,
                    delta: earlier.and_then(|before| before.since(current, index)).map(|d| (d.waits, d.wait_ms)),
                }
            })
            .collect();

        let statements = tables
            .into_iter()
            .flat_map(|(schema, table)| {
                let target = workload.target(schema, table);
                workload.statements.iter().filter_map(move |row| {
                    if !row.touches(&target) {
                        return None;
                    }
                    let wait_ms = row.query.observed_wait_ms(culprit_model::waits::WaitClass::Lock);
                    Some(LockedStatement {
                        schema: schema.to_owned(),
                        table: table.to_owned(),
                        id: row.query.id.clone(),
                        wait_ms: wait_ms.filter(|ms| *ms > 0.0)?,
                    })
                })
            })
            .collect();

        Self {
            taken_at: current.taken_at().to_owned(),
            earlier: earlier.map(|before| before.taken_at.clone()),
            minutes,
            indexes,
            statements,
        }
    }
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
struct IndexWaits {
    schema: String,
    table: String,
    name: String,
    waits: f64,
    wait_ms: f64,
    escalations: f64,
    /// Separate admission establishes the same member, reset and monotonic counts for this index.
    delta: Option<(f64, f64)>,
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct LockedStatement {
    schema: String,
    table: String,
    pub id: String,
    wait_ms: f64,
}

pub struct HotRowsDiagnosis(Contributed<ContentionRead>);

impl HotRowsDiagnosis {
    pub fn bind(evidence: Contributed<ContentionRead>) -> Self {
        Self(evidence)
    }
}

impl Diagnosis for HotRowsDiagnosis {
    type Case<'s> = ContendedTable;
    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }
    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let reading = scan.contribution(&self.0)?;
        let rcsi_off = crate::catalog::settings::read_committed_snapshot(&scan.base().fields().settings) == Some(false);
        Ok(contended_tables(reading, rcsi_off).into_iter().map(decision).collect())
    }
    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }
    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(HotRowsDiagnosis);

/// Lock waits a day on one table that make hot-rows High: ten minutes. A minute a day of waits a second or longer each
/// is Medium.
const HOT_ROWS_HIGH_MS_PER_DAY: f64 = 600_000.0;
const HOT_ROWS_MEDIUM_MS_PER_DAY: f64 = 60_000.0;

/// A table whose indexes' row and page locks were waited for ten seconds or more in all: one finding per table, since
/// its indexes' waits are the same rows fought over, whichever index the lock was taken on.
pub struct ContendedTable {
    schema: String,
    table: String,
    /// Its indexes with lock waits, the most waited on first.
    indexes: Vec<String>,
    waits: f64,
    wait_ms: f64,
    escalations: f64,
    /// The waits since an earlier comparable scan: (that scan, hours since, waits, their time).
    measured: Option<(String, f64, f64, f64)>,
    /// The comparison lies inside the selected window.
    in_window: bool,
    /// None new since the earlier scan.
    unchanged: bool,
    /// Its time waiting a day, said only over 20 hours or more of comparison.
    per_day: Option<f64>,
    severity: Severity,
    actionability: Actionability,
    /// The statements that wait for locks on it, the longest waiting first.
    locked: Vec<LockedStatement>,
    /// READ_COMMITTED_SNAPSHOT is known to be off: the fix offers it for readers.
    rcsi_off: bool,
}

fn contended_tables(reading: &ContentionRead, rcsi_off: bool) -> Vec<ContendedTable> {
    let mut by_table = BTreeMap::<(&str, &str), Vec<&IndexWaits>>::new();
    for index in &reading.indexes {
        if index.waits >= 1.0 && index.wait_ms > 0.0 {
            by_table.entry((&index.schema, &index.table)).or_default().push(index);
        }
    }
    let mut cases: Vec<ContendedTable> = by_table
        .into_iter()
        .filter_map(|((schema, table), mut indexes)| {
            let waits: f64 = indexes.iter().map(|index| index.waits).sum();
            let wait_ms: f64 = indexes.iter().map(|index| index.wait_ms).sum();
            (wait_ms >= 10_000.0).then(|| {
                indexes.sort_by(|a, b| b.wait_ms.total_cmp(&a.wait_ms));
                (schema, table, indexes, waits, wait_ms)
            })
        })
        .map(|(schema, table, indexes, waits, wait_ms)| {
            let escalations: f64 = indexes.iter().map(|index| index.escalations).sum();
            let measurement = reading.earlier.as_ref().and_then(|at| {
                let hours = (format::epoch_seconds(&reading.taken_at)? - format::epoch_seconds(at)?) / 3600.0;
                if hours < 0.0 {
                    return None;
                }
                let delta = reading
                    .indexes
                    .iter()
                    .filter(|index| index.schema == schema && index.table == table)
                    .try_fold((0.0, 0.0), |(waits, milliseconds), index| {
                        index.delta.map(|(count, time)| (waits + count, milliseconds + time))
                    })?;
                if delta == (0.0, 0.0) && reading.minutes.is_some_and(|minutes| hours < f64::from(minutes) / 60.0 * 0.8)
                {
                    return None;
                }
                Some((at.clone(), hours, delta.0, delta.1))
            });
            let measured = measurement.as_ref();
            let in_window = measured.is_some_and(|(_, hours, _, _)| {
                reading.minutes.is_none_or(|minutes| *hours <= f64::from(minutes) / 60.0 * 1.25)
            });
            let unchanged = measured.is_some_and(|(_, _, n, ms)| *n == 0.0 && *ms == 0.0);
            let (shown_waits, shown_ms) = measured.map_or((waits, wait_ms), |(_, _, n, ms)| (*n, *ms));
            let avg = per_execution(shown_ms, shown_waits);
            // Counted since the indexes were loaded, with no time for each wait: graded on a rate measured over an
            // hour or more, never on the total.
            let rate =
                measured.filter(|(_, h, _, _)| in_window && *h >= RATE_MIN_HOURS).map(|(_, h, _, ms)| ms * 24.0 / h);
            let amount = measured
                .filter(|_| in_window)
                .map(|(_, h, _, ms)| if *h >= RATE_MIN_HOURS { ms * 24.0 / h } else { *ms });
            let severity = match amount {
                Some(r) if r >= HOT_ROWS_HIGH_MS_PER_DAY => Severity::High,
                Some(r) if r >= HOT_ROWS_MEDIUM_MS_PER_DAY && avg >= 1_000.0 => Severity::Medium,
                _ => Severity::Low,
            };
            let actionability = if unchanged {
                Actionability::History
            } else if !in_window {
                Actionability::Information
            } else {
                Actionability::default()
            };
            let mut locked = reading
                .statements
                .iter()
                .filter(|row| row.schema == schema && row.table == table)
                .cloned()
                .collect::<Vec<_>>();
            locked.sort_by(|a, b| b.wait_ms.total_cmp(&a.wait_ms));
            locked.truncate(3);
            let per_day = rate.filter(|_| measured.is_some_and(|(_, h, _, _)| *h >= PER_DAY_MIN_HOURS));
            ContendedTable {
                schema: schema.to_owned(),
                table: table.to_owned(),
                indexes: indexes.iter().map(|index| index.name.clone()).collect(),
                waits,
                wait_ms,
                escalations,
                measured: measurement,
                in_window,
                unchanged,
                per_day,
                severity,
                actionability,
                locked,
                rcsi_off,
            }
        })
        .collect();
    // Ranked by severity alone (their statements carry no share here), keeping their order within one.
    cases.sort_by(|a, b| {
        culprit_check_kit::severity_score(b.severity).total_cmp(&culprit_check_kit::severity_score(a.severity))
    });
    cases.truncate(5);
    cases
}

fn verdict(case: &ContendedTable) -> Verdict {
    Verdict { actionability: case.actionability, ..kit::verdict(Category::Indexes, case.severity, Confidence::High) }
}

fn metrics(hot: &ContendedTable) -> Vec<culprit_check_kit::MetricEvidence> {
    let (waits, wait_ms, measured, escalations) = (hot.waits, hot.wait_ms, hot.measured.as_ref(), hot.escalations);
    let mut metrics = vec![
        kit::metric(key!("check.hot_rows.metric.historical_waits"), waits, Unit::Count),
        kit::metric(key!("check.hot_rows.metric.historical_time"), wait_ms, Unit::Ms),
        kit::metric(key!("check.hot_rows.metric.historical_average"), per_execution(wait_ms, waits), Unit::Ms),
    ];
    if let Some((_, h, n, ms)) = measured {
        metrics.push(kit::metric(key!("check.hot_rows.metric.waits_since"), *n, Unit::Count));
        metrics.push(kit::metric(key!("check.hot_rows.metric.time_since"), *ms, Unit::Ms));
        metrics.push(kit::metric(key!("check.hot_rows.metric.interval"), h / 24.0, Unit::Days));
    }
    if let Some(r) = hot.per_day {
        metrics.push(kit::metric(key!("check.hot_rows.metric.per_day"), r, Unit::Ms));
    }
    if escalations > 0.0 {
        metrics.push(kit::metric(
            crate::catalog::index_operations::contention::history::events::ESCALATIONS_METRIC,
            escalations,
            Unit::Count,
        ));
    }
    metrics
}

fn decision(case: ContendedTable) -> Decision<ContendedTable> {
    let key = format!("{}.{}", case.schema, case.table);
    let index = format!("{}.{}", key, case.indexes[0]);
    let mut decided = kit::decision(case, &key, SubjectKind::Index, &index);
    decided.facts.cause = Some(FindingCause::RowLockContention);
    decided.facts.table = Some(key);
    // The subject is the highest-wait index even when several contribute to the table total.
    decided.facts.catalog_refs.push(CatalogObjectRef::Index {
        schema: decided.case.schema.clone(),
        table: decided.case.table.clone(),
        index: decided.case.indexes[0].clone(),
    });
    decided.facts.workload_dependency = Some(WorkloadDependency::Independent);
    decided.evidence.verification_basis = VerificationBasis::CounterChange;
    decided.evidence.queries = decided
        .case
        .locked
        .iter()
        .map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None })
        .collect();
    decided.evidence.metrics = metrics(&decided.case);
    decided
}

fn words(hot: &ContendedTable) -> Words {
    let (table, indexes, waits, wait_ms, escalations, measured) =
        (&hot.table, &hot.indexes, hot.waits, hot.wait_ms, hot.escalations, hot.measured.as_ref());
    let mut f = Words { metric_labels: kit::metric_labels(&metrics(hot)), ..Default::default() };
    let shown_ms = measured.map_or(wait_ms, |(_, _, _, ms)| *ms);
    f.title = match measured {
        Some((b, _, _, _)) if hot.unchanged => {
            t!("check.hot_rows.title.unchanged", table = table, since = format::short_when(b))
        }
        Some((b, _, n, ms)) => {
            let since = format::short_when(b);
            if *n == 0.0 {
                t!("check.hot_rows.title.grew", table = table, time = format::duration(*ms), since = since)
            } else if *n == 1.0 {
                t!("check.hot_rows.title.one", table = table, time = format::duration(*ms), since = since)
            } else {
                t!(
                    "check.hot_rows.title.waits",
                    n = *n,
                    waits = format::count(*n),
                    table = table,
                    average = format::duration(per_execution(*ms, *n)),
                    since = since
                )
            }
        }
        None if waits == 1.0 => {
            t!("check.hot_rows.title.one_historical", table = table, time = format::duration(wait_ms))
        }
        None => t!("check.hot_rows.title.historical", table = table, n = waits, waits = format::count(waits)),
    };
    let mut summary = Vec::new();
    if let Some((b, _, n, ms)) = measured {
        summary.push(t!(
            "check.hot_rows.summary.between",
            when = format::short_when(b),
            n = *n,
            waits = format::count(*n),
            time = format::duration(*ms),
            table = table
        ));
        if hot.unchanged {
            summary.push(t!("check.hot_rows.summary.unchanged"));
        }
    }
    let (count, total, average) =
        (format::count(waits), total_wait(wait_ms), format::duration(per_execution(wait_ms, waits)));
    summary.push(match indexes.as_slice() {
        [one] => t!(
            "check.hot_rows.summary.waited_on_index",
            index = one,
            n = waits,
            waits = count,
            table = table,
            total = total,
            average = average
        ),
        _ => t!(
            "check.hot_rows.summary.waited_on_indexes",
            indexes = format::list(indexes),
            n = waits,
            waits = count,
            table = table,
            total = total,
            average = average
        ),
    });
    if escalations > 0.0 {
        summary.push(t!("check.hot_rows.summary.escalated", n = escalations, escalations = format::count(escalations)));
    }
    summary.push(t!("check.hot_rows.summary.causes"));
    if measured.is_some() {
        if !hot.in_window && !hot.unchanged {
            summary.push(t!("check.hot_rows.summary.beyond_window"));
        }
    } else {
        summary.push(t!("check.hot_rows.summary.no_earlier"));
    }
    f.summary = summary.join(" ");
    f.query_notes = hot
        .locked
        .iter()
        .map(|query| Some(t!("check.hot_rows.query_context", time = format::duration(query.wait_ms), table = table)))
        .collect();
    f.impact_label = if hot.unchanged {
        t!("check.hot_rows.impact.unchanged")
    } else {
        t!("check.hot_rows.impact.waiting", time = total_wait(shown_ms))
    };
    f.fix = Some(if !hot.actionability.is_actionable() {
        Fix { summary: t!("check.hot_rows.fix.no_change"), sql: None, cost: None }
    } else if hot.rcsi_off {
        Fix { summary: t!("check.hot_rows.fix.short_transactions_rcsi", table = table), sql: None, cost: None }
    } else {
        Fix { summary: t!("check.hot_rows.fix.short_transactions", table = table), sql: None, cost: None }
    });
    f.verify = vec![t!("check.hot_rows.verify", table = table)];
    f.caveats.push(t!("check.hot_rows.caveat.since_loaded"));
    if measured.is_some_and(|(_, h, _, _)| *h < RATE_MIN_HOURS) {
        f.caveats.push(t!("check.hot_rows.caveat.under_an_hour"));
    }
    f
}

#[cfg(test)]
mod tests;
