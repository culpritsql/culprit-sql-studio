//! The `hot-rows` check: Indexes where sessions waited a long time for row and page locks, and where locks escalated to the whole table (sys.dm_db_index_operational_stats). MySQL, MariaDB and PostgreSQL keep no lock waits per table; see lock-time and Live.

use std::sync::LazyLock;

use super::kit;
use culprit_check_kit::{CheckDecl, Decision, Verdict, Words, evidence::Requirement};

use crate::analysis::checks::signals::*;
use crate::analysis::evidence::Requirement as Evidence;
use crate::signals::ContentionBaseline;
use culprit_model::finding::Actionability;

const ID: &str = "hot-rows";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    kit::declaration(ID, Category::Indexes, &[], &[Requirement::Source(crate::source_id::INDEX_CONTENTION)])
});

kit::native_diagnosis!(
    HotRowsCheck, case<'native> = ContendedTable<'native>, declaration = DECLARATION,
    decide = |input| contended_tables(input.snapshot, input.access, input.plans).into_iter().map(decision).collect(),
    verdict = verdict, word = words,
);

pub fn hot_rows_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.hot_rows.info.title"),
        category: Category::Indexes,
        engines: vec![crate::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.hot_rows.info.description"),
    }
}

check!(
    HotRowsCheck: hot_rows_info,
    decide = contended_tables, policy = plans,
    render = hot_rows_finding,
    case<'s> = ContendedTable<'s>,
    evidence = &[Evidence::Source(crate::source_id::INDEX_CONTENTION)],
);

/// Lock waits a day on one table that make hot-rows High: ten minutes. A minute a day of waits a second or longer each
/// is Medium.
pub(super) const HOT_ROWS_HIGH_MS_PER_DAY: f64 = 600_000.0;
const HOT_ROWS_MEDIUM_MS_PER_DAY: f64 = 60_000.0;

/// A table whose indexes' row and page locks were waited for ten seconds or more in all: one finding per table, since
/// its indexes' waits are the same rows fought over, whichever index the lock was taken on.
pub struct ContendedTable<'s> {
    schema: String,
    table: String,
    /// Its indexes with lock waits, the most waited on first.
    indexes: Vec<&'s IndexStat>,
    waits: f64,
    wait_ms: f64,
    escalations: f64,
    /// The waits since an earlier comparable scan: (that scan, hours since, waits, their time).
    measured: Option<(&'s ContentionBaseline, f64, f64, f64)>,
    /// The comparison lies inside the selected window.
    in_window: bool,
    /// None new since the earlier scan.
    unchanged: bool,
    /// Its time waiting a day, said only over 20 hours or more of comparison.
    per_day: Option<f64>,
    severity: Severity,
    actionability: Actionability,
    /// The statements that wait for locks on it, the longest waiting first.
    locked: Vec<&'s QueryStat>,
    /// READ_COMMITTED_SNAPSHOT is known to be off: the fix offers it for readers.
    rcsi_off: bool,
}

fn contended_tables<'s>(
    snapshot: &'s Snapshot,
    access: EngineAccess,
    plans: crate::CheckPlans<'_>,
) -> Vec<ContendedTable<'s>> {
    let rcsi = snapshot.setting("is_read_committed_snapshot_on").map(|s| crate::analysis::config::is_on(&s.value));
    let mut by_table: BTreeMap<(String, String), Vec<(&IndexStat, &crate::IndexContention)>> = BTreeMap::new();
    for i in &snapshot.indexes {
        if let Some(c) = i.contention.as_ref().filter(|c| c.lock_waits() >= 1.0 && c.lock_wait_ms() > 0.0) {
            by_table.entry((i.schema.clone(), i.table.clone())).or_default().push((i, c));
        }
    }
    let mut cases: Vec<ContendedTable<'_>> = by_table
        .into_iter()
        .filter_map(|((schema, table), mut indexes)| {
            let waits: f64 = indexes.iter().map(|(_, c)| c.lock_waits()).sum();
            let wait_ms: f64 = indexes.iter().map(|(_, c)| c.lock_wait_ms()).sum();
            (wait_ms >= 10_000.0).then(|| {
                indexes.sort_by(|a, b| b.1.lock_wait_ms().total_cmp(&a.1.lock_wait_ms()));
                (schema, table, indexes, waits, wait_ms)
            })
        })
        .map(|(schema, table, indexes, waits, wait_ms)| {
            let escalations: f64 = indexes.iter().map(|(_, c)| c.lock_escalations).sum();
            let measured = snapshot.contention_before.as_ref().and_then(|b| {
                let hours = days_between(&b.taken_at, &snapshot.taken_at)? * 24.0;
                if hours < 0.0 {
                    return None;
                }
                let delta = snapshot
                    .indexes_on(&schema, &table)
                    .filter(|i| i.contention.is_some())
                    .try_fold((0.0, 0.0), |(n, ms), i| b.since(i).map(|d| (n + d.waits, ms + d.wait_ms)))?;
                if delta == (0.0, 0.0)
                    && let Some(minutes) = snapshot.options.as_ref().map(|o| o.window_in_minutes())
                    && hours < f64::from(minutes) / 60.0 * 0.8
                {
                    return None;
                }
                Some((b, hours, delta.0, delta.1))
            });
            let in_window = measured.is_some_and(|(_, hours, _, _)| {
                snapshot.options.as_ref().is_none_or(|o| hours <= f64::from(o.window_in_minutes()) / 60.0 * 1.25)
            });
            let unchanged = measured.is_some_and(|(_, _, n, ms)| n == 0.0 && ms == 0.0);
            let (shown_waits, shown_ms) = measured.map_or((waits, wait_ms), |(_, _, n, ms)| (n, ms));
            let avg = per_run(shown_ms, shown_waits);
            // Counted since the indexes were loaded, with no time for each wait: graded on a rate measured over an
            // hour or more, never on the total.
            let rate = measured
                .filter(|(_, h, _, _)| in_window && *h >= crate::RATE_MIN_HOURS)
                .map(|(_, h, _, ms)| ms * 24.0 / h);
            let amount = measured
                .filter(|_| in_window)
                .map(|(_, h, _, ms)| if h >= crate::RATE_MIN_HOURS { ms * 24.0 / h } else { ms });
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
            let mut locked: Vec<&QueryStat> =
                check_queries_touching(snapshot, &schema, &table, access.grammar(), Some(plans))
                    .map(|(q, _)| q)
                    .filter(|q| lock_ms(q) > 0.0)
                    .collect();
            locked.sort_by(|a, b| lock_ms(b).total_cmp(&lock_ms(a)));
            locked.truncate(3);
            ContendedTable {
                schema,
                table,
                indexes: indexes.iter().map(|(i, _)| *i).collect(),
                waits,
                wait_ms,
                escalations,
                measured,
                in_window,
                unchanged,
                per_day: rate.filter(|_| measured.is_some_and(|(_, h, _, _)| h >= crate::PER_DAY_MIN_HOURS)),
                severity,
                actionability,
                locked,
                rcsi_off: rcsi == Some(false),
            }
        })
        .collect();
    // Ranked by severity alone (their statements carry no share here), keeping their order within one.
    cases.sort_by(|a, b| base_score(b.severity).total_cmp(&base_score(a.severity)));
    cases.truncate(5);
    cases
}

fn verdict(case: &ContendedTable<'_>) -> Verdict {
    Verdict { actionability: case.actionability, ..kit::verdict(Category::Indexes, case.severity, Confidence::High) }
}

fn metrics(hot: &ContendedTable<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    let (waits, wait_ms, measured, escalations) = (hot.waits, hot.wait_ms, hot.measured, hot.escalations);
    let mut metrics = vec![
        kit::metric(crate::key!("check.hot_rows.metric.historical_waits"), waits, Unit::Count),
        kit::metric(crate::key!("check.hot_rows.metric.historical_time"), wait_ms, Unit::Ms),
        kit::metric(crate::key!("check.hot_rows.metric.historical_average"), per_run(wait_ms, waits), Unit::Ms),
    ];
    if let Some((_, h, n, ms)) = measured {
        metrics.push(kit::metric(crate::key!("check.hot_rows.metric.waits_since"), n, Unit::Count));
        metrics.push(kit::metric(crate::key!("check.hot_rows.metric.time_since"), ms, Unit::Ms));
        metrics.push(kit::metric(crate::key!("check.hot_rows.metric.interval"), h / 24.0, Unit::Days));
    }
    if let Some(r) = hot.per_day {
        metrics.push(kit::metric(crate::key!("check.hot_rows.metric.per_day"), r, Unit::Ms));
    }
    if escalations > 0.0 {
        metrics.push(kit::metric(crate::analysis::checks::signals::ESCALATIONS_METRIC, escalations, Unit::Count));
    }
    metrics
}

fn decision(case: ContendedTable<'_>) -> Decision<ContendedTable<'_>> {
    let key = format!("{}.{}", case.schema, case.table);
    let top = case.indexes[0];
    let index = format!("{}.{}", index_label(top), top.name);
    let mut decided = kit::decision(case, &key, SubjectKind::Index, index);
    decided.facts.cause = Some(crate::FindingCause::RowLockContention);
    decided.facts.table = Some(key);
    decided.facts.workload_dependency = Some(crate::WorkloadDependency::Independent);
    decided.evidence.verification_basis = crate::VerificationBasis::CounterChange;
    decided.evidence.queries = query_refs(&decided.case.locked);
    decided.evidence.metrics = metrics(&decided.case);
    decided
}

fn hot_rows_finding(_: &Snapshot, case: ContendedTable<'_>) -> Finding {
    let words = words(&case);
    let verdict = verdict(&case);
    kit::legacy(&DECLARATION, decision(case), verdict, words)
}

fn words(hot: &ContendedTable<'_>) -> Words {
    let (table, indexes, waits, wait_ms, escalations, measured) =
        (&hot.table, &hot.indexes, hot.waits, hot.wait_ms, hot.escalations, hot.measured);
    let mut f = Words { metric_labels: kit::metric_labels(&metrics(hot)), ..Default::default() };
    let shown_ms = measured.map_or(wait_ms, |(_, _, _, ms)| ms);
    f.title = match measured {
        Some((b, _, _, _)) if hot.unchanged => {
            t!(
                "check.hot_rows.title.unchanged",
                table = table,
                since = crate::analysis::queries::short_when(&b.taken_at)
            )
        }
        Some((b, _, n, ms)) => {
            let since = crate::analysis::queries::short_when(&b.taken_at);
            if n == 0.0 {
                t!("check.hot_rows.title.grew", table = table, time = format::duration(ms), since = since)
            } else if n == 1.0 {
                t!("check.hot_rows.title.one", table = table, time = format::duration(ms), since = since)
            } else {
                t!(
                    "check.hot_rows.title.waits",
                    n = n,
                    waits = format::count(n),
                    table = table,
                    average = format::duration(per_run(ms, n)),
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
            when = crate::analysis::queries::short_when(&b.taken_at),
            n = n,
            waits = format::count(n),
            time = format::duration(ms),
            table = table
        ));
        if hot.unchanged {
            summary.push(t!("check.hot_rows.summary.unchanged"));
        }
    }
    let (count, total, average) =
        (format::count(waits), total_wait(wait_ms), format::duration(per_run(wait_ms, waits)));
    summary.push(match indexes.as_slice() {
        [one] => t!(
            "check.hot_rows.summary.waited_on_index",
            index = &one.name,
            n = waits,
            waits = count,
            table = table,
            total = total,
            average = average
        ),
        _ => t!(
            "check.hot_rows.summary.waited_on_indexes",
            indexes = format::list(&indexes.iter().map(|i| i.name.clone()).collect::<Vec<_>>()),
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
        .map(|query| Some(t!("check.hot_rows.query_context", time = format::duration(lock_ms(query)), table = table)))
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
    if measured.is_some_and(|(_, h, _, _)| h < crate::RATE_MIN_HOURS) {
        f.caveats.push(t!("check.hot_rows.caveat.under_an_hour"));
    }
    f
}

#[cfg(test)]
#[test]
fn refused_plan_table_links_match_missing_plan() {
    let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::MSSQL);
    snapshot.indexes.iter_mut().for_each(|i| i.contention = None);
    let index = &mut snapshot.indexes[0];
    index.contention =
        Some(crate::IndexContention { row_lock_waits: 3.0, row_lock_wait_ms: 20_000.0, ..Default::default() });
    let qualified = format!("{}.{}", index.schema, index.table);
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    let mut query = queries.iter().find(|q| q.plan.is_some()).unwrap().clone();
    query.text = format!("SELECT * FROM {qualified}");
    query.waits = vec![crate::WaitStat {
        mechanism: None,
        category: "Lock".into(),
        wait_ms: Some(10_000.0),
        tasks: Some(1.0),
        wait_type: None,
    }];
    let plan = query.plan.as_mut().unwrap();
    *plan = crate::analysis::plan_fixture::for_owner(plan, culprit_core::engine_ids::POSTGRES);
    crate::analysis::plan_fixture::edit(plan, |plan| {
        plan.root.object = Some("shop.unrelated".into());
        plan.root.children.clear();
    });
    let id = query.id.clone();
    *queries = vec![query];
    let findings = crate::analysis::assert_refused_plan_is_absent(&mut snapshot, &HotRowsCheck, 0);
    assert_eq!(findings[0].queries[0].id, id);
}
