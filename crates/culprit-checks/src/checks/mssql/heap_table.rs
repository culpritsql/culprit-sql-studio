//! The `heap-table` check: Heaps grow forwarded records and can't be read in key order; most OLTP tables should be clustered.

use std::sync::LazyLock;

use super::kit;
use culprit_check_kit::{CheckDecl, Decision, Verdict, Words, evidence::Requirement};

use crate::checks::maintenance::*;
use crate::evidence::Requirement as Evidence;
use culprit_core::EngineAccess;
use culprit_model::t;

const ID: &str = "heap-table";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut decl = kit::declaration(
        ID,
        Category::Maintenance,
        &[Capability::TableStats],
        &[Requirement::Observed(|scan| {
            scan.base().fields().tables.iter().any(|table| table.is_heap.is_some() && table.rows.is_some())
        })],
    );
    decl.refine_role = Some(culprit_model::finding::FindingRole::HeapTable);
    decl
});

kit::native_diagnosis!(
    HeapTableCheck, case<'native> = HeapTable<'native>, declaration = DECLARATION,
    decide = |input| heap_tables(input.snapshot, input.access).into_iter().map(decision).collect(),
    verdict = verdict, word = words,
);

pub fn heap_table_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.heap_table.info.title"),
        category: Category::Maintenance,
        engines: vec![culprit_core::engine_ids::MSSQL],
        requires: vec![Capability::TableStats],
        description: t!("check.heap_table.info.description"),
    }
}

check!(
    HeapTableCheck: heap_table_info,
    decide = heap_tables, policy = admitted,
    render = heap_table_finding,
    case<'s> = HeapTable<'s>,
    evidence = &[Evidence::Tables(crate::evidence::TableMeasure::Heap)],
);

/// A large SQL Server table stored as a heap, and what its forwarded reads establish.
pub struct HeapTable<'s> {
    counted: kit::CounterPeriod,
    more_than_a_day: bool,
    table: &'s culprit_core::TableStat,
    rows: f64,
    /// Reads that followed a forwarding pointer to another page, since the counters started.
    forwarded: Option<f64>,
    /// Those reads a day, said as such only over 20 hours of counters; under that, what was counted and since when.
    said_per_day: Option<f64>,
    /// The title is about the forwarded reads (a thousand a day or more): (their count, over these days of counters).
    title_forwarded: Option<(f64, f64)>,
    severity: Severity,
}

/// The heaps worth a finding: 100K rows or more.
fn heap_tables(snapshot: &Snapshot, access: EngineAccess) -> Vec<HeapTable<'_>> {
    if access.id() != culprit_core::engine_ids::MSSQL {
        return Vec::new();
    }
    snapshot
        .tables
        .iter()
        .filter(|t| t.is_heap == Some(true) && t.rows.unwrap_or(0.0) >= 100_000.0)
        .map(|table| {
            let forwarded = table.forwarded_fetches.filter(|f| *f > 0.0);
            let days = counter_days_for_rate(snapshot);
            let forwarded_per_day = forwarded.and_then(|f| counter_rate_per_day(snapshot, f));
            let title_forwarded = match (forwarded_per_day, forwarded, days) {
                (Some(per_day), Some(total), Some(days)) if per_day >= 1000.0 => Some((total, days)),
                _ => None,
            };
            HeapTable {
                counted: kit::CounterPeriod::from_snapshot(snapshot, access),
                more_than_a_day: days.is_some_and(|days| counters_measure_a_day_in(snapshot, days, access.profile())),
                table,
                rows: table.rows.unwrap_or(0.0),
                forwarded,
                said_per_day: forwarded_per_day.filter(|_| days.is_some_and(per_day_is_measured)),
                title_forwarded,
                // What a heap costs here is the extra reads it causes, not its size: an insert-only log heap costs
                // nothing.
                severity: if forwarded_per_day.is_some_and(|d| d >= 100_000.0) {
                    Severity::Medium
                } else {
                    Severity::Low
                },
            }
        })
        .collect()
}

fn verdict(heap: &HeapTable<'_>) -> Verdict {
    kit::verdict(Category::Maintenance, heap.severity, Confidence::Medium)
}

fn metrics(heap: &HeapTable<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    let mut metrics = Vec::new();
    if let Some(per_day) = heap.said_per_day {
        metrics.push(kit::metric(
            culprit_core::key!("check.heap_table.metric.forwarded_per_day"),
            per_day,
            Unit::Count,
        ));
    }
    metrics.push(kit::metric(culprit_core::key!("common.metric.rows"), heap.rows, Unit::Rows));
    if let Some(bytes) = heap.table.total_bytes {
        metrics.push(kit::metric(culprit_core::key!("common.metric.size"), bytes, Unit::Bytes));
    }
    metrics
}

fn decision(case: HeapTable<'_>) -> Decision<HeapTable<'_>> {
    let table = case.table.qualified();
    let mut decided = kit::decision(case, &table, SubjectKind::Table, &table);
    decided.evidence.metrics = metrics(&decided.case);
    decided
}

fn heap_table_finding(_: &Snapshot, case: HeapTable<'_>) -> Finding {
    let words = words(&case);
    let verdict = verdict(&case);
    kit::legacy(&DECLARATION, decision(case), verdict, words)
}

fn words(heap: &HeapTable<'_>) -> Words {
    let t = heap.table;
    let table = t.qualified();
    let mut f = Words { metric_labels: kit::metric_labels(&metrics(heap)), ..Default::default() };
    f.title = match heap.title_forwarded {
        Some((total, days)) => t!(
            "check.heap_table.title.forwarded",
            table = &t.name,
            how_many = heap.counted.how_many(total, days, culprit_core::key!("common.noun.time"), heap.more_than_a_day)
        ),
        None => t!("check.heap_table.title.no_clustered_index", table = &t.name, rows = format::count(heap.rows)),
    };
    let mut summary = vec![t!("check.heap_table.summary.heap", table = &table)];
    if let Some(total) = heap.forwarded {
        let count = format::count(total);
        summary.push(match heap.said_per_day {
            Some(per_day) => t!(
                "check.heap_table.summary.forwarded_per_day",
                count = count,
                since = heap.counted.say(),
                per_day = format::count(per_day)
            ),
            None => {
                t!("check.heap_table.summary.forwarded", count = count, since = heap.counted.say())
            }
        });
    }
    summary.push(if t.has_primary_key {
        t!("check.heap_table.summary.primary_key")
    } else {
        t!("check.heap_table.summary.no_primary_key")
    });
    f.summary = summary.join(" ");
    f.impact_label = t!("check.heap_table.impact", rows = format::count(heap.rows));
    f.fix = Some(Fix {
        summary: t!("check.heap_table.fix"),
        sql: None,
        cost: t.total_bytes.map(|b| t!("check.heap_table.fix_cost", size = format::bytes(b))),
    });
    f.caveats.push(t!("check.heap_table.caveat.staging"));
    f
}
