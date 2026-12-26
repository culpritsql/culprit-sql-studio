//! The cost of SQL Server heap tables from their observed forwarded reads.

use crate::MssqlCheck;
use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan, Verdict, Wording,
    Words,
    counter_period::CounterWindow,
    evidence::{
        RateBasis,
        requirements::{Requirement, TableMeasure},
    },
};
use culprit_model::catalog::TableStat;
use culprit_model::finding::{Category, Confidence, FindingFacts, FindingRole, Subject, SubjectKind};
use culprit_model::{Capability, Fix, MetricKey, Result, SectionProvenance, Severity, Unit, format, key, t};

const MIN_HEAP_ROWS: f64 = 100_000.0;
const TITLE_FORWARDED_PER_DAY: f64 = 1_000.0;
const MEDIUM_FORWARDED_PER_DAY: f64 = 100_000.0;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        MssqlCheck::HeapTable,
        Category::Maintenance,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Tables(TableMeasure::Heap)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.heap_table.info.title"),
            description: culprit_model::t!("check.heap_table.info.description"),
        },
    );
    declaration.applicability = Applicability::Engines(crate::APPLICABLE_ENGINES);
    declaration.capabilities = &[Capability::TableStats];
    declaration.refine_role = Some(FindingRole::HeapTable);
    declaration
});

pub struct HeapTableDiagnosis {
    origin: SectionProvenance,
}

impl HeapTableDiagnosis {
    pub fn bind(origin: SectionProvenance) -> Self {
        Self { origin }
    }
}

impl Diagnosis for HeapTableDiagnosis {
    type Case<'s> = HeapTable<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        scan.require_origin(&self.origin)?;
        let fields = scan.base().fields();
        let heaps = heap_tables(&fields.tables, CounterWindow::on_scan(scan), fields.taken_at.as_str());
        Ok(heaps.into_iter().map(decision).collect())
    }

    fn verdict(&self, case: &HeapTable<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &HeapTable<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(HeapTableDiagnosis);

/// A large SQL Server table stored as a heap, and what its forwarded reads establish.
pub struct HeapTable<'s> {
    window: CounterWindow,
    table: &'s TableStat,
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
fn heap_tables<'s>(tables: &'s [TableStat], window: CounterWindow, taken_at: &str) -> Vec<HeapTable<'s>> {
    tables
        .iter()
        .filter_map(|table| {
            let window = window.of_table(Some(table), taken_at);
            let rows = table.rows.filter(|rows| *rows >= MIN_HEAP_ROWS)?;
            if table.is_heap != Some(true) {
                return None;
            }
            let forwarded = table.forwarded_fetches.filter(|count| *count > 0.0);
            let per_day = forwarded.zip(window.days).map(|(forwarded, days)| forwarded / days);
            let title_forwarded = match (per_day, forwarded, window.days) {
                (Some(per_day), Some(total), Some(days)) if per_day >= TITLE_FORWARDED_PER_DAY => Some((total, days)),
                _ => None,
            };
            Some(HeapTable {
                window,
                table,
                rows,
                forwarded,
                said_per_day: per_day.filter(|_| window.say_per_day),
                title_forwarded,
                severity: if per_day.is_some_and(|rate| rate >= MEDIUM_FORWARDED_PER_DAY) {
                    Severity::Medium
                } else {
                    Severity::Low
                },
            })
        })
        .collect()
}

fn verdict(heap: &HeapTable<'_>) -> Verdict {
    Verdict {
        category: Category::Maintenance,
        severity: heap.severity,
        confidence: Confidence::Medium,
        actionability: Default::default(),
    }
}

fn metrics(heap: &HeapTable<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    let mut metrics = Vec::new();
    if let Some(per_day) = heap.said_per_day {
        metrics.push(metric(key!("check.heap_table.metric.forwarded_per_day"), per_day, Unit::Count));
    }
    metrics.push(metric(key!("common.metric.rows"), heap.rows, Unit::Rows));
    if let Some(bytes) = heap.table.total_bytes {
        metrics.push(metric(key!("common.metric.size"), bytes, Unit::Bytes));
    }
    metrics
}

fn decision(case: HeapTable<'_>) -> Decision<HeapTable<'_>> {
    let table = case.table.qualified();
    let metrics = metrics(&case);
    Decision {
        subject_key: table.clone(),
        subject: Subject { kind: SubjectKind::Table, name: table },
        evidence: Evidence { metrics, ..Default::default() },
        facts: FindingFacts { catalog_refs: vec![case.table.into()], ..Default::default() },
        tense: Default::default(),
        rate_basis: RateBasis::ObservedTotal,
        case,
    }
}

fn metric(key: &str, value: f64, unit: Unit) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("declared check metric")),
        value: MetricValue::Number { value, unit },
    }
}

fn words(heap: &HeapTable<'_>) -> Words {
    let t = heap.table;
    let table = t.qualified();
    let mut f = Words {
        metric_labels: metrics(heap)
            .into_iter()
            .map(|metric| culprit_model::i18n::t(metric.key.as_ref().expect("declared check metric").as_str(), &[]))
            .collect(),
        ..Default::default()
    };
    f.title = match heap.title_forwarded {
        Some((total, days)) => t!(
            "check.heap_table.title.forwarded",
            table = &t.name,
            how_many = heap.window.how_many(total, days, key!("common.noun.time"))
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
                since = heap.window.period.say(),
                per_day = format::count(per_day)
            ),
            None => {
                t!("check.heap_table.summary.forwarded", count = count, since = heap.window.period.say())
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
