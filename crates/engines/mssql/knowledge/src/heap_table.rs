//! The cost of SQL Server heap tables from their observed forwarded reads.

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan, Verdict,
    Wording, Words,
    counter_period::CounterPeriod,
    evidence::{HOURS_PER_DAY, RateBasis, Requirement},
};
use culprit_model::catalog::TableStat;
use culprit_model::finding::{Category, Confidence, FindingRole, Subject, SubjectKind};
use culprit_model::{
    Capability, CheckId, EngineId, EngineOwners, Fix, MetricKey, Result, Severity, Unit, format, key, t,
};

static APPLICABLE_ENGINES: &[EngineId] = &[culprit_mssql_portable::ID];
const MIN_HEAP_ROWS: f64 = 100_000.0;
const TITLE_FORWARDED_PER_DAY: f64 = 1_000.0;
const MEDIUM_FORWARDED_PER_DAY: f64 = 100_000.0;

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct HeapCounterWindow {
    pub counted: CounterPeriod,
    pub rate_days: Option<f64>,
    pub describe_rate: bool,
}

pub struct HeapTableDiagnosis {
    counter_window: Contributed<HeapCounterWindow>,
    declaration: CheckDecl,
}

impl HeapTableDiagnosis {
    pub fn bind(id: CheckId, counter_window: Contributed<HeapCounterWindow>) -> Self {
        let mut declaration = CheckDecl::new(id, Category::Maintenance);
        declaration.applicability = Applicability::Engines(APPLICABLE_ENGINES);
        declaration.capabilities = &[Capability::TableStats];
        declaration.requires = &[Requirement::Observed(|scan| {
            scan.base().fields().tables.iter().any(|table| table.is_heap.is_some() && table.rows.is_some())
        })];
        declaration.refine_role = Some(FindingRole::HeapTable);
        Self { counter_window, declaration }
    }
}

impl Diagnosis for HeapTableDiagnosis {
    type Case<'s> = HeapTable<'s>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let counter_window = *scan.contribution(&self.counter_window)?;
        Ok(heap_tables(&scan.base().fields().tables, counter_window).into_iter().map(decision).collect())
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
    counted: CounterPeriod,
    more_than_a_day: bool,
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
fn heap_tables(tables: &[TableStat], period: HeapCounterWindow) -> Vec<HeapTable<'_>> {
    tables
        .iter()
        .filter_map(|table| {
            let rows = table.rows.filter(|rows| *rows >= MIN_HEAP_ROWS)?;
            if table.is_heap != Some(true) {
                return None;
            }
            let forwarded = table.forwarded_fetches.filter(|count| *count > 0.0);
            let per_day = forwarded.zip(period.rate_days).map(|(forwarded, days)| forwarded / days);
            let title_forwarded = match (per_day, forwarded, period.rate_days) {
                (Some(per_day), Some(total), Some(days)) if per_day >= TITLE_FORWARDED_PER_DAY => Some((total, days)),
                _ => None,
            };
            Some(HeapTable {
                counted: period.counted,
                more_than_a_day: period.describe_rate,
                table,
                rows,
                forwarded,
                said_per_day: per_day.filter(|_| {
                    period
                        .rate_days
                        .is_some_and(|days| RateBasis::CounterHours(days * HOURS_PER_DAY).per_day_is_measured())
                }),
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
        facts: Default::default(),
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
            how_many = heap.counted.how_many(total, days, key!("common.noun.time"), heap.more_than_a_day)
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
