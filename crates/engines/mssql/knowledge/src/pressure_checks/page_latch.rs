//! Interpret recorded index page-latch waits without assigning them to a particular page.

use crate::MssqlCheck;
use std::sync::LazyLock;

use std::collections::BTreeMap;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, Scan, Tense, Verdict, Wording, Words,
    evidence::{MEDIUM_MS_A_DAY, requirements::Requirement, severity_for_amount},
    workload_finding::number,
};
use culprit_model::catalog::IndexStat;
use culprit_model::finding::{Actionability, Category, Confidence, FindingCause, FindingFacts, Subject, SubjectKind};
use culprit_model::{EngineOwners, EngineRefusal, Fix, Result, Severity, Unit, format, key, t};

const MIN_PAGE_LATCH_WAITS: f64 = 1_000.0;
const MIN_PAGE_LATCH_WAIT_MS: f64 = 10_000.0;

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PageLatchReading {
    pub page_latch_waits: f64,
    pub page_latch_wait_ms: f64,
    pub leaf_inserts: Option<f64>,
    pub sequential_key: bool,
    pub optimize_for_sequential_key: Option<bool>,
    pub counted_days: Option<f64>,
    pub daily_wait_ms: Option<f64>,
}

impl PageLatchReading {
    pub fn from_contention(
        contention: &crate::catalog::index_operations::contention::IndexContention,
        taken_at: &str,
    ) -> Self {
        Self {
            page_latch_waits: contention.page_latch_waits,
            page_latch_wait_ms: contention.page_latch_wait_ms,
            leaf_inserts: contention.leaf_inserts,
            sequential_key: contention.sequential_key,
            optimize_for_sequential_key: contention.optimize_for_sequential_key,
            counted_days: culprit_check_kit::settings::counter_days_since(&contention.reset, taken_at),
            daily_wait_ms: culprit_check_kit::settings::counter_rate_per_day_since(
                contention.page_latch_wait_ms,
                &contention.reset,
                taken_at,
            ),
        }
    }
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        MssqlCheck::LastPageInsert,
        Category::Indexes,
        crate::who::PAGE,
        &[Requirement::IndexCatalog, Requirement::Source(crate::read_sources::catalog::INDEX_CONTENTION.id)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.last_page_insert.info.title"),
            description: culprit_model::t!("check.last_page_insert.info.description"),
        },
    );
    declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
    declaration
});

pub struct PageLatchDiagnosis {
    readings: Contributed<BTreeMap<usize, PageLatchReading>>,
}

impl PageLatchDiagnosis {
    pub fn bind(readings: Contributed<BTreeMap<usize, PageLatchReading>>) -> Self {
        Self { readings }
    }
}

impl Diagnosis for PageLatchDiagnosis {
    type Case<'s> = IndexLatchWaits<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let readings = scan.contribution(&self.readings)?;
        let indexes = &scan.base().fields().indexes;
        let profile = scan.engine().spec();
        let engine_label = profile.product(&scan.server().product).map_or_else(|| profile.label(), |p| p.label);
        let mut decisions = Vec::new();
        for (position, contention) in readings {
            let index = indexes.get(*position).ok_or(EngineRefusal::InvalidSource)?;
            if !(contention.page_latch_waits >= MIN_PAGE_LATCH_WAITS
                && contention.page_latch_wait_ms >= MIN_PAGE_LATCH_WAIT_MS)
            {
                continue;
            }
            if contention.daily_wait_ms.is_some_and(|a_day| a_day < MEDIUM_MS_A_DAY) {
                continue;
            }
            // One insert can wait many times. The ratio cannot identify the page or operation behind the waits.
            let explanation = match (contention.sequential_key, contention.leaf_inserts, index.columns.first()) {
                (true, Some(inserts), Some(column)) if inserts > 0.0 => {
                    LatchExplanation::SequentialInsertCandidate { column }
                }
                _ => LatchExplanation::Unresolved,
            };
            let history = contention.daily_wait_ms.is_none().then_some(if contention.counted_days.is_some() {
                CounterAge::Short
            } else {
                CounterAge::Unknown
            });
            let severity = contention.daily_wait_ms.map_or(Severity::Low, severity_for_amount);
            decisions.push(decision(IndexLatchWaits {
                engine_label,
                counted_days: contention.counted_days,
                index,
                contention: *contention,
                explanation,
                severity,
                history,
            }));
        }
        Ok(decisions)
    }

    fn verdict(&self, case: &IndexLatchWaits<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &IndexLatchWaits<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(PageLatchDiagnosis);

pub struct IndexLatchWaits<'s> {
    engine_label: &'static str,
    counted_days: Option<f64>,
    index: &'s IndexStat,
    contention: PageLatchReading,
    explanation: LatchExplanation<'s>,
    severity: Severity,
    history: Option<CounterAge>,
}

/// This is a hypothesis about the access pattern, never a claim about a page or its holder.
enum LatchExplanation<'s> {
    SequentialInsertCandidate { column: &'s str },
    Unresolved,
}

#[derive(Clone, Copy)]
pub enum CounterAge {
    Short,
    Unknown,
}

fn verdict(case: &IndexLatchWaits<'_>) -> Verdict {
    Verdict {
        actionability: if case.history.is_some() { Actionability::Information } else { Default::default() },
        severity: case.severity,
        confidence: Confidence::Medium,
        category: Category::Indexes,
    }
}

fn metrics(latch: &IndexLatchWaits<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    let contention = latch.contention;
    let mut metrics = vec![
        number(key!("check.last_page_insert.metric.waits"), contention.page_latch_waits, Unit::Count),
        number(key!("check.last_page_insert.metric.time"), contention.page_latch_wait_ms, Unit::Ms),
    ];
    if let Some(inserts) = contention.leaf_inserts {
        metrics.push(number(key!("check.last_page_insert.metric.inserts"), inserts, Unit::Count));
    }
    metrics
}

fn decision(case: IndexLatchWaits<'_>) -> Decision<IndexLatchWaits<'_>> {
    let name = format!("{}.{}.{}", case.index.schema, case.index.table, case.index.name);
    Decision {
        subject_key: name.clone(),
        subject: Subject { kind: SubjectKind::Index, name },
        evidence: Evidence { metrics: metrics(&case), ..Evidence::default() },
        facts: FindingFacts {
            cause: Some(FindingCause::IndexPageLatchContention),
            catalog_refs: vec![case.index.into()],
            ..FindingFacts::default()
        },
        tense: Tense::Current,
        rate_basis: Default::default(),
        case,
    }
}

fn words(latch: &IndexLatchWaits<'_>) -> Words {
    let (index, contention) = (latch.index, latch.contention);
    let mut finding = Words {
        metric_labels: metrics(latch)
            .iter()
            .filter_map(|metric| metric.key.as_ref())
            .map(|key| culprit_model::i18n::t(key.as_str(), &[]))
            .collect(),
        ..Default::default()
    };
    finding.title = t!("check.last_page_insert.title", index = &index.name);
    finding.summary = t!(
        "check.last_page_insert.summary",
        index = &index.name,
        waits = format::count(contention.page_latch_waits),
        time = format::duration(contention.page_latch_wait_ms)
    );
    let pacing_candidate = match latch.explanation {
        LatchExplanation::SequentialInsertCandidate { column } => {
            finding.caveats.push(t!("check.last_page_insert.caveat.insert_candidate", column = column));
            contention.optimize_for_sequential_key == Some(false)
        }
        LatchExplanation::Unresolved => false,
    };
    if contention.optimize_for_sequential_key == Some(true) {
        finding.caveats.push(t!("check.last_page_insert.caveat.already_paced"));
    }
    match latch.history {
        Some(CounterAge::Short) => finding.caveats.push(t!(
            "check.last_page_insert.caveat.short",
            engine = latch.engine_label,
            since = culprit_model::span::span_words(latch.counted_days.unwrap_or(0.0) * 24.0)
        )),
        Some(CounterAge::Unknown) => {
            finding.caveats.push(t!("check.last_page_insert.caveat.unknown", engine = latch.engine_label))
        }
        None => {}
    }
    finding.impact_label = t!("check.last_page_insert.impact", time = format::duration(contention.page_latch_wait_ms));
    finding.fix = Some(Fix {
        summary: if pacing_candidate {
            t!("check.last_page_insert.fix.pace_candidate")
        } else {
            t!("check.last_page_insert.fix.inspect")
        },
        // A candidate cause cannot authorize a setting or key change.
        sql: None,
        cost: None,
    });
    finding.verify = vec![t!("check.last_page_insert.verify.page"), t!("check.last_page_insert.verify.compare")];
    finding
}
