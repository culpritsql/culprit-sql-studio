//! Index page-latch waits. The public check ID is stable; aggregate counters do not establish a last-page cause.

use std::sync::LazyLock;

use super::kit;
use culprit_check_kit::{CheckDecl, Decision, Verdict, Words, evidence::Requirement};

use crate::IndexContention;
use crate::analysis::checks::signals::*;
use crate::analysis::evidence::Requirement as Evidence;

const MIN_PAGE_LATCH_WAITS: f64 = 1_000.0;
const MIN_PAGE_LATCH_WAIT_MS: f64 = 10_000.0;

const ID: &str = "last-page-insert";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    kit::declaration(
        ID,
        Category::Indexes,
        &[],
        &[
            Requirement::Source(crate::source_id::INDEX_CONTENTION),
            Requirement::Observed(|scan| !scan.base().fields().indexes.is_empty()),
        ],
    )
});

kit::native_diagnosis!(
    LastPageInsertCheck, case<'native> = IndexLatchWaits<'native>, declaration = DECLARATION,
    decide = |input| index_latch_waits(input.snapshot, input.access).into_iter().map(decision).collect(),
    verdict = verdict, word = words,
);

pub fn last_page_insert_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.last_page_insert.info.title"),
        category: Category::Indexes,
        engines: vec![crate::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.last_page_insert.info.description"),
    }
}

check!(
    LastPageInsertCheck: last_page_insert_info,
    decide = index_latch_waits, policy = admitted,
    render = index_latch_finding,
    case<'s> = IndexLatchWaits<'s>,
    evidence = &[Evidence::IndexCatalog, Evidence::Source(crate::source_id::INDEX_CONTENTION)],
);

pub struct IndexLatchWaits<'s> {
    engine_label: &'static str,
    counted_days: Option<f64>,
    index: &'s IndexStat,
    contention: &'s IndexContention,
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

fn index_latch_waits(snapshot: &Snapshot, access: EngineAccess) -> Vec<IndexLatchWaits<'_>> {
    snapshot
        .indexes
        .iter()
        .filter_map(|index| {
            let contention = index.contention.as_ref()?;
            if !(contention.page_latch_waits >= MIN_PAGE_LATCH_WAITS
                && contention.page_latch_wait_ms >= MIN_PAGE_LATCH_WAIT_MS)
            {
                return None;
            }
            // Insert and wait counts have different meanings: one insert can wait many times. Their ratio cannot
            // distinguish last-page inserts from updates or other page access. A paced index can still have waits.
            let explanation = match (contention.sequential_key, contention.leaf_inserts, index.columns.first()) {
                (true, Some(inserts), Some(column)) if inserts > 0.0 => {
                    LatchExplanation::SequentialInsertCandidate { column }
                }
                _ => LatchExplanation::Unresolved,
            };
            let rate = counter_rate_per_day_since(snapshot, contention.page_latch_wait_ms, &contention.reset);
            let history = rate.is_none().then(|| match counter_days_since(snapshot, &contention.reset) {
                Some(_) => CounterAge::Short,
                None => CounterAge::Unknown,
            });
            Some(IndexLatchWaits {
                engine_label: engine_name(snapshot, access),
                counted_days: counter_days_since(snapshot, &contention.reset),
                index,
                contention,
                explanation,
                severity: since_start_severity(rate, 600_000.0, 60_000.0),
                history,
            })
        })
        .collect()
}

fn verdict(case: &IndexLatchWaits<'_>) -> Verdict {
    Verdict {
        actionability: if case.history.is_some() { crate::Actionability::Information } else { Default::default() },
        ..kit::verdict(Category::Indexes, case.severity, Confidence::Medium)
    }
}

fn metrics(latch: &IndexLatchWaits<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    let contention = latch.contention;
    let mut metrics = vec![
        kit::metric(key!("check.last_page_insert.metric.waits"), contention.page_latch_waits, Unit::Count),
        kit::metric(key!("check.last_page_insert.metric.time"), contention.page_latch_wait_ms, Unit::Ms),
    ];
    if let Some(inserts) = contention.leaf_inserts {
        metrics.push(kit::metric(key!("check.last_page_insert.metric.inserts"), inserts, Unit::Count));
    }
    metrics
}

fn decision(case: IndexLatchWaits<'_>) -> Decision<IndexLatchWaits<'_>> {
    let subject = format!("{}.{}", index_label(case.index), case.index.name);
    let mut decided = kit::decision(case, &subject, SubjectKind::Index, &subject);
    decided.facts.cause = Some(crate::FindingCause::IndexPageLatchContention);
    decided.evidence.metrics = metrics(&decided.case);
    decided
}

fn index_latch_finding(_: &Snapshot, case: IndexLatchWaits<'_>) -> Finding {
    let words = words(&case);
    let verdict = verdict(&case);
    kit::legacy(&DECLARATION, decision(case), verdict, words)
}

fn words(latch: &IndexLatchWaits<'_>) -> Words {
    let (index, contention) = (latch.index, latch.contention);
    let mut finding = Words { metric_labels: kit::metric_labels(&metrics(latch)), ..Default::default() };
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
            since = crate::span_words(latch.counted_days.unwrap_or(0.0) * 24.0)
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
