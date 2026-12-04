//! Recorded temporary resource work is useful query context. It does not prove spill duration or memory exhaustion.
use super::*;
use crate::{
    evidence::{QueryMeasure, Requirement as Evidence},
    views::temporary_work::{self, TemporaryWorkEvidence},
};
use culprit_check_kit::{Verdict, Words};
use culprit_core::{Actionability, TemporaryWorkExplanation, t};
use culprit_model::workload::{StatementTemporaryWork, Workload};

// Context selection only: this does not assign any part of the query's time to temporary work.
const MIN_QUERY_CONTEXT_SHARE: f64 = 0.01;

pub fn temp_spill_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: "temp-spill".into(),
        title: t!("check.temp_spill.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|_| true),
        requires: vec![],
        description: t!("check.temp_spill.info.description"),
    }
}

check!(
    TempSpillCheck: temp_spill_info, select = roster,
    decide = temporary_work_in, policy = admitted,
    render = render,
    case<'s> = TemporaryWork<'s>,
    evidence = &[Evidence::Query(QueryMeasure::TemporaryWork)],
);

pub struct TemporaryWork<'a> {
    comparison: Option<super::work_comparison::WorkComparison<'a>>,
    query: &'a QueryStat,
    evidence: TemporaryWorkEvidence<'a>,
    totals: Option<&'a Workload>,
    stopped: bool,
}

fn temporary_work_in(snapshot: &Snapshot, engine: culprit_core::EngineAccess) -> Vec<TemporaryWork<'_>> {
    app_queries_in(snapshot, engine)
        .filter_map(|query| {
            let work = query.temporary_work.as_ref()?;
            if !relevant_work(work) || query_impact(snapshot, &[query])?.share < MIN_QUERY_CONTEXT_SHARE {
                return None;
            }
            Some(TemporaryWork {
                comparison: super::work_comparison::WorkComparison::written_blocks(query),
                query,
                evidence: temporary_work::evidence(work)?,
                totals: snapshot
                    .workload
                    .as_ref()
                    .filter(|workload| workload.scans_of(query).is_some_and(|span| !span.is_recent(query))),
                stopped: crate::all_stopped(snapshot, &[query]),
            })
        })
        .collect()
}

fn relevant_work(work: &StatementTemporaryWork) -> bool {
    match work {
        StatementTemporaryWork::TableCreation { disk_tables, sort_merge_passes, .. } => {
            [disk_tables, sort_merge_passes]
                .into_iter()
                .flatten()
                .any(|value| value.parse::<u64>().is_ok_and(|value| value > 0))
        }
        _ => work.has_observed_work(),
    }
}

fn verdict(case: &TemporaryWork<'_>) -> Verdict {
    Verdict {
        severity: Severity::Low,
        confidence: Confidence::High,
        actionability: if case.stopped { Actionability::History } else { Actionability::Information },
        category: Category::Queries,
    }
}

fn words(
    query: &QueryStat,
    comparison: Option<&super::work_comparison::WorkComparison<'_>>,
    totals: Option<&Workload>,
    observed: &TemporaryWorkExplanation,
) -> Words {
    let title = t!("check.temporary_work.title", query = capitalize(&query_handle(query)), work = &observed.title);
    let mut summary = observed.summary.clone();
    if let Some(comparison) = comparison {
        summary.push(' ');
        summary.push_str(&comparison.describe(&t!("check.work_comparison.blocks")));
    }
    let mut caveats = observed.limitations.clone();
    if let Some(workload) = totals {
        caveats.push(t!("check.temporary_work.totals_basis", basis = workload.window_phrase()));
    }
    Words {
        title,
        summary,
        caveats,
        fix: Some(Fix { summary: observed.investigation.clone(), sql: None, cost: None }),
        verify: vec![observed.verify.clone()],
        ..Default::default()
    }
}

fn render(_: &Snapshot, case: TemporaryWork<'_>) -> Finding {
    let verdict = verdict(&case);
    let TemporaryWork { comparison, evidence, query, totals, .. } = case;
    let observed = temporary_work::explain(evidence);
    let words = words(query, comparison.as_ref(), totals, &observed);
    let mut finding = finding("temp-spill", &query.id, verdict.category, subject(SubjectKind::Query, &query.id));
    finding.title = words.title;
    finding.summary = words.summary;
    finding.severity = verdict.severity;
    finding.confidence = verdict.confidence;
    finding.actionability = verdict.actionability;
    // Native counters are independent observations. Do not assign query elapsed time or estimated savings to them.
    finding.impact.score = base_score(verdict.severity);
    finding.queries = vec![QueryRef { id: query.id.clone(), plan_node: None, note: None }];
    finding.metrics = observed.metrics;
    finding.caveats = words.caveats;
    finding.fix = words.fix;
    finding.verify = words.verify;
    finding
}
