//! Recorded temporary resource work is useful query context. It does not prove spill duration or memory exhaustion.
use super::*;
use crate::analysis::{
    evidence::{QueryMeasure, Requirement as Evidence},
    views::temporary_work::{self, TemporaryWorkEvidence},
};
use crate::{StatementTemporaryWork, Workload};
use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, MetricEvidence, MetricValue, Scan, Tense, Verdict, Wording, Words,
    evidence::RateBasis,
};
use culprit_model::finding::Actionability;
use culprit_model::t;
use culprit_model::{CheckId, MetricKey, Result};
use std::sync::LazyLock;

// Context selection only: this does not assign any part of the query's time to temporary work.
const MIN_QUERY_CONTEXT_SHARE: f64 = 0.01;

pub fn temp_spill_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: crate::CheckId::parse("temp-spill").expect("declared check ID"),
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

fn temporary_work_in(snapshot: &Snapshot, engine: crate::EngineAccess) -> Vec<TemporaryWork<'_>> {
    let Some(workload) = snapshot.workload.as_ref() else { return vec![] };
    cases(workload, app_queries_in(snapshot, engine), |query| crate::analysis::all_stopped(snapshot, &[query]))
}

fn cases<'a>(
    workload: &'a Workload,
    queries: impl Iterator<Item = &'a QueryStat>,
    stopped: impl Fn(&QueryStat) -> bool,
) -> Vec<TemporaryWork<'a>> {
    queries
        .filter_map(|query| {
            let work = query.temporary_work.as_ref()?;
            if !relevant_work(work) || workload.statement_share(query).min(1.0) < MIN_QUERY_CONTEXT_SHARE {
                return None;
            }
            Some(TemporaryWork {
                comparison: super::work_comparison::WorkComparison::written_blocks(query),
                query,
                evidence: temporary_work::evidence(work)?,
                totals: workload.scans_of(query).filter(|span| !span.is_recent(query)).map(|_| workload),
                stopped: stopped(query),
            })
        })
        .collect()
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    use crate::analysis::checks::pressure::kit;
    use culprit_check_kit::evidence::Requirement;
    let mut declaration = CheckDecl::new(CheckId::parse("temp-spill").unwrap(), Category::Queries);
    declaration.requires = &[Requirement::Observed(|scan| {
        kit::assesses_all(scan, None, |query| {
            query.temporary_work.as_ref().is_some_and(culprit_model::workload::StatementTemporaryWork::has_measurements)
        })
    })];
    declaration
});

pub(crate) struct TempSpillDiagnosis<'e> {
    pub snapshot: &'e crate::analysis::checks::pressure::kit::ScanEvidence<&'e Snapshot>,
}

impl<'e> Diagnosis for TempSpillDiagnosis<'e> {
    type Case<'s> = TemporaryWork<'e>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        use crate::analysis::checks::pressure::kit;
        use culprit_check_kit::evidence::query_stopped;
        use temporary_work::Measurement;

        let snapshot = *self.snapshot.open(scan)?;
        let Some(workload) = snapshot.workload.as_ref() else { return Ok(vec![]) };
        let complete = kit::complete_workload(workload, &snapshot.sources);
        cases(workload, app_queries_in(snapshot, crate::EngineAccess::admitted(scan.engine())), |query| {
            query_stopped(workload, query, complete).is_some()
        })
        .into_iter()
        .map(|case| {
            let metrics = temporary_work::measurements(&case.evidence)
                .into_iter()
                .map(|(key, value)| {
                    let key = Some(MetricKey::parse(culprit_model::i18n::catalog_key_text(key))?);
                    let value = match value {
                        Measurement::Count(count) => MetricValue::Text(count.to_owned()),
                        Measurement::Number(value, unit) => MetricValue::Number { value, unit },
                    };
                    Ok(MetricEvidence { key, value })
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(Decision {
                subject_key: case.query.id.clone(),
                subject: subject(SubjectKind::Query, &case.query.id),
                evidence: culprit_check_kit::Evidence {
                    metrics,
                    queries: vec![QueryRef { id: case.query.id.clone(), plan_node: None, note: None }],
                    ..Default::default()
                },
                facts: Default::default(),
                // Temporary work is context and does not establish a share of elapsed time.
                tense: Tense::Current,
                rate_basis: RateBasis::ObservedTotal,
                case,
            })
        })
        .collect()
    }

    fn verdict(&self, case: &TemporaryWork<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &TemporaryWork<'_>) -> Words {
        use temporary_work::Measurement;
        let mut words = words(case);
        for (key, value) in temporary_work::measurements(&case.evidence) {
            words.metric_labels.push(culprit_model::i18n::t(key, &[]));
            words.metric_texts.push(match value {
                Measurement::Count(count) => Some(format::digits(count.to_owned())),
                Measurement::Number(_, _) => None,
            });
        }
        words
    }
}

culprit_check_kit::diagnose!(TempSpillDiagnosis<'_>);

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

fn words(case: &TemporaryWork<'_>) -> Words {
    let (work, mut summary, mut caveats) = temporary_work::words(&case.evidence);
    let title = t!("check.temporary_work.title", query = capitalize(&query_handle(case.query)), work = work);
    if let Some(comparison) = &case.comparison {
        summary.push(' ');
        summary.push_str(&comparison.describe(&t!("check.work_comparison.blocks")));
    }
    if let Some(workload) = case.totals {
        caveats.push(t!("check.temporary_work.totals_basis", basis = workload.window_phrase()));
    }
    Words {
        title,
        summary,
        caveats,
        fix: Some(Fix { summary: t!("view.temporary_work.investigation"), sql: None, cost: None }),
        verify: vec![t!("view.temporary_work.verify")],
        ..Default::default()
    }
}

fn render(_: &Snapshot, case: TemporaryWork<'_>) -> Finding {
    let verdict = verdict(&case);
    let words = words(&case);
    let TemporaryWork { evidence, query, .. } = case;
    let observed = temporary_work::explain(evidence);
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
