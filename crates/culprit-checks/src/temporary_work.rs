//! Observed temporary work supplies context, without attributing elapsed time or memory exhaustion.

use std::sync::LazyLock;

use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan, SharedCheck, Verdict, Wording, Words,
    evidence::{
        complete_workload, query_stopped,
        requirements::{QueryMeasure, Requirement},
    },
    work_comparison::WorkComparison,
};
use culprit_model::finding::{Actionability, Category, Confidence, QueryRef, Subject, SubjectKind};
use culprit_model::resources::{Pressure, Signal, signal_id};
use culprit_model::workload::{QueryStat, StatementTemporaryWork, Workload};
use culprit_model::{Fix, MetricKey, Result, Severity, format, t};

use crate::temporary_work_evidence::{self, Measurement, TemporaryWorkEvidence};

const MIN_QUERY_CONTEXT_SHARE: f64 = 0.01;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut decl = CheckDecl::new(
        SharedCheck::TempSpill,
        Category::Queries,
        culprit_check_kit::who::MEASURED_STATEMENT,
        &[Requirement::Query(QueryMeasure::TemporaryWork)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.temp_spill.info.title"),
            description: culprit_model::t!("check.temp_spill.info.description"),
        },
    );
    decl.work = Some(culprit_model::workload::share::WorkMeasure::TemporaryBytes);
    decl
});

pub struct TemporaryWorkDiagnosis;

pub struct TemporaryWork<'s> {
    query: &'s QueryStat,
    comparison: Option<WorkComparison<'s>>,
    evidence: TemporaryWorkEvidence<'s>,
    totals: Option<&'s Workload>,
    /// What all statements of the database wrote to temporary files, where the server counts it.
    whole_database: Option<&'s Signal>,
    stopped: bool,
}

impl Diagnosis for TemporaryWorkDiagnosis {
    type Case<'s> = TemporaryWork<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else { return Ok(Vec::new()) };
        let complete = complete_workload(workload, &fields.sources);
        let written = |pressure: &'s Pressure| pressure.signal(&MetricKey::from_static(signal_id::TEMP_BYTES));
        let whole_database = fields.pressure.as_ref().and_then(written).filter(|signal| signal.value > 0.0);
        let mut decisions = Vec::new();
        for (_, query) in scan.application_queries() {
            let Some(work) = query.temporary_work.as_ref().filter(|work| relevant_work(work)) else { continue };
            if workload.statement_share(query).min(1.0) < MIN_QUERY_CONTEXT_SHARE {
                continue;
            }
            let Some(evidence) = temporary_work_evidence::evidence(work) else { continue };
            let metrics = temporary_work_evidence::measurements(&evidence)
                .into_iter()
                .map(|(key, value)| MetricEvidence {
                    key: Some(MetricKey::parse(culprit_model::i18n::catalog_key_text(key)).expect("declared metric")),
                    value: match value {
                        Measurement::Count(count) => MetricValue::Text(count.get().to_string()),
                        Measurement::Number(value, unit) => MetricValue::Number { value, unit },
                    },
                })
                .collect();
            decisions.push(Decision {
                subject_key: query.id.clone(),
                subject: Subject { kind: SubjectKind::Query, name: query.id.clone() },
                evidence: Evidence {
                    metrics,
                    queries: vec![QueryRef { id: query.id.clone(), plan_node: None, note: None }],
                    ..Default::default()
                },
                facts: Default::default(),
                tense: Default::default(),
                rate_basis: culprit_check_kit::evidence::RateBasis::ObservedTotal,
                case: TemporaryWork {
                    query,
                    evidence,
                    comparison: WorkComparison::written_blocks(query),
                    totals: workload.scans_of(query).filter(|span| !span.is_recent(query)).map(|_| workload),
                    whole_database,
                    stopped: query_stopped(workload, query, complete).is_some(),
                },
            });
        }
        Ok(decisions)
    }

    fn verdict(&self, case: &TemporaryWork<'_>) -> Verdict {
        Verdict {
            severity: Severity::Low,
            confidence: Confidence::High,
            actionability: if case.stopped { Actionability::History } else { Actionability::Information },
            category: Category::Queries,
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &TemporaryWork<'_>) -> Words {
        let (work, mut summary, mut caveats) = temporary_work_evidence::words(&case.evidence);
        let query = wording.query_handle_of(case.query).leading_words();
        if let Some(comparison) = &case.comparison {
            summary.push(' ');
            summary.push_str(&comparison.describe(&t!("check.work_comparison.blocks")));
        }
        if let Some(workload) = case.totals {
            caveats.push(t!("check.temporary_work.totals_basis", basis = workload.window_phrase()));
        }
        if let Some(signal) = case.whole_database {
            let (label, amount) = (signal.label_message.render(), format::bytes(signal.value));
            caveats.push(t!("check.temporary_work.whole_database", label = label, amount = amount));
        }
        let (metric_labels, metric_texts) = temporary_work_evidence::measurements(&case.evidence)
            .into_iter()
            .map(|(key, value)| {
                let text = match value {
                    Measurement::Count(count) => Some(format::digits(count.get().to_string())),
                    Measurement::Number(..) => None,
                };
                (culprit_model::i18n::t(key, &[]), text)
            })
            .unzip();
        Words {
            title: t!("check.temporary_work.title", query = query, work = work),
            summary,
            caveats,
            metric_labels,
            metric_texts,
            fix: Some(Fix { summary: t!("view.temporary_work.investigation"), sql: None, cost: None }),
            verify: vec![t!("view.temporary_work.verify")],
            ..Default::default()
        }
    }
}

culprit_check_kit::diagnose!(TemporaryWorkDiagnosis);

fn relevant_work(work: &StatementTemporaryWork) -> bool {
    match work {
        StatementTemporaryWork::TableCreation { disk_tables, sort_merge_passes, .. } => {
            [disk_tables, sort_merge_passes].into_iter().flatten().any(|value| value.get() > 0)
        }
        _ => work.has_observed_work(),
    }
}

#[cfg(test)]
mod tests;
