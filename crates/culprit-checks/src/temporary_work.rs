//! Observed temporary work supplies context, without attributing elapsed time or memory exhaustion.

use culprit_check_kit::{
    CheckDecl, Contributed, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan, Verdict, Wording, Words,
    evidence::{Requirement, complete_workload, query_stopped},
    statement_handle::{Handle, capitalize},
    work_comparison::WorkComparison,
};
use culprit_model::finding::{Actionability, Category, Confidence, QueryRef, Subject, SubjectKind};
use culprit_model::workload::{QueryStat, StatementTemporaryWork, Workload};
use culprit_model::{CheckId, EngineRefusal, Fix, MetricKey, Result, Severity, format, t};

use crate::temporary_work_evidence::{self, Measurement, TemporaryWorkEvidence};

const MIN_QUERY_CONTEXT_SHARE: f64 = 0.01;

pub struct TemporaryWorkDiagnosis {
    declaration: CheckDecl,
    application_queries: Contributed<Vec<usize>>,
    handle: fn(&QueryStat) -> Handle,
}

impl TemporaryWorkDiagnosis {
    pub fn bind(id: CheckId, application_queries: Contributed<Vec<usize>>, handle: fn(&QueryStat) -> Handle) -> Self {
        let mut declaration = CheckDecl::new(id, Category::Queries);
        declaration.requires = &[Requirement::Observed(|scan| {
            let fields = scan.base().fields();
            fields.workload.as_ref().is_some_and(|workload| {
                complete_workload(workload, &fields.sources)
                    && !workload.queries.is_empty()
                    && workload.queries.iter().all(|query| {
                        query.temporary_work.as_ref().is_some_and(StatementTemporaryWork::has_measurements)
                    })
            })
        })];
        Self { declaration, application_queries, handle }
    }
}

pub struct TemporaryWork<'s> {
    query: &'s QueryStat,
    comparison: Option<WorkComparison<'s>>,
    evidence: TemporaryWorkEvidence<'s>,
    totals: Option<&'s Workload>,
    stopped: bool,
}

impl Diagnosis for TemporaryWorkDiagnosis {
    type Case<'s> = TemporaryWork<'s>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let positions = scan.contribution(&self.application_queries)?;
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else { return Ok(Vec::new()) };
        let complete = complete_workload(workload, &fields.sources);
        let mut decisions = Vec::new();
        for position in positions {
            let query = workload.queries.get(*position).ok_or(EngineRefusal::InvalidSource)?;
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

    fn word(&self, _: &Wording<'_>, case: &TemporaryWork<'_>) -> Words {
        let (work, mut summary, mut caveats) = temporary_work_evidence::words(&case.evidence);
        let mut summary_messages = vec![temporary_work_evidence::summary_message(&case.evidence)];
        let query = capitalize(&(self.handle)(case.query).words());
        if let Some(comparison) = &case.comparison {
            summary.push(' ');
            summary.push_str(&comparison.describe(&t!("check.work_comparison.blocks")));
            summary_messages
                .push(comparison.describe_message(culprit_model::message!("check.work_comparison.blocks")));
        }
        let summary_message = if summary_messages.len() == 1 {
            summary_messages.pop()
        } else {
            Some(culprit_model::i18n::Message::Sequence { messages: summary_messages, separator: " ".into() })
        };
        if let Some(workload) = case.totals {
            caveats.push(t!("check.temporary_work.totals_basis", basis = workload.window_phrase()));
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
        let mut words = Words {
            title: t!("check.temporary_work.title", query = query, work = work),
            summary,
            caveats,
            metric_labels,
            metric_texts,
            fix: Some(Fix { summary: t!("view.temporary_work.investigation"), sql: None, cost: None }),
            verify: vec![t!("view.temporary_work.verify")],
            ..Default::default()
        };
        words.messages.summary = summary_message;
        words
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
