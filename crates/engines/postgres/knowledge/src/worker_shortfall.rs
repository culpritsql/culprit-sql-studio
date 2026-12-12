//! A requested worker that did not launch is evidence of a shortfall, independent of elapsed time.

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, Scan, Verdict, Wording, Words,
    evidence::{Requirement, complete_workload, query_stopped},
    statement_handle::{Handle, capitalize},
    work_comparison::WorkComparison,
};
use culprit_model::finding::{Actionability, Category, Confidence, QueryRef, Subject, SubjectKind};
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{CheckId, EngineRefusal, Fix, Result, Severity, t};

pub struct ParallelWorkerShortfallDiagnosis {
    declaration: CheckDecl,
    application_queries: Contributed<Vec<usize>>,
    handle: fn(&QueryStat) -> Handle,
}

impl ParallelWorkerShortfallDiagnosis {
    pub fn bind(id: CheckId, application_queries: Contributed<Vec<usize>>, handle: fn(&QueryStat) -> Handle) -> Self {
        let mut declaration = CheckDecl::new(id, Category::Queries);
        declaration.applicability = Applicability::Engines(crate::APPLICABLE_ENGINES);
        declaration.requires = &[Requirement::Observed(|scan| {
            let fields = scan.base().fields();
            fields.workload.as_ref().is_some_and(|workload| {
                complete_workload(workload, &fields.sources)
                    && !workload.queries.is_empty()
                    && workload.queries.iter().all(|query| {
                        query
                            .costs
                            .as_ref()
                            .and_then(|costs| costs.parallel_workers.as_ref())
                            .is_some_and(|workers| workers.counts().is_some())
                    })
            })
        })];
        Self { declaration, application_queries, handle }
    }
}

pub struct Shortfall<'s> {
    query: &'s QueryStat,
    requested: u64,
    launched: u64,
    comparison: Option<WorkComparison<'s>>,
    stopped: bool,
    totals_window: Option<&'s Workload>,
}

impl Diagnosis for ParallelWorkerShortfallDiagnosis {
    type Case<'s> = Shortfall<'s>;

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
            let Some((requested, launched)) = query
                .costs
                .as_ref()
                .and_then(|costs| costs.parallel_workers.as_ref())
                .and_then(|workers| workers.counts())
            else {
                continue;
            };
            if requested <= launched || query.executions <= 0.0 {
                continue;
            }
            decisions.push(Decision {
                subject_key: query.id.clone(),
                subject: Subject { kind: SubjectKind::Query, name: query.id.clone() },
                evidence: Evidence {
                    queries: vec![QueryRef { id: query.id.clone(), plan_node: None, note: None }],
                    ..Default::default()
                },
                facts: Default::default(),
                tense: Default::default(),
                rate_basis: culprit_check_kit::evidence::RateBasis::ObservedTotal,
                case: Shortfall {
                    query,
                    requested,
                    launched,
                    comparison: WorkComparison::workers(query),
                    stopped: query_stopped(workload, query, complete).is_some(),
                    totals_window: workload.scans_of(query).filter(|scans| !scans.is_recent(query)).map(|_| workload),
                },
            });
        }
        Ok(decisions)
    }

    fn verdict(&self, case: &Shortfall<'_>) -> Verdict {
        Verdict {
            category: Category::Queries,
            severity: Severity::Low,
            confidence: Confidence::High,
            actionability: if case.stopped { Actionability::History } else { Actionability::Information },
        }
    }

    fn word(&self, _: &Wording<'_>, case: &Shortfall<'_>) -> Words {
        use culprit_model::i18n::{Message, MessageValue};
        let base_summary = culprit_model::message!(
            "check.worker_shortfall.summary",
            requested = MessageValue::Digits(case.requested.to_string()),
            launched = MessageValue::Digits(case.launched.to_string())
        );
        let mut words = Words {
            title: t!("check.worker_shortfall.title", query = capitalize(&(self.handle)(case.query).words())),
            summary: base_summary.render(),
            fix: Some(Fix { summary: t!("check.worker_shortfall.fix"), sql: None, cost: None }),
            verify: vec![t!("check.worker_shortfall.verify")],
            ..Default::default()
        };
        if let Some(comparison) = &case.comparison {
            words.summary.push(' ');
            words.summary.push_str(&comparison.describe(&t!("check.work_comparison.workers")));
            words.messages.summary = Some(Message::Sequence {
                messages: vec![
                    base_summary,
                    comparison.describe_message(culprit_model::message!("check.work_comparison.workers")),
                ],
                separator: " ".into(),
            });
        } else {
            words.messages.summary = Some(base_summary);
        }
        if let Some(workload) = case.totals_window {
            words.caveats.push(t!("check.temporary_work.totals_basis", basis = workload.window_phrase()));
        }
        words
    }
}

culprit_check_kit::diagnose!(ParallelWorkerShortfallDiagnosis);
