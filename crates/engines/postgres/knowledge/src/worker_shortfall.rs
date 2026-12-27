//! A requested worker that did not launch is evidence of a shortfall, independent of elapsed time.

use crate::PostgresCheck;
use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, Scan, Verdict, Wording, Words,
    evidence::{
        complete_workload, query_stopped,
        requirements::{QueryMeasure, Requirement},
    },
    work_comparison::WorkComparison,
};
use culprit_model::finding::{Actionability, Category, Confidence, QueryRef, Subject, SubjectKind};
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{Fix, Result, Severity, format, t};

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        PostgresCheck::ParallelWorkerShortfall,
        Category::Queries,
        culprit_check_kit::who::WORKERS,
        &[Requirement::Query(QueryMeasure::ParallelWorkers)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.worker_shortfall.info.title"),
            description: culprit_model::t!("check.worker_shortfall.info.description"),
        },
    );
    declaration.applicability = Applicability::Engines(crate::APPLICABLE_ENGINES);
    declaration
});

pub struct ParallelWorkerShortfallDiagnosis;

pub struct Shortfall<'s> {
    query: &'s QueryStat,
    requested: u64,
    launched: u64,
    comparison: Option<WorkComparison<'s>>,
    actionability: Actionability,
    totals_window: Option<&'s Workload>,
}

impl<'s> Shortfall<'s> {
    fn measure(query: &'s QueryStat, workload: &'s Workload, complete: bool) -> Option<Self> {
        let (requested, launched) = query.costs.as_ref()?.parallel_workers.as_ref()?.counts()?;
        if requested == launched || !query.executions.is_finite() || query.executions <= 0.0 {
            return None;
        }
        let stopped = query_stopped(workload, query, complete).is_some();
        Some(Self {
            query,
            requested,
            launched,
            comparison: WorkComparison::workers(query),
            actionability: if stopped { Actionability::History } else { Actionability::Information },
            totals_window: workload.scans_of(query).filter(|scans| !scans.is_recent(query)).map(|_| workload),
        })
    }
}

impl Diagnosis for ParallelWorkerShortfallDiagnosis {
    type Case<'s> = Shortfall<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else { return Ok(Vec::new()) };
        let complete = complete_workload(workload, &fields.sources);
        let mut decisions = Vec::new();
        for (_, query) in scan.application_queries() {
            let Some(case) = Shortfall::measure(query, workload, complete) else { continue };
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
                case,
            });
        }
        Ok(decisions)
    }

    fn verdict(&self, case: &Shortfall<'_>) -> Verdict {
        Verdict {
            category: Category::Queries,
            severity: Severity::Low,
            confidence: Confidence::High,
            actionability: case.actionability,
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &Shortfall<'_>) -> Words {
        let mut words = Words {
            title: t!("check.worker_shortfall.title", query = wording.query_handle_of(case.query).leading_words()),
            summary: t!(
                "check.worker_shortfall.summary",
                requested = format::digits(case.requested.to_string()),
                launched = format::digits(case.launched.to_string())
            ),
            fix: Some(Fix { summary: t!("check.worker_shortfall.fix"), sql: None, cost: None }),
            verify: vec![t!("check.worker_shortfall.verify")],
            ..Default::default()
        };
        if let Some(comparison) = &case.comparison {
            words.summary.push(' ');
            words.summary.push_str(&comparison.describe(&t!("check.work_comparison.workers")));
        }
        if let Some(workload) = case.totals_window {
            words.caveats.push(t!("check.temporary_work.totals_basis", basis = workload.window_phrase()));
        }
        words
    }
}

culprit_check_kit::diagnose!(ParallelWorkerShortfallDiagnosis);
