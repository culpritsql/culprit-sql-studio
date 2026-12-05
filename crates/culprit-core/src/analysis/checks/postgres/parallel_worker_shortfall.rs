use std::sync::LazyLock;

use crate::Workload;
use culprit_check_kit::{CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words};
use culprit_model::finding::Actionability;

use crate::EngineAccess;
use crate::analysis::checks::config::kit;
use crate::analysis::checks::queries::*;
use crate::analysis::evidence::{QueryMeasure, Requirement as Evidence};

pub fn parallel_worker_shortfall_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.worker_shortfall.info.title"),
        category: Category::Queries,
        engines: vec![crate::engine_ids::POSTGRES],
        requires: vec![],
        description: t!("check.worker_shortfall.info.description"),
    }
}
check!(ParallelWorkerShortfallCheck: parallel_worker_shortfall_info, decide = shortfalls, policy = admitted, render = render, case<'s> = Shortfall<'s>, evidence = &[Evidence::Query(QueryMeasure::ParallelWorkers)]);

#[derive(Clone, Copy)]
struct WorkerObservation<'a> {
    query: &'a QueryStat,
    stopped: bool,
    totals_window: Option<&'a Workload>,
}

pub struct Shortfall<'a> {
    input: WorkerObservation<'a>,
    requested: u64,
    launched: u64,
    comparison: Option<crate::analysis::checks::queries::work_comparison::WorkComparison<'a>>,
}

fn shortfalls(snapshot: &Snapshot, access: EngineAccess) -> Vec<Shortfall<'_>> {
    worker_observations(snapshot, access).into_iter().filter_map(qualify).collect()
}

fn worker_observations(snapshot: &Snapshot, access: EngineAccess) -> Vec<WorkerObservation<'_>> {
    app_queries_in(snapshot, access)
        .filter(|query| query.costs.as_ref().is_some_and(|costs| costs.parallel_workers.is_some()))
        .map(|query| WorkerObservation {
            query,
            stopped: crate::analysis::all_stopped(snapshot, &[query]),
            totals_window: snapshot
                .workload
                .as_ref()
                .filter(|workload| workload.scans_of(query).is_some_and(|scans| !scans.is_recent(query))),
        })
        .collect()
}

fn qualify(input: WorkerObservation<'_>) -> Option<Shortfall<'_>> {
    let (requested, launched) = input.query.costs.as_ref()?.parallel_workers.as_ref()?.counts()?;
    (requested > launched && input.query.executions > 0.0).then(|| Shortfall {
        input,
        requested,
        launched,
        comparison: crate::analysis::checks::queries::work_comparison::WorkComparison::workers(input.query),
    })
}
fn render(_: &Snapshot, case: Shortfall<'_>) -> Finding {
    let verdict = verdict(&case);
    let words = words(&case);
    kit::assemble_finding("parallel-worker-shortfall", evidence(case), verdict, words)
}

fn evidence(case: Shortfall<'_>) -> Decision<Shortfall<'_>> {
    let id = case.input.query.id.clone();
    let mut decision = kit::decision(case, &id, subject(SubjectKind::Query, &id));
    decision.evidence.queries.push(QueryRef { id, plan_node: None, note: None });
    decision
}

fn verdict(case: &Shortfall<'_>) -> Verdict {
    Verdict {
        category: Category::Queries,
        severity: Severity::Low,
        confidence: Confidence::High,
        actionability: if case.input.stopped { Actionability::History } else { Actionability::Information },
    }
}

fn words(case: &Shortfall<'_>) -> Words {
    let query = case.input.query;
    let mut words = Words {
        title: t!("check.worker_shortfall.title", query = capitalize(&query_handle(query))),
        summary: t!(
            "check.worker_shortfall.summary",
            requested = crate::format::digits(case.requested.to_string()),
            launched = crate::format::digits(case.launched.to_string())
        ),
        fix: Some(Fix { summary: t!("check.worker_shortfall.fix"), sql: None, cost: None }),
        verify: vec![t!("check.worker_shortfall.verify")],
        ..Words::default()
    };
    if let Some(comparison) = &case.comparison {
        words.summary.push(' ');
        words.summary.push_str(&comparison.describe(&t!("check.work_comparison.workers")));
    }
    if let Some(workload) = case.input.totals_window {
        words.caveats.push(t!("check.temporary_work.totals_basis", basis = workload.window_phrase()));
    }
    words
}

pub struct ParallelWorkerShortfallDiagnosis<'a>(kit::Bound<Vec<WorkerObservation<'a>>>);

impl<'a> ParallelWorkerShortfallDiagnosis<'a> {
    pub fn from_snapshot(snapshot: &'a Snapshot, access: EngineAccess) -> culprit_model::Result<Self> {
        access.require_owner(&snapshot.server.engine)?;
        access.require_owner(crate::engine_ids::POSTGRES)?;
        kit::Bound::from_snapshot(snapshot, worker_observations(snapshot, access)).map(Self)
    }
}

static DECLARATION: LazyLock<CheckDecl> =
    LazyLock::new(|| kit::declared("parallel-worker-shortfall", Category::Queries, kit::POSTGRES));

impl<'a> Diagnosis for ParallelWorkerShortfallDiagnosis<'a> {
    type Case<'s> = Shortfall<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<Shortfall<'a>>>> {
        Ok(self.0.read(scan)?.iter().copied().filter_map(qualify).map(evidence).collect())
    }

    fn verdict(&self, case: &Shortfall<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &Shortfall<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(ParallelWorkerShortfallDiagnosis<'_>);
