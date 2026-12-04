//! Material recorded network waits without exclusive elapsed-time or slow-client inference.

use super::*;
use crate::evidence::{QueryMeasure, Requirement as Evidence};
use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Evidence as CheckEvidence, ImpactEvidence, Scan, ScoreBasis, Tense, Verdict,
    Wording, Words,
    evidence::{RateBasis, Requirement, query_stopped},
};
use culprit_model::t;
use culprit_model::waits::WaitClass;
use culprit_model::{CheckId, Result, UtcInstant, finding::Actionability, workload::Workload};
use std::sync::LazyLock;

const ID: &str = "network-wait";
const WAITED: &str = key!("check.network_wait.metric.recorded");
const ROWS: &str = key!("check.network_wait.metric.rows");

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Queries);
    declaration.requires = &[Requirement::Observed(|scan| {
        kit::assesses_all(scan, Some(culprit_core::source_id::QUERY_WAITS), |query| {
            query.measured_wait_ms(WaitClass::Network).is_some()
        })
    })];
    declaration
});

pub(crate) struct NetworkWaitDiagnosis;

impl Diagnosis for NetworkWaitDiagnosis {
    type Case<'s> = NetworkWait<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else { return Ok(Vec::new()) };
        let complete = kit::complete_workload(workload, &fields.sources);
        Ok(cases(workload, kit::app_queries(workload, scan.engine()), |q| {
            query_stopped(workload, q, complete).is_some()
        })
        .into_iter()
        .map(decision)
        .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(NetworkWaitDiagnosis);

pub fn network_wait_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.network_wait.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|_| true),
        requires: vec![],
        description: t!("check.network_wait.info.description"),
    }
}

check!(
    NetworkWaitCheck: network_wait_info, select = roster,
    decide = network_waits_in, policy = admitted,
    render = network_wait_finding,
    case<'s> = NetworkWait<'s>,
    evidence = &[Evidence::Query(QueryMeasure::Waits(WaitClass::Network))],
);

/// The network-wait findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn network_wait(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &culprit_core::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::Check::run_in(
            &NetworkWaitCheck,
            snapshot,
            culprit_core::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// A material observed network-wait total, with no exclusive elapsed-time or client-cause inference.
pub struct NetworkWait<'s> {
    query: &'s QueryStat,
    workload: &'s Workload,
    recorded_ms: f64,
    rows_per_execution: Option<f64>,
    ranking_score: f64,
    stopped: bool,
    complete: bool,
    severity: Severity,
}

/// Selection policies only; neither ratio is exported as a wait share of elapsed time.
const MATERIAL_NETWORK_RUNTIME_RATIO: f64 = 0.25;
const MIN_QUERY_WORKLOAD_SHARE: f64 = 0.01;
const LARGE_RECORDED_ROWS: f64 = 1_000.0;
const MAX_NETWORK_FINDINGS: usize = 5;

fn network_waits_in(snapshot: &Snapshot, engine: culprit_core::EngineAccess) -> Vec<NetworkWait<'_>> {
    let Some(workload) = snapshot.workload.as_ref() else { return Vec::new() };
    cases(workload, app_queries_in(snapshot, engine), |query| crate::all_stopped(snapshot, &[query]))
}

fn cases<'s>(
    workload: &'s Workload,
    queries: impl Iterator<Item = &'s QueryStat>,
    stopped: impl Fn(&'s QueryStat) -> bool,
) -> Vec<NetworkWait<'s>> {
    let total_runtime = workload.total_time_ms;
    let mut cases: Vec<_> = queries
        .filter_map(|query| {
            let recorded_ms = query.observed_wait_ms(WaitClass::Network).filter(|ms| *ms > 0.0)?;
            if !query.total_time_ms.is_finite()
                || query.total_time_ms <= 0.0
                || recorded_ms < query.total_time_ms * MATERIAL_NETWORK_RUNTIME_RATIO
                || workload.statement_share(query).min(1.0) < MIN_QUERY_WORKLOAD_SHARE
            {
                return None;
            }
            let rows_per_execution = query
                .rows
                .filter(|rows| rows.is_finite() && *rows >= 0.0)
                .filter(|_| query.executions.is_finite() && query.executions > 0.0)
                .map(|rows| rows / query.executions)
                .filter(|rows| rows.is_finite());
            let comparison = (total_runtime.is_finite() && total_runtime > 0.0)
                .then(|| recorded_ms / total_runtime)
                .filter(|ratio| ratio.is_finite())
                .unwrap_or(0.0);
            let severity = severity(workload, recorded_ms, comparison);
            Some(NetworkWait {
                query,
                workload,
                recorded_ms,
                rows_per_execution,
                ranking_score: score_for_share(comparison).max(base_score(severity)),
                severity,
                stopped: stopped(query),
                complete: query.measured_wait_ms(WaitClass::Network).is_some(),
            })
        })
        .collect();
    cases.sort_by(|a, b| b.ranking_score.total_cmp(&a.ranking_score));
    cases.truncate(MAX_NETWORK_FINDINGS);
    cases
}

fn severity(workload: &Workload, recorded_ms: f64, share: f64) -> Severity {
    let Some(rate) = workload.rate_per_day(recorded_ms).filter(|rate| rate.is_finite() && *rate >= 0.0) else {
        return Severity::Low;
    };
    let share = workload
        .untracked_time_ms
        .map(|time| workload.total_time_ms + time)
        .filter(|total| *total > 0.0)
        .map_or(share, |total| share.min(recorded_ms / total));
    let severity = severity_for_recent_time(24.0, rate, share);
    if workload.window_unknown() { severity.min(Severity::Medium) } else { severity }
}

fn verdict(wait: &NetworkWait<'_>) -> Verdict {
    Verdict {
        severity: wait.severity,
        confidence: Confidence::High,
        category: Category::Queries,
        actionability: Actionability::OptionalImprovement,
    }
}

fn decision(wait: NetworkWait<'_>) -> Decision<NetworkWait<'_>> {
    let query = wait.query;
    let mut metrics = vec![kit::number(WAITED, wait.recorded_ms, Unit::Ms)];
    if let Some(rows) = wait.rows_per_execution {
        metrics.push(kit::number(ROWS, rows, Unit::Rows));
    }
    Decision {
        subject_key: query.id.clone(),
        subject: subject(SubjectKind::Query, &query.id),
        evidence: CheckEvidence {
            impact: ImpactEvidence { score: ScoreBasis::Explicit(wait.ranking_score), ..Default::default() },
            metrics,
            queries: query_refs(&[query]),
            last_seen: query.last_seen.as_deref().and_then(|at| UtcInstant::parse(at).ok()),
            ..Default::default()
        },
        facts: Default::default(),
        rate_basis: RateBasis::ObservedTotal,
        tense: if wait.stopped { Tense::Historical } else { Tense::Current },
        case: wait,
    }
}

fn words(wait: &NetworkWait<'_>) -> Words {
    let query = wait.query;
    let mut words = Words::default();
    let handle = capitalize(&query_handle(query));
    let recorded = format::duration(wait.recorded_ms);
    words.title = match (wait.rows_per_execution.filter(|rows| *rows >= LARGE_RECORDED_ROWS), wait.stopped) {
        (Some(rows), false) => {
            t!("check.network_wait.title.rows", query = handle, time = &recorded, rows = format::count(rows))
        }
        (Some(rows), true) => {
            t!("check.network_wait.title.rows_stopped", query = handle, time = &recorded, rows = format::count(rows))
        }
        (None, false) => t!("check.network_wait.title.waits", query = handle, time = &recorded),
        (None, true) => t!("check.network_wait.title.waited", query = handle, time = &recorded),
    };
    words.summary = t!("check.network_wait.summary", time = &recorded, period = wait.workload.window_phrase());
    words.impact_label = t!("check.network_wait.impact", time = &recorded);
    let mut labels = vec![t!("check.network_wait.metric.recorded")];
    if wait.rows_per_execution.is_some() {
        labels.push(t!("check.network_wait.metric.rows"));
    }
    if wait.workload.scans_of(query).is_some_and(|scans| !scans.is_recent(query)) {
        let period = wait.workload.window_phrase();
        for label in &mut labels {
            *label = t!("common.metric.over", label = &*label, span = &period);
        }
    }
    words.metric_labels = labels;
    if !wait.complete {
        words.caveats.push(t!("check.network_wait.caveat.partial"));
    }
    words.fix = Some(Fix { summary: t!("check.network_wait.fix"), sql: None, cost: None });
    words.verify = vec![t!("check.network_wait.verify")];
    words
}

fn network_wait_finding(_: &Snapshot, wait: NetworkWait<'_>) -> Finding {
    let verdict = verdict(&wait);
    let words = words(&wait);
    let last_seen = wait.query.last_seen.clone();
    let mut finding = kit::legacy(&DECLARATION, decision(wait), verdict, words);
    finding.last_seen = last_seen;
    finding
}

#[cfg(test)]
mod tests;
