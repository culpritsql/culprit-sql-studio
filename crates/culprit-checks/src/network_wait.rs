//! Material recorded network waits, without assigning exclusive elapsed time or a slow-client cause.

use culprit_check_kit::{
    CheckDecl, Contributed, Decision, Diagnosis, Evidence, ImpactEvidence, MetricEvidence, MetricValue, Scan,
    ScoreBasis, Tense, Verdict, Wording, Words,
    evidence::{
        RateBasis, Requirement, assesses_all_queries, complete_workload, query_stopped, severity_for_recent_time,
    },
    severity_score, share_score,
    statement_handle::{Handle, capitalize},
};
use culprit_model::finding::{Actionability, Category, Confidence, QueryRef, Subject, SubjectKind};
use culprit_model::waits::WaitClass;
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{CheckId, EngineRefusal, Fix, MetricKey, Result, Severity, Unit, UtcInstant, format, key, t};

const WAITED: &str = key!("check.network_wait.metric.recorded");
const ROWS: &str = key!("check.network_wait.metric.rows");
const QUERY_WAITS: &str = "query_waits";

pub struct NetworkWaitDiagnosis {
    declaration: CheckDecl,
    application_queries: Contributed<Vec<usize>>,
    handle: fn(&QueryStat) -> Handle,
}

impl NetworkWaitDiagnosis {
    pub fn bind(id: CheckId, application_queries: Contributed<Vec<usize>>, handle: fn(&QueryStat) -> Handle) -> Self {
        let mut declaration = CheckDecl::new(id, Category::Queries);
        declaration.requires = &[Requirement::Observed(|scan| {
            assesses_all_queries(scan, Some(QUERY_WAITS), |query| query.measured_wait_ms(WaitClass::Network).is_some())
        })];
        Self { declaration, application_queries, handle }
    }
}

impl Diagnosis for NetworkWaitDiagnosis {
    type Case<'s> = NetworkWait<'s>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let positions = scan.contribution(&self.application_queries)?;
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else { return Ok(Vec::new()) };
        let complete = complete_workload(workload, &fields.sources);
        let queries = positions
            .iter()
            .map(|position| workload.queries.get(*position).ok_or(EngineRefusal::InvalidSource))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(cases(workload, queries.into_iter(), |query| query_stopped(workload, query, complete).is_some())
            .into_iter()
            .map(decision)
            .collect())
    }

    fn verdict(&self, case: &NetworkWait<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &NetworkWait<'_>) -> Words {
        words(case, (self.handle)(case.query))
    }
}

culprit_check_kit::diagnose!(NetworkWaitDiagnosis);

fn number(key: &str, value: f64, unit: Unit) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("declared check metric")),
        value: MetricValue::Number { value, unit },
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
                ranking_score: share_score(comparison).max(severity_score(severity)),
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
    let mut metrics = vec![number(WAITED, wait.recorded_ms, Unit::Ms)];
    if let Some(rows) = wait.rows_per_execution {
        metrics.push(number(ROWS, rows, Unit::Rows));
    }
    Decision {
        subject_key: query.id.clone(),
        subject: Subject { kind: SubjectKind::Query, name: query.id.clone() },
        evidence: Evidence {
            impact: ImpactEvidence { score: ScoreBasis::Explicit(wait.ranking_score), ..Default::default() },
            metrics,
            queries: vec![QueryRef { id: query.id.clone(), plan_node: None, note: None }],
            last_seen: query.last_seen.as_deref().and_then(|at| UtcInstant::parse(at).ok()),
            ..Default::default()
        },
        facts: Default::default(),
        rate_basis: RateBasis::ObservedTotal,
        tense: if wait.stopped { Tense::Historical } else { Tense::Current },
        case: wait,
    }
}

fn words(wait: &NetworkWait<'_>, handle: Handle) -> Words {
    let query = wait.query;
    let mut words = Words::default();
    let handle = capitalize(&handle.words());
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
