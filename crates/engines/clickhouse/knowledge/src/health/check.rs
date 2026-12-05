//! Check cases bound to the measured incident, statement and supporting observations.

use std::sync::{Arc, LazyLock};

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Evidence as CheckEvidence, ImpactEvidence, ScoreBasis, Verdict, Words,
    evidence::Requirement,
};
use culprit_model::{
    CheckId, EngineId, Fix, Severity,
    finding::{Actionability, Category, Confidence, DashboardSignalSlot, QueryRef, Subject, SubjectKind},
    format, t,
    workload::Workload,
};

use crate::evidence::{ClickHouseIncident, ClickHouseObservation, ClickHousePartsMinute, ClickHouseReplicationTask};

static OWNERS: &[EngineId] = &[culprit_clickhouse_portable::ID];
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration =
        CheckDecl::new(CheckId::parse(super::CHECK_ID).expect("a valid check id"), Category::Maintenance);
    declaration.applicability = Applicability::Engines(OWNERS);
    declaration.dashboard_slot = Some(DashboardSignalSlot::ColumnarHealth);
    // The host qualifies source coverage before publishing a negative assessment.
    declaration.requires = &[Requirement::Observed(|_| false)];
    declaration
});

pub fn declaration() -> &'static CheckDecl {
    &DECLARATION
}

pub struct Case {
    point: ClickHouseObservation,
    incident: ClickHouseIncident,
    key: String,
    observations: usize,
    failed_elapsed_ms: u64,
    context: Vec<IncidentContext>,
    resource_points: Option<Arc<[ClickHouseObservation]>>,
    subject: Subject,
    query: Option<QueryRef>,
}

enum IncidentContext {
    Parts(ClickHousePartsMinute),
    Postponement(ClickHouseReplicationTask),
}

pub fn verdict(case: &Case) -> Verdict {
    let severity = match case.incident {
        ClickHouseIncident::ReplicaReadOnly
        | ClickHouseIncident::ReplicaSessionExpired
        | ClickHouseIncident::DistributedSendBlocked => Severity::High,
        _ => Severity::Medium,
    };
    Verdict {
        severity,
        confidence: Confidence::High,
        actionability: Actionability::OptionalImprovement,
        category: Category::Maintenance,
    }
}

pub fn select_cases<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    points: Vec<&ClickHouseObservation>,
) -> Vec<Case> {
    let resource_points = points
        .iter()
        .copied()
        .filter(|point| {
            matches!(point, ClickHouseObservation::ActivityMinute(_) | ClickHouseObservation::NodeMinute(_))
        })
        .cloned()
        .collect::<Arc<[_]>>();
    super::group_incidents(points.iter().copied())
        .into_iter()
        .map(|case| select_context(case, workload, &points, &resource_points))
        .collect()
}
fn select_context<P, C, V, W, T>(
    group: super::Case<'_>,
    workload: Option<&Workload<P, C, V, W, T>>,
    points: &[&ClickHouseObservation],
    resource_points: &Arc<[ClickHouseObservation]>,
) -> Case {
    let super::Case { point, incident, key, observations, failed_elapsed_ms } = group;
    let identity = point.identity();
    let label = |key: &str| identity.qualifiers.get(key).map(String::as_str).unwrap_or_default();
    let (kind, subject_name) = match point {
        ClickHouseObservation::Failure(row) => (SubjectKind::Query, row.family.clone()),
        ClickHouseObservation::DistributedRegression(row) => (SubjectKind::Query, row.family.clone()),
        ClickHouseObservation::ExecutionPressure(row) => (SubjectKind::Query, row.family.clone()),
        ClickHouseObservation::ViewEvent(row) => (SubjectKind::Table, row.view_name.clone()),
        _ => (SubjectKind::Table, format!("{}.{}", label("database"), label("table"))),
    };
    let query = if kind == SubjectKind::Query {
        workload
            .and_then(|workload| workload.queries.iter().find(|query| query.query_hash.as_ref() == Some(&subject_name)))
            .map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None })
    } else {
        None
    };
    let mut context = Vec::new();
    if incident == ClickHouseIncident::PartsLimit {
        context.extend(
            points
                .iter()
                .copied()
                .filter_map(|other| match other {
                    ClickHouseObservation::PartsMinute(row) if point.preceding_parts(row) => {
                        Some(IncidentContext::Parts(row.clone()))
                    }
                    _ => None,
                })
                .take(5),
        );
    }
    if let ClickHouseObservation::Replica(replica) = point
        && let Some(task) = replica.oldest_postponement(points.iter().copied())
    {
        context.push(IncidentContext::Postponement(task.clone()));
    }
    let resource_points = matches!(incident, ClickHouseIncident::MemoryLimit | ClickHouseIncident::Timeout)
        .then(|| Arc::clone(resource_points));
    Case {
        point: point.clone(),
        incident,
        key,
        observations,
        failed_elapsed_ms,
        context,
        resource_points,
        subject: Subject { kind, name: subject_name },
        query,
    }
}

impl IncidentContext {
    fn summary(&self) -> String {
        match self {
            Self::Parts(row) => row.summary(),
            Self::Postponement(row) => row.postponement_summary(),
        }
    }
}

pub fn decision(case: Case, base_score: impl FnOnce(Severity) -> f64) -> Decision<Case> {
    // Compressed counts order repeated captures without letting one noisy source dominate severity.
    let score = base_score(verdict(&case).severity)
        + (case.observations as f64).log2().min(8.)
        + (case.failed_elapsed_ms as f64 / 1000.).ln_1p().min(8.);
    Decision {
        subject_key: case.key.clone(),
        subject: case.subject.clone(),
        evidence: CheckEvidence {
            impact: ImpactEvidence { score: ScoreBasis::Explicit(score), ..Default::default() },
            queries: case.query.iter().cloned().collect(),
            ..Default::default()
        },
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

pub fn words(case: &Case) -> Words {
    let native = super::original::words(&case.point, case.incident);
    let mut caveats: Vec<_> = case.context.iter().map(IncidentContext::summary).collect();
    if let Some(points) = &case.resource_points {
        caveats.extend(points.iter().filter_map(|point| case.point.resource_context(point)));
    }
    Words {
        title: native.title,
        summary: if case.observations > 1 {
            t!(
                "provider.clickhouse.repeated",
                example = native.mechanism,
                observations = format::count(case.observations as f64)
            )
        } else {
            native.mechanism
        },
        caveats,
        fix: Some(Fix { summary: native.action, sql: None, cost: None }),
        verify: vec![native.verify],
        ..Default::default()
    }
}
