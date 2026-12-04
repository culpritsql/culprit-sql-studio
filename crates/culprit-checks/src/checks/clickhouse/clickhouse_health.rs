use crate::checks::maintenance::*;
use crate::checks::pressure::kit::{self, ScanEvidence};
use crate::evidence::Requirement as Evidence;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence as CheckEvidence, ImpactEvidence, Scan, ScoreBasis,
    Verdict, Wording, Words, evidence::Requirement,
};
use culprit_core::telemetry::{
    ClickHouseIncident, ClickHouseObservation, ClickHousePartsMinute, ClickHouseReplicationTask,
};
use culprit_model::{
    CheckId, EngineRefusal, OwnerVisitor, Result,
    finding::{Actionability, DashboardSignalSlot},
    workload::Workload,
};
use std::sync::{Arc, LazyLock};

const ID: &str = "clickhouse-health";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Maintenance);
    declaration.applicability = Applicability::Engines(&[culprit_core::engine_ids::CLICKHOUSE]);
    declaration.dashboard_slot = Some(DashboardSignalSlot::ColumnarHealth);
    // Negative assessment still requires the upper observation-source coverage contract.
    declaration.requires = &[Requirement::Observed(|_| false)];
    declaration
});

pub(crate) fn scan_evidence(
    snapshot: &Snapshot,
    origin: culprit_model::SectionProvenance,
) -> ScanEvidence<Vec<ClickHouseObservation>> {
    ScanEvidence::new(origin, culprit_core::facts::clickhouse::observations(snapshot).cloned().collect())
}

fn has_clickhouse_observations(s: &Snapshot) -> bool {
    culprit_core::facts::clickhouse::observations(s).next().is_some()
}

pub fn clickhouse_health_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("provider.clickhouse.check"),
        category: Category::Maintenance,
        engines: vec![culprit_core::engine_ids::CLICKHOUSE],
        requires: vec![],
        description: t!("provider.clickhouse.check_description"),
    }
}
check!(
    ClickHouseHealthCheck: clickhouse_health_info,
    decide = cases,
    render = render,
    case<'s> = Case,
    evidence = &[Evidence::ObservedFn(has_clickhouse_observations, culprit_core::telemetry::CLICKHOUSE_INCIDENT_SOURCES)],
);

pub struct Case {
    point: ClickHouseObservation,
    incident: ClickHouseIncident,
    key: String,
    observations: usize,
    failed_elapsed_ms: u64,
    context: Vec<IncidentContext>,
    resource_points: Option<Arc<[ClickHouseObservation]>>,
    subject: culprit_model::finding::Subject,
    query: Option<culprit_model::finding::QueryRef>,
}

enum IncidentContext {
    Parts(ClickHousePartsMinute),
    Postponement(ClickHouseReplicationTask),
}

pub(crate) struct ClickHouseHealthDiagnosis<'s> {
    pub evidence: &'s ScanEvidence<Vec<ClickHouseObservation>>,
}

impl Diagnosis for ClickHouseHealthDiagnosis<'_> {
    type Case<'s> = Case;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let observations = self.evidence.open(scan)?;
        let owner = scan.engine().id();
        OwnerVisitor::walk(observations, &mut |id| *id == owner).map_err(|_| EngineRefusal::InvalidSource)?;
        Ok(select_cases(scan.base().fields().workload.as_ref(), observations.iter().collect())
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

culprit_check_kit::diagnose!(ClickHouseHealthDiagnosis<'_>);

fn verdict(case: &Case) -> Verdict {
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

struct Group<'p> {
    point: &'p ClickHouseObservation,
    incident: ClickHouseIncident,
    observations: usize,
    failed_elapsed_ms: u64,
}

fn cases(snapshot: &Snapshot) -> Vec<Case> {
    select_cases(snapshot.workload.as_ref(), culprit_core::facts::clickhouse::observations(snapshot).collect())
}

fn select_cases<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    points: Vec<&ClickHouseObservation>,
) -> Vec<Case> {
    let mut cases = std::collections::BTreeMap::new();
    let inserts = culprit_core::telemetry::ClickHouseInsertFailures::from_capture(points.iter().copied());
    for point in points.iter().copied() {
        if inserts.is_represented(point) {
            continue;
        }
        let Some(incident) = point.incident().filter(|kind| !kind.is_shared_node()) else { continue };
        let Some(key) = point.incident_subject() else { continue };
        let group = cases.entry(key).or_insert(Group { point, incident, observations: 0, failed_elapsed_ms: 0 });
        group.observations += 1;
        if let (ClickHouseObservation::ExecutionPressure(candidate), ClickHouseObservation::ExecutionPressure(selected)) =
            (point, group.point)
            && (candidate.value, candidate.request.ended_us, &candidate.request.query_id)
                > (selected.value, selected.request.ended_us, &selected.request.query_id)
        {
            group.point = point;
        }
        if let ClickHouseObservation::Failure(failure) = point {
            group.failed_elapsed_ms = group.failed_elapsed_ms.saturating_add(failure.query_duration_ms);
            if matches!(group.point, ClickHouseObservation::Failure(previous) if failure.ended_us > previous.ended_us) {
                group.point = point;
            }
        }
    }
    let resource_points = points
        .iter()
        .copied()
        .filter(|point| {
            matches!(point, ClickHouseObservation::ActivityMinute(_) | ClickHouseObservation::NodeMinute(_))
        })
        .cloned()
        .collect::<Arc<[_]>>();
    cases.into_iter().map(|(key, group)| select_context(key, group, workload, &points, &resource_points)).collect()
}
fn select_context<P, C, V, W, T>(
    key: String,
    group: Group<'_>,
    workload: Option<&Workload<P, C, V, W, T>>,
    points: &[&ClickHouseObservation],
    resource_points: &Arc<[ClickHouseObservation]>,
) -> Case {
    let Group { point, incident, observations, failed_elapsed_ms } = group;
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
            .map(|query| culprit_model::finding::QueryRef { id: query.id.clone(), plan_node: None, note: None })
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
        subject: subject(kind, subject_name),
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

fn decision(case: Case) -> Decision<Case> {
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

fn words(case: &Case) -> Words {
    let identity = case.point.identity();
    let node = identity.qualifiers.get("node").map(String::as_str).unwrap_or_default();
    let summary = case.point.summary();
    let mut caveats: Vec<_> = case.context.iter().map(IncidentContext::summary).collect();
    if let Some(points) = &case.resource_points {
        caveats.extend(points.iter().filter_map(|point| case.point.resource_context(point)));
    }
    Words {
        title: case.incident.title(),
        summary: if case.observations > 1 {
            t!(
                "provider.clickhouse.repeated",
                example = summary,
                observations = format::count(case.observations as f64)
            )
        } else {
            summary
        },
        caveats,
        fix: Some(Fix { summary: case.incident.followup(), sql: None, cost: None }),
        verify: vec![t!("provider.clickhouse.verify", node = node)],
        ..Default::default()
    }
}

fn render(_: &Snapshot, case: Case) -> Finding {
    let verdict = verdict(&case);
    let words = words(&case);
    kit::legacy(&DECLARATION, decision(case), verdict, words)
}
