use crate::checks::maintenance::*;
use crate::evidence::Requirement as Evidence;
use culprit_core::telemetry::{ClickHouseIncident, ClickHouseObservation};

fn has_clickhouse_observations(s: &Snapshot) -> bool {
    culprit_core::facts::clickhouse::observations(s).next().is_some()
}

pub fn clickhouse_health_info() -> CheckInfo {
    CheckInfo {
        id: culprit_core::CheckId::parse("clickhouse-health").expect("declared check ID"),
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
    case<'s> = Case<'s>,
    evidence = &[Evidence::ObservedFn(has_clickhouse_observations, culprit_core::telemetry::CLICKHOUSE_INCIDENT_SOURCES)],
);

pub struct Case<'s> {
    point: &'s ClickHouseObservation,
    incident: ClickHouseIncident,
    key: String,
    observations: usize,
    failed_elapsed_ms: u64,
}
impl Case<'_> {
    fn severity(&self) -> Severity {
        match self.incident {
            ClickHouseIncident::ReplicaReadOnly
            | ClickHouseIncident::ReplicaSessionExpired
            | ClickHouseIncident::DistributedSendBlocked => Severity::High,
            _ => Severity::Medium,
        }
    }
}
fn cases(snapshot: &Snapshot) -> Vec<Case<'_>> {
    let mut cases = std::collections::BTreeMap::new();
    let inserts = culprit_core::telemetry::ClickHouseInsertFailures::from_capture(
        culprit_core::facts::clickhouse::observations(snapshot),
    );
    for point in culprit_core::facts::clickhouse::observations(snapshot) {
        if inserts.is_represented(point) {
            continue;
        }
        let Some(incident) = point.incident().filter(|kind| !kind.is_shared_node()) else { continue };
        let Some(key) = point.incident_subject() else { continue };
        let group =
            cases.entry(key.clone()).or_insert(Case { point, incident, key, observations: 0, failed_elapsed_ms: 0 });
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
    cases.into_values().collect()
}
fn render(snapshot: &Snapshot, case: Case<'_>) -> Finding {
    let identity = case.point.identity();
    let label = |key: &str| identity.qualifiers.get(key).map(String::as_str).unwrap_or_default();
    let node = label("node");
    let database = label("database");
    let (kind, subject_name) = match case.point {
        ClickHouseObservation::Failure(row) => (SubjectKind::Query, row.family.clone()),
        ClickHouseObservation::DistributedRegression(row) => (SubjectKind::Query, row.family.clone()),
        ClickHouseObservation::ExecutionPressure(row) => (SubjectKind::Query, row.family.clone()),
        ClickHouseObservation::ViewEvent(row) => (SubjectKind::Table, row.view_name.clone()),
        _ => (SubjectKind::Table, format!("{database}.{}", label("table"))),
    };
    let mut result = finding("clickhouse-health", &case.key, Category::Maintenance, subject(kind, &subject_name));
    if kind == SubjectKind::Query
        && let Some(query) = snapshot
            .workload
            .as_ref()
            .and_then(|workload| workload.queries.iter().find(|query| query.query_hash.as_ref() == Some(&subject_name)))
    {
        result.queries.push(culprit_core::QueryRef { id: query.id.clone(), plan_node: None, note: None });
    }
    result.title = case.incident.title();
    result.summary = case.point.summary();
    if case.incident == ClickHouseIncident::PartsLimit {
        for minute in culprit_core::facts::clickhouse::observations(snapshot)
            .filter_map(|point| match point {
                ClickHouseObservation::PartsMinute(row) if case.point.preceding_parts(row) => Some(row),
                _ => None,
            })
            .take(5)
        {
            result.caveats.push(minute.summary());
        }
    }
    if let ClickHouseObservation::Replica(replica) = case.point
        && let Some(task) = replica.oldest_postponement(culprit_core::facts::clickhouse::observations(snapshot))
    {
        result.caveats.push(task.postponement_summary());
    }
    if matches!(case.incident, ClickHouseIncident::MemoryLimit | ClickHouseIncident::Timeout) {
        result.caveats.extend(
            culprit_core::facts::clickhouse::observations(snapshot)
                .filter_map(|other| case.point.resource_context(other)),
        );
    }
    result.confidence = Confidence::High;
    result.severity = case.severity();
    if case.observations > 1 {
        result.summary = t!(
            "provider.clickhouse.repeated",
            example = result.summary,
            observations = culprit_core::format::count(case.observations as f64)
        );
    }
    // Compressed counts order repeated captures without letting one noisy source dominate severity.
    result.impact.score = base_score(result.severity)
        + (case.observations as f64).log2().min(8.)
        + (case.failed_elapsed_ms as f64 / 1000.).ln_1p().min(8.);
    result.fix = Some(Fix { summary: case.incident.followup(), sql: None, cost: None });
    result.verify = vec![t!("provider.clickhouse.verify", node = node)];
    result
}
