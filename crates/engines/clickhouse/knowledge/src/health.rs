//! Health verdicts and native dashboard contributions shared by capture and replay.
pub mod check;

use culprit_model::{Severity, SourceOutcome, SourceState, format, t, workload::Workload};

use crate::{
    evidence::{
        CLICKHOUSE_INCIDENT_SOURCES, ClickHouseIncident, ClickHouseInsertFailures, ClickHouseObservation,
        CurrentRequestWork,
    },
    reads::source_id,
};

pub const CHECK_ID: &str = "clickhouse-health";

pub fn title() -> String {
    t!("provider.clickhouse.check")
}

pub fn description() -> String {
    t!("provider.clickhouse.check_description")
}

pub struct Case<'a> {
    point: &'a ClickHouseObservation,
    incident: ClickHouseIncident,
    key: String,
    observations: usize,
    failed_elapsed_ms: u64,
}

impl Case<'_> {
    pub fn severity(&self) -> Severity {
        match self.incident {
            ClickHouseIncident::ReplicaReadOnly
            | ClickHouseIncident::ReplicaSessionExpired
            | ClickHouseIncident::DistributedSendBlocked => Severity::High,
            _ => Severity::Medium,
        }
    }

    pub fn incident(&self) -> ClickHouseIncident {
        self.incident
    }

    pub fn score(&self, base: f64) -> f64 {
        // Compressed counts order repeated captures without letting one noisy source dominate severity.
        base + (self.observations as f64).log2().min(8.) + (self.failed_elapsed_ms as f64 / 1000.).ln_1p().min(8.)
    }
}

pub fn cases(points: &[ClickHouseObservation]) -> Vec<Case<'_>> {
    group_incidents(points.iter())
}

fn group_incidents<'a>(points: impl Iterator<Item = &'a ClickHouseObservation> + Clone) -> Vec<Case<'a>> {
    let mut cases = std::collections::BTreeMap::new();
    let inserts = ClickHouseInsertFailures::from_capture(points.clone());
    for point in points {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subject {
    Query,
    Table,
}

/// Concrete wording and evidence. The report assembler attaches generic finding metadata and actions.
pub struct Words {
    pub key: String,
    pub subject: Subject,
    pub subject_name: String,
    pub query_id: Option<String>,
    pub severity: Severity,
    pub score: f64,
    pub title: String,
    pub summary: String,
    pub caveats: Vec<String>,
    pub followup: String,
    pub verify: String,
}

pub fn word(
    case: &Case<'_>,
    points: &[ClickHouseObservation],
    workload: Option<&Workload>,
    base_score: impl FnOnce(Severity) -> f64,
) -> Words {
    let identity = case.point.identity();
    let label = |key: &str| identity.qualifiers.get(key).map(String::as_str).unwrap_or_default();
    let node = label("node");
    let database = label("database");
    let (subject, subject_name) = match case.point {
        ClickHouseObservation::Failure(row) => (Subject::Query, row.family.clone()),
        ClickHouseObservation::DistributedRegression(row) => (Subject::Query, row.family.clone()),
        ClickHouseObservation::ExecutionPressure(row) => (Subject::Query, row.family.clone()),
        ClickHouseObservation::ViewEvent(row) => (Subject::Table, row.view_name.clone()),
        _ => (Subject::Table, format!("{database}.{}", label("table"))),
    };
    let query_id = if subject == Subject::Query {
        workload
            .and_then(|workload| workload.queries.iter().find(|query| query.query_hash.as_ref() == Some(&subject_name)))
            .map(|query| query.id.clone())
    } else {
        None
    };
    let mut caveats = Vec::new();
    if case.incident == ClickHouseIncident::PartsLimit {
        caveats.extend(
            points
                .iter()
                .filter_map(|point| match point {
                    ClickHouseObservation::PartsMinute(row) if case.point.preceding_parts(row) => Some(row.summary()),
                    _ => None,
                })
                .take(5),
        );
    }
    if let ClickHouseObservation::Replica(replica) = case.point
        && let Some(task) = replica.oldest_postponement(points.iter())
    {
        caveats.push(task.postponement_summary());
    }
    if matches!(case.incident, ClickHouseIncident::MemoryLimit | ClickHouseIncident::Timeout) {
        caveats.extend(points.iter().filter_map(|other| case.point.resource_context(other)));
    }
    let example = case.point.summary();
    let summary = if case.observations > 1 {
        t!("provider.clickhouse.repeated", example = example, observations = format::count(case.observations as f64))
    } else {
        example
    };
    Words {
        key: case.key.clone(),
        subject,
        subject_name,
        query_id,
        severity: case.severity(),
        score: case.score(base_score(case.severity())),
        title: case.incident.title(),
        summary,
        caveats,
        followup: case.incident.followup(),
        verify: t!("provider.clickhouse.verify", node = node),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DashboardStatus {
    Bad,
    Watch,
    Info,
    Unavailable,
}

pub struct DashboardTile {
    pub status: DashboardStatus,
    pub headline: String,
    pub detail: Option<String>,
}

fn complete(state: SourceState) -> bool {
    matches!(state, SourceState::Empty | SourceState::Collected)
}

pub fn dashboard_health(
    worst_finding: Option<(Severity, &str)>,
    source_state: impl Fn(&str) -> Option<SourceState>,
) -> DashboardTile {
    let total = CLICKHOUSE_INCIDENT_SOURCES.len();
    let covered = CLICKHOUSE_INCIDENT_SOURCES.iter().filter(|name| source_state(name).is_some_and(complete)).count();
    let (status, headline) = if let Some((severity, title)) = worst_finding {
        let status = match severity {
            Severity::High => DashboardStatus::Bad,
            Severity::Medium => DashboardStatus::Watch,
            Severity::Low => DashboardStatus::Info,
        };
        (status, title.to_string())
    } else if covered == total {
        (DashboardStatus::Info, t!("provider.clickhouse.health_observed"))
    } else {
        (DashboardStatus::Unavailable, t!("provider.clickhouse.health_partial"))
    };
    DashboardTile {
        status,
        headline,
        detail: Some(t!(
            "provider.clickhouse.health_coverage",
            sources = format::count(covered as f64),
            total = format::count(total as f64)
        )),
    }
}

pub fn dashboard_replication(
    points: &[ClickHouseObservation],
    outcome: Option<&SourceOutcome>,
    family: &str,
) -> DashboardTile {
    let outcome = outcome.filter(|outcome| outcome.source.as_str() == source_id::CLICKHOUSE_REPLICAS);
    let mut count = 0;
    let mut affected = 0;
    let mut queued = 0_u64;
    for point in points {
        if let ClickHouseObservation::Replica(replica) = point {
            count += 1;
            affected += usize::from(point.incident().is_some());
            queued = queued.saturating_add(replica.queue_size);
        }
    }
    let (status, headline) = if affected > 0 {
        (
            DashboardStatus::Watch,
            t!("provider.clickhouse.replication.faults", affected = format::count(affected as f64)),
        )
    } else if !outcome.is_some_and(|outcome| complete(outcome.state)) {
        (DashboardStatus::Unavailable, t!("view.dashboard.replication.unreadable", family = family))
    } else if count == 0 {
        (DashboardStatus::Info, t!("provider.clickhouse.replication.empty"))
    } else {
        (
            DashboardStatus::Info,
            t!(
                "provider.clickhouse.replication.observed",
                replicas = format::count(count as f64),
                queued = format::count(queued as f64)
            ),
        )
    };
    DashboardTile { status, headline, detail: outcome.and_then(|item| item.reason.as_ref()).map(ToString::to_string) }
}

pub struct RequestWorkWords {
    pub title: Option<String>,
    pub explanation: String,
    pub metrics: Vec<(culprit_model::i18n::CatalogKey<'static>, String)>,
    pub investigation: String,
    pub verify: String,
}

pub fn absent_request_work() -> String {
    t!("view.current_request_work.clickhouse.absent")
}

pub fn word_request_work(row: &CurrentRequestWork) -> RequestWorkWords {
    use culprit_model::catalog_key;
    let work = &row.work;
    let metrics = [
        (catalog_key!("view.current_request_work.clickhouse.memory"), work.memory_bytes),
        (catalog_key!("view.current_request_work.clickhouse.cpu"), work.cpu_us),
        (catalog_key!("view.current_request_work.clickhouse.read_rows"), Some(work.read_rows)),
        (catalog_key!("view.current_request_work.clickhouse.read_bytes"), Some(work.read_bytes)),
        (catalog_key!("view.current_request_work.clickhouse.written_rows"), Some(work.written_rows)),
        (catalog_key!("view.current_request_work.clickhouse.written_bytes"), Some(work.written_bytes)),
        (catalog_key!("view.current_request_work.clickhouse.elapsed"), Some(work.elapsed_us)),
    ]
    .into_iter()
    .filter_map(|(key, value)| value.map(|value| (key, format::digits(value.get().to_string()))))
    .collect();
    RequestWorkWords {
        title: row
            .actor
            .request
            .as_ref()
            .map(|request| t!("view.current_request_work.clickhouse.query", request = &request.id)),
        explanation: t!("view.current_request_work.clickhouse.observed"),
        metrics,
        investigation: t!("view.current_request_work.clickhouse.investigate"),
        verify: t!("view.current_request_work.clickhouse.verify"),
    }
}
