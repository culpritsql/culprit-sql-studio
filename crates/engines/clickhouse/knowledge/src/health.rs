//! Health verdicts and native dashboard contributions shared by capture and replay.
use culprit_model::{i18n::ReportText, message};
pub mod check;
pub mod original;

use culprit_check_kit::request_work::RequestWorkDetails;
use culprit_model::{Metric, Severity, SourceOutcome, SourceState, format, t};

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

struct Case<'a> {
    point: &'a ClickHouseObservation,
    incident: ClickHouseIncident,
    key: String,
    observations: usize,
    failed_elapsed_ms: u64,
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

pub fn operational_dashboard<'a>(
    points: impl IntoIterator<Item = &'a ClickHouseObservation>,
    sources: &[SourceOutcome],
    worst_finding: Option<(Severity, &str)>,
    family: &str,
) -> (DashboardTile, DashboardTile) {
    use culprit_model::coverage::source_outcome;
    let health = dashboard_health(worst_finding, |name| source_outcome(sources, name).map(|outcome| outcome.state));
    let replication = dashboard_replication(points, source_outcome(sources, source_id::CLICKHOUSE_REPLICAS), family);
    (health, replication)
}

fn dashboard_health(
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

fn dashboard_replication<'a>(
    points: impl IntoIterator<Item = &'a ClickHouseObservation>,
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
    pub observation_key: String,
    pub title: Option<String>,
    pub details: RequestWorkDetails,
}

pub fn word_request_work(row: &CurrentRequestWork) -> culprit_model::Result<RequestWorkWords> {
    use culprit_model::catalog_key;
    let observation_key = row.key()?;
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
    .filter_map(|(key, value)| value.map(|value| Metric::said_text(key, format::digits(value.get().to_string()))))
    .collect();
    Ok(RequestWorkWords {
        observation_key,
        title: row
            .actor
            .request
            .as_ref()
            .map(|request| t!("view.current_request_work.clickhouse.query", request = &request.id)),
        details: RequestWorkDetails {
            explanation: ReportText::from(message!("view.current_request_work.clickhouse.observed")),
            metrics,
            investigation: ReportText::from(message!("view.current_request_work.clickhouse.investigate")),
            verify: ReportText::from(message!("view.current_request_work.clickhouse.verify")),
        },
    })
}
