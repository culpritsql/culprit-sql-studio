//! Import documents for existing Grafana installations. Adapters own their query syntax.
use super::*;
use crate::analytical::{
    arrivals::{BOTH_TIMES_AFTER_SECONDS, NEWS_HOURS},
    ranked_answers::MOST_NEW_CASES,
    source_rhythm,
};
use culprit_model::locate_error;
use culprit_model::t;
use serde_json::{Value, json};

pub const DASHBOARD_ROW_LIMIT: u32 = 501;
pub const ALERT_ROW_LIMIT: u32 = 10_000;
pub const QUERY_RESULT_BYTES: u32 = 8 * 1024 * 1024;
const NOTIFICATION_WINDOW_SECONDS: u32 = 5 * 60;
pub const QUERY_TIMEOUT_SECONDS: u32 = 30;
pub const OBSERVATION_MAX_AGE_SECONDS: u32 = 30 * 60;

/// These states of the status raise no alarm. What an analysis couldn't judge stays visible in its row, and a database that
/// nobody has read for a week isn't news. An incident without its first revision has an alarm of its own that names it,
/// and the state about it would never end.
pub const QUIET_STATES: [&str; 4] = ["observed", "partial", "no-longer-read", "first-observation-unavailable"];

/// What tells one incident from another in an alert, after the name of its database for whoever reads it. Neither another
/// analysis nor a later revision changes it, so an incident raises one alarm.
pub const INCIDENT_LABELS: [&str; 7] = [
    "ConnectionAlias",
    "ResourceId",
    "TargetId",
    "OriginalScopeId",
    "OriginalSource",
    "EpisodeId",
    "ControllerVersion",
];
/// Two more labels of an incident that was hours on its way, so that nobody takes it for one that begins now. They are
/// empty if it arrived soon. No later revision changes them either.
pub const LATE_LABELS: [&str; 2] = ["SeenFrom", "ArrivedAt"];
/// The label `Kind` of an incident that has its own alarm, and of the one alarm that counts the others.
pub const NAMED_INCIDENT: &str = "incident";
pub const OTHER_INCIDENTS: &str = "other-incidents";
/// The label `Kind` of the alarm for an incident that isn't told, because its first revision is missing or contradicts
/// another copy of it.
pub const HELD_BACK_INCIDENT: &str = "incident-held-back";

#[derive(Serialize)]
pub struct OperatorDeploymentAssets {
    /// Classic dashboard JSON. Import selects an existing data source once.
    pub dashboard: Value,
    /// Self-managed Grafana file provisioning. All rules begin paused; no notification routes are installed.
    pub alerts: Value,
}

#[derive(Clone, Copy)]
pub enum OperatorPanel {
    Resources,
    Collection,
    Availability,
    Incidents,
    History,
    Findings,
    Changes,
    Deadlocks,
}
impl OperatorPanel {
    pub const ALL: [Self; 8] = [
        Self::Resources,
        Self::Collection,
        Self::Availability,
        Self::Incidents,
        Self::History,
        Self::Findings,
        Self::Changes,
        Self::Deadlocks,
    ];
    fn id(self) -> u32 {
        match self {
            Self::Resources => 1,
            Self::Collection => 2,
            Self::Availability => 3,
            Self::Incidents => 4,
            Self::History => 5,
            Self::Findings => 6,
            Self::Changes => 7,
            Self::Deadlocks => 8,
        }
    }
    fn title(self) -> String {
        match self {
            Self::Resources => t!("query_helpers.operator.panel.resources"),
            Self::Collection => t!("query_helpers.operator.panel.collection"),
            Self::Availability => t!("query_helpers.operator.panel.availability"),
            Self::Incidents => t!("query_helpers.operator.panel.incidents"),
            Self::History => t!("query_helpers.operator.panel.history"),
            Self::Findings => t!("query_helpers.operator.panel.findings"),
            Self::Changes => t!("query_helpers.operator.panel.changes"),
            Self::Deadlocks => t!("query_helpers.operator.panel.deadlocks"),
        }
    }
    fn description(self) -> String {
        let limit = culprit_model::format::count(f64::from(DASHBOARD_ROW_LIMIT));
        match self {
            Self::Resources | Self::Incidents => t!("query_helpers.operator.panel.scope_note", limit = limit),
            Self::Collection => t!(
                "query_helpers.operator.panel.collection_note",
                limit = limit,
                days = source_rhythm::UNREAD_AFTER_DAYS
            ),
            Self::Availability => t!("query_helpers.operator.panel.availability_note", limit = limit),
            Self::History => t!("query_helpers.operator.panel.history_note", limit = limit),
            Self::Findings => t!("query_helpers.operator.panel.findings_note", limit = limit),
            Self::Changes => t!("query_helpers.operator.panel.changes_note", limit = limit),
            Self::Deadlocks => t!("query_helpers.operator.panel.deadlocks_note", limit = limit),
        }
    }
}

#[derive(Clone, Copy)]
pub enum OperatorAlert {
    /// A deadlock is an incident too, so it has no alarm of its own.
    IncidentRecorded,
    DataUnavailable,
}
impl OperatorAlert {
    const ALL: [Self; 2] = [Self::IncidentRecorded, Self::DataUnavailable];
    fn panel(self) -> OperatorPanel {
        match self {
            Self::IncidentRecorded => OperatorPanel::Incidents,
            Self::DataUnavailable => OperatorPanel::Availability,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::IncidentRecorded => "incident",
            Self::DataUnavailable => "coverage",
        }
    }
    /// A new incident is told at once. What's missing has been late for half an hour already, and that question reads
    /// the state of every source.
    const fn minutes_between_runs(self) -> u32 {
        match self {
            Self::IncidentRecorded => 1,
            Self::DataUnavailable => 5,
        }
    }
    /// How far back a run looks for what it tells. Only what is longer than the pause between two runs loses nothing.
    pub const fn looks_back_seconds(self) -> u32 {
        match self {
            Self::IncidentRecorded => NOTIFICATION_WINDOW_SECONDS,
            Self::DataUnavailable => NEWS_HOURS * 3600,
        }
    }
    fn title(self) -> String {
        match self {
            Self::IncidentRecorded => t!("query_helpers.operator.alert.incident"),
            Self::DataUnavailable => t!("query_helpers.operator.alert.coverage"),
        }
    }
    fn description(self) -> String {
        match self {
            Self::IncidentRecorded => t!(
                "query_helpers.operator.alert.incident_note",
                minutes = NOTIFICATION_WINDOW_SECONDS / 60,
                count = MOST_NEW_CASES,
                late = BOTH_TIMES_AFTER_SECONDS / 60,
                hours = NEWS_HOURS
            ),
            Self::DataUnavailable => t!(
                "query_helpers.operator.alert.coverage_note",
                minutes = OBSERVATION_MAX_AGE_SECONDS / 60,
                times = source_rhythm::LATE_AFTER,
                hours = source_rhythm::LONGEST_DISTANCE_SECONDS / 3600,
                days = source_rhythm::UNREAD_AFTER_DAYS
            ),
        }
    }
}

/// Only the external document shape is shared. No adapter, credentials or rule execution lives here.
pub fn configured(
    binding: &QueryHelperBinding,
    plugin: &str,
    panel: impl Fn(OperatorPanel) -> Value,
    alert: impl Fn(OperatorAlert) -> Value,
) -> Result<OperatorDeploymentAssets> {
    binding.validate()?;
    let id = identity(binding)?;
    Ok(OperatorDeploymentAssets {
        dashboard: dashboard(binding, plugin, &id, panel),
        alerts: alerts(binding, &id, alert)?,
    })
}
fn identity(binding: &QueryHelperBinding) -> Result<String> {
    // Reanalysis, later revisions and rules changes must not rename the installed notification rule.
    let bytes = serde_json::to_vec(&(
        "culprit-operator-pack-v1",
        &binding.contract_id,
        &binding.recovery_store_id,
        &binding.policy.name,
    ))
    .map_err(|_| locate_error!(invalid()))?;
    Ok(culprit_model::plan::digest(&bytes)[..16].to_string())
}
fn dashboard(binding: &QueryHelperBinding, plugin: &str, id: &str, query: impl Fn(OperatorPanel) -> Value) -> Value {
    let datasource = json!({"type": plugin, "uid": "${DS_CULPRIT}"});
    let panels = OperatorPanel::ALL
        .iter()
        .enumerate()
        .map(|(index, kind)| {
            json!({
                "id": kind.id(), "type": "table", "title": kind.title(), "description": kind.description(),
                "datasource": datasource, "gridPos": {"x": 0, "y": index * 9, "w": 24, "h": 9},
                "targets": [query(*kind)], "options": {"showHeader": true, "cellHeight": "sm"},
                "fieldConfig": {"defaults": {"custom": {"filterable": true}}, "overrides": []},
                "transformations": []
            })
        })
        .collect::<Vec<_>>();
    json!({
        "__inputs": [{"name": "DS_CULPRIT", "label": t!("query_helpers.operator.datasource"),
            "description": t!("query_helpers.operator.datasource_note"), "type": "datasource", "pluginId": plugin, "pluginName": plugin}],
        "id": null, "uid": format!("culprit-{id}"), "title": t!("query_helpers.operator.dashboard.title", name = &binding.policy.name),
        "description": t!("query_helpers.operator.dashboard.note"), "tags": ["culprit", "retained-evidence"], "timezone": "utc", "editable": true,
        "schemaVersion": 39, "version": 1, "refresh": "1m", "time": {"from": "now-6h", "to": "now"},
        "timepicker": {"refresh_intervals": ["1m", "5m", "15m", "1h"]}, "templating": {"list": []},
        "annotations": {"list": []}, "links": [], "panels": panels
    })
}
/// Grafana asks all rules of a group equally often, so each rule has a group of its own.
fn alerts(binding: &QueryHelperBinding, id: &str, query: impl Fn(OperatorAlert) -> Value) -> Result<Value> {
    let groups = OperatorAlert::ALL.iter().map(|kind| {
        let mut model = query(*kind);
        model.as_object_mut().ok_or_else(|| locate_error!(invalid()))?.insert("refId".into(), json!("A"));
        let rule = json!({
            "uid": format!("culprit-{id}-{}", kind.name()), "title": kind.title(), "condition": "C", "for": "0s", "isPaused": true,
            "noDataState": if matches!(kind, OperatorAlert::DataUnavailable) {"Alerting"} else {"OK"}, "execErrState": "Error",
            "data": [
                {"refId": "A", "relativeTimeRange": {"from": kind.looks_back_seconds(), "to": 0}, "datasourceUid": "REPLACE_WITH_EXISTING_DATASOURCE_UID", "model": model},
                {"refId": "C", "relativeTimeRange": {"from": 0, "to": 0}, "datasourceUid": "__expr__", "model": {
                    "refId": "C", "type": "threshold", "expression": "A", "conditions": [{"type": "query",
                        "evaluator": {"type": "gt", "params": [0]}, "operator": {"type": "and"},
                        "query": {"params": ["C"]}, "reducer": {"type": "last", "params": []}}],
                    "datasource": {"type": "__expr__", "uid": "__expr__"}}}
            ],
            "labels": {"culprit_policy": binding.policy.name, "culprit_notification": kind.name()},
            "annotations": {"summary": kind.title(), "description": kind.description()}, "dashboardUid": format!("culprit-{id}"), "panelId": kind.panel().id()
        });
        Ok(json!({"orgId": 1, "name": format!("culprit-{}-{}", binding.policy.name, kind.name()),
            "folder": t!("query_helpers.operator.folder"), "interval": format!("{}m", kind.minutes_between_runs()), "rules": [rule]}))
    }).collect::<Result<Vec<_>>>()?;
    Ok(json!({"apiVersion": 1, "groups": groups}))
}

#[cfg(test)]
mod tests;
