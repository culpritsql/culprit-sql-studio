//! Native YugabyteDB observations and their archived measurement scopes.
use chrono::DateTime;
use culprit_model::{
    Counter, LocalizedText, MeasurementScope, ObservationBounds, Result, plan::digest, waits::ActivityHistory,
    workload::CounterScope,
};
use culprit_protocol::{CollectionStop, CollectionTarget, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{docdb::TerminationReason, maintenance_progress::YsqlMaintenanceProgressObservation};

pub mod incidents;

/// Shared node measurements, separate from the selected database's pressure signals and workload period.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
pub struct NodeResources {
    pub source: LocalizedText,
    pub observed_from: String,
    pub observed_until: String,
    pub nodes_expected: Option<usize>,
    pub partial: bool,
    pub notes: Vec<LocalizedText>,
    pub nodes: Vec<NodeResource>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct NodeResource {
    pub node: String,
    pub available: bool,
    pub cpu_user_fraction: Option<f64>,
    pub cpu_system_fraction: Option<f64>,
    pub host_memory_total_bytes: Option<f64>,
    pub host_memory_available_bytes: Option<f64>,
    pub host_memory_free_bytes: Option<f64>,
    pub process_memory: Option<ProcessMemory>,
}

/// A process's tracked allocation; it is not necessarily RSS or the memory of SQL backend processes.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ProcessMemory {
    pub name: LocalizedText,
    pub tracked_bytes: Option<f64>,
    pub hard_limit: Option<MemoryLimit>,
    pub soft_limit: Option<MemoryLimit>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq)]
#[serde(tag = "kind", content = "bytes", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum MemoryLimit {
    Unlimited,
    Bytes(f64),
}

/// An evictable native buffer of unexpected terminations. It has no complete failure count or workload denominator.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
pub struct TerminationHistory {
    pub source: LocalizedText,
    pub requested_start: String,
    pub requested_end: String,
    pub scope: CounterScope,
    pub nodes: Vec<String>,
    pub visibility: LocalizedText,
    pub partial: bool,
    pub notes: Vec<LocalizedText>,
    pub events: Vec<QueryTermination>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct QueryTermination {
    pub query_id: Option<String>,
    pub node: Option<String>,
    pub started_at: Option<String>,
    pub ended_at: String,
    pub reason: TerminationReason,
}

pub const YSQL_OPERATIONAL_SOURCE_PREFIX: &str = "ysql-operational-";
pub const YB_TERMINATED_QUERIES_SOURCE: &str = "yb_terminated_queries";
pub const YB_SERVERS_METRICS_SOURCE: &str = "yb_servers_metrics";

pub fn ysql_operational_source(node: &str) -> String {
    format!("{YSQL_OPERATIONAL_SOURCE_PREFIX}{node}")
}

pub fn ysql_operational_node(source: &str) -> Option<&str> {
    source.strip_prefix(YSQL_OPERATIONAL_SOURCE_PREFIX).filter(|node| crate::statements::node_member(node).is_some())
}

/// One retained query-termination record from `pg_catalog.yb_terminated_queries` on a specific YSQL node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
pub struct YsqlTerminationObservation {
    pub node: String,
    pub database_oid: u32,
    pub emitter_node: Option<String>,
    pub query_id: Option<String>,
    pub started_at: Option<String>,
    pub ended_at: String,
    pub reason: TerminationReason,
    pub history_complete: bool,
}

impl YsqlTerminationObservation {
    /// Retain the selected local record without treating an evictable history as a complete log.
    pub fn from_local_event(node: &str, database_oid: u32, event: QueryTermination) -> Result<Self> {
        let observation = Self {
            node: node.into(),
            database_oid,
            emitter_node: event.node,
            query_id: event.query_id,
            started_at: event.started_at,
            ended_at: event.ended_at,
            reason: event.reason,
            history_complete: false,
        };
        observation.is_valid().then_some(observation).ok_or_else(|| CollectionStop::InvalidPage.error())
    }

    pub fn key(&self) -> Result<String> {
        let bytes = serde_json::to_vec(&(
            "ysql-termination-v1",
            &self.node,
            self.database_oid,
            &self.emitter_node,
            &self.query_id,
            &self.started_at,
            &self.ended_at,
            self.reason,
        ))
        .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        Ok(digest(&bytes))
    }

    pub fn is_valid(&self) -> bool {
        crate::statements::node_member(&self.node).is_some()
            && self.database_oid > 0
            && self.emitter_node.as_deref().is_none_or(|emitter| !emitter.is_empty() && emitter.len() <= 128)
            && self.query_id.as_deref().is_none_or(|query| !query.is_empty() && query.len() <= 128)
            && self.ended_at.len() <= 64
            && DateTime::parse_from_rfc3339(&self.ended_at).is_ok()
            && self.started_at.as_deref().is_none_or(|start| ObservationBounds::new(start, &self.ended_at).is_some())
    }

    pub fn fits_capture(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
        observed_until: Option<&str>,
    ) -> bool {
        self.is_valid()
            && target.engine() == culprit_yugabyte_portable::ID
            && target.database().is_some()
            && *partition == SourcePartition::Target
            && ysql_operational_node(source) == Some(self.node.as_str())
            && observed_until.is_some_and(|until| ObservationBounds::new(&self.ended_at, until).is_some())
    }

    pub fn measurement_scope(&self) -> MeasurementScope {
        MeasurementScope::Node
    }

    pub fn confirms_local_termination(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
        observed_until: &str,
    ) -> bool {
        self.fits_capture(target, partition, source, Some(observed_until))
            && self.emitter_node.as_deref() == Some(self.node.as_str())
    }
}

pub fn memory_limit(value: Option<&str>, partial: &mut bool) -> Option<MemoryLimit> {
    match value {
        Some("-1") => Some(MemoryLimit::Unlimited),
        value => {
            let bytes = value.and_then(|value| Counter::parse(value).ok()).map(|value| value.get() as f64);
            *partial |= bytes.is_none();
            bytes.map(MemoryLimit::Bytes)
        }
    }
}

pub fn unavailable_node(node: String) -> NodeResource {
    NodeResource {
        node,
        available: false,
        cpu_user_fraction: None,
        cpu_system_fraction: None,
        host_memory_total_bytes: None,
        host_memory_available_bytes: None,
        host_memory_free_bytes: None,
        process_memory: None,
    }
}

pub fn project_resources(row: &crate::docdb::NodeResourceRow, partial: &mut bool) -> NodeResource {
    let mut entry = unavailable_node(row.uuid.as_str().to_owned());
    if row.status != "OK" {
        *partial = true;
        return entry;
    }
    let bytes = |value: Option<Counter>| value.map(|value| value.get() as f64);
    entry.cpu_user_fraction = row.cpu_user;
    entry.cpu_system_fraction = row.cpu_system;
    entry.host_memory_total_bytes = bytes(row.total);
    entry.host_memory_available_bytes = bytes(row.available);
    entry.host_memory_free_bytes = bytes(row.free);
    let tracked_bytes = bytes(row.tracked);
    *partial |= [
        entry.cpu_user_fraction,
        entry.cpu_system_fraction,
        entry.host_memory_total_bytes,
        entry.host_memory_available_bytes,
        entry.host_memory_free_bytes,
        tracked_bytes,
    ]
    .iter()
    .any(Option::is_none);
    entry.available = entry.cpu_user_fraction.is_some()
        || entry.cpu_system_fraction.is_some()
        || entry.host_memory_total_bytes.is_some()
        || tracked_bytes.is_some();
    let name = culprit_model::message!("provider.yugabyte.resources.root_tracker");
    entry.process_memory = Some(ProcessMemory {
        name: LocalizedText::new(name),
        tracked_bytes,
        hard_limit: memory_limit(row.hard_limit.as_deref(), partial),
        soft_limit: memory_limit(row.soft_limit.as_deref(), partial),
    });
    entry
}

/// Closed catalog of YugabyteDB facts across live scans, captures, and warehouse storage.
#[derive(serde::Serialize, serde::Deserialize, ts_rs::TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
pub enum YugabyteFact<Read> {
    #[serde(rename = "ysql-termination")]
    Termination(Box<YsqlTerminationObservation>),
    MaintenanceProgress(Box<YsqlMaintenanceProgressObservation>),
    ActivityHistory(Box<ActivityHistory>),
    TerminationHistory(Box<TerminationHistory>),
    NodeResources(Box<NodeResources>),
    MaintenanceProgressRead(Box<Read>),
}

impl<Read> YugabyteFact<Read> {
    pub fn is_valid_sample(&self) -> bool {
        match self {
            Self::Termination(point) => point.is_valid(),
            Self::MaintenanceProgress(point) => point.is_valid(),
            Self::ActivityHistory(_)
            | Self::TerminationHistory(_)
            | Self::NodeResources(_)
            | Self::MaintenanceProgressRead(_) => false,
        }
    }

    pub fn matches_sample_key(&self, key: &str) -> bool {
        match self {
            Self::Termination(point) => point.key().is_ok_and(|expected| expected == key),
            Self::MaintenanceProgress(point) => point.key().is_ok_and(|expected| expected == key),
            _ => false,
        }
    }

    pub fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::Termination(_) => source == YB_TERMINATED_QUERIES_SOURCE,
            Self::MaintenanceProgress(point) => point.is_valid(),
            _ => false,
        }
    }

    pub fn default_sample_scope(&self) -> MeasurementScope {
        match self {
            Self::Termination(_) => MeasurementScope::Server,
            _ => MeasurementScope::Database,
        }
    }

    pub fn is_operational_health(&self) -> bool {
        false
    }

    pub fn commit_context_summary(&self) -> Option<String> {
        matches!(self, Self::MaintenanceProgress(_)).then(crate::maintenance_progress::commit_context)
    }

    pub fn render_messages(&mut self) {
        match self {
            Self::NodeResources(resources) => {
                resources.source.render();
                resources.notes.iter_mut().for_each(LocalizedText::render);
                for memory in resources.nodes.iter_mut().filter_map(|node| node.process_memory.as_mut()) {
                    memory.name.render();
                }
            }
            Self::ActivityHistory(history) => {
                history.period.source.render();
                history.period.notes.iter_mut().for_each(LocalizedText::render);
            }
            Self::TerminationHistory(history) => {
                history.source.render();
                history.visibility.render();
                history.notes.iter_mut().for_each(LocalizedText::render);
            }
            _ => {}
        }
    }

    pub fn clear_recorded_text(&mut self) {
        match self {
            Self::NodeResources(resources) => {
                resources.source.clear_rendered();
                resources.notes.iter_mut().for_each(LocalizedText::clear_rendered);
                for memory in resources.nodes.iter_mut().filter_map(|node| node.process_memory.as_mut()) {
                    memory.name.clear_rendered();
                }
            }
            Self::ActivityHistory(history) => {
                history.period.source.clear_rendered();
                history.period.notes.iter_mut().for_each(LocalizedText::clear_rendered);
            }
            Self::TerminationHistory(history) => {
                history.source.clear_rendered();
                history.visibility.clear_rendered();
                history.notes.iter_mut().for_each(LocalizedText::clear_rendered);
            }
            _ => {}
        }
    }

    pub fn maintenance_point(&self) -> Option<&YsqlMaintenanceProgressObservation> {
        match self {
            Self::MaintenanceProgress(point) => Some(point),
            _ => None,
        }
    }

    pub fn is_commit_observation(&self) -> bool {
        self.maintenance_point().is_some()
    }

    pub fn collect_maintenance_limitations<'a>(facts: impl IntoIterator<Item = &'a Self>, limitations: &mut Vec<String>)
    where
        Self: 'a,
    {
        if facts.into_iter().any(|fact| fact.maintenance_point().is_some()) {
            limitations.push(crate::maintenance_progress::limitation());
        }
    }

    /// Mask node and display context without rewriting the native original.
    pub fn redact_presentation(
        &mut self,
        redact_scoped_message: &dyn Fn(&mut culprit_model::i18n::Message),
        lookup: &culprit_model::StampLookup<'_>,
    ) {
        let mask_node = |node: &str| lookup.mask(culprit_model::SensitiveKind::Node, node);
        match self {
            Self::NodeResources(resources) => {
                resources.source.redact(redact_scoped_message);
                for note in &mut resources.notes {
                    note.redact(redact_scoped_message);
                }
                for node in &mut resources.nodes {
                    node.node = mask_node(&node.node);
                    if let Some(memory) = &mut node.process_memory {
                        memory.name.redact(redact_scoped_message);
                    }
                }
            }
            Self::ActivityHistory(history) => {
                history.period.source.redact(redact_scoped_message);
                for note in &mut history.period.notes {
                    note.redact(redact_scoped_message);
                }
                for node in &mut history.period.nodes {
                    *node = mask_node(node);
                }
                for event in &mut history.events {
                    event.node = event.node.as_deref().map(mask_node);
                }
            }
            Self::TerminationHistory(history) => {
                history.source.redact(redact_scoped_message);
                history.visibility.redact(redact_scoped_message);
                for note in &mut history.notes {
                    note.redact(redact_scoped_message);
                }
                for node in &mut history.nodes {
                    *node = mask_node(node);
                }
                for event in &mut history.events {
                    event.node = event.node.as_deref().map(mask_node);
                }
            }
            _ => {}
        }
    }

    /// Visit every sensitive node and message scope so workspace ingress stamps the exact set.
    pub fn visit_sensitive(
        &self,
        visit_message: &dyn Fn(&culprit_model::i18n::Message, &mut dyn FnMut(culprit_model::SensitiveKind, &str)),
        visit: &mut dyn FnMut(culprit_model::SensitiveKind, &str),
    ) {
        let visit_text = |text: &culprit_model::LocalizedText,
                          visit: &mut dyn FnMut(culprit_model::SensitiveKind, &str)| {
            if let Some(source) = text.source() {
                visit_message(source, visit);
            } else {
                let raw = culprit_model::i18n::Message::Text { text: text.text().to_owned() };
                visit_message(&raw, visit);
            }
        };
        match self {
            Self::NodeResources(resources) => {
                visit_text(&resources.source, visit);
                for note in &resources.notes {
                    visit_text(note, visit);
                }
                for node in &resources.nodes {
                    visit(culprit_model::SensitiveKind::Node, &node.node);
                    if let Some(memory) = &node.process_memory {
                        visit_text(&memory.name, visit);
                    }
                }
            }
            Self::ActivityHistory(history) => {
                visit_text(&history.period.source, visit);
                for note in &history.period.notes {
                    visit_text(note, visit);
                }
                for node in &history.period.nodes {
                    visit(culprit_model::SensitiveKind::Node, node);
                }
                for event in &history.events {
                    if let Some(node) = &event.node {
                        visit(culprit_model::SensitiveKind::Node, node);
                    }
                }
            }
            Self::TerminationHistory(history) => {
                visit_text(&history.source, visit);
                visit_text(&history.visibility, visit);
                for note in &history.notes {
                    visit_text(note, visit);
                }
                for node in &history.nodes {
                    visit(culprit_model::SensitiveKind::Node, node);
                }
                for event in &history.events {
                    if let Some(node) = &event.node {
                        visit(culprit_model::SensitiveKind::Node, node);
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: &str = "0123456789abcdef0123456789abcdef";
    const ENDED: &str = "2026-01-02T03:04:05Z";

    fn local_event() -> QueryTermination {
        QueryTermination {
            query_id: Some("42".into()),
            node: None,
            started_at: None,
            ended_at: ENDED.into(),
            reason: TerminationReason::TempFileLimit,
        }
    }

    #[test]
    fn retained_termination_keeps_its_native_identity_and_wire_tag() {
        let row = YsqlTerminationObservation::from_local_event(NODE, 13, local_event()).unwrap();
        let key = "624fb68542cf95720cf1445f2a4e16a4d493d6d389d4804ada2db84de6ba638d";
        assert_eq!(row.key().unwrap(), key);
        assert!(!row.history_complete, "the native buffer can evict records");
        let fact = YugabyteFact::<()>::Termination(Box::new(row));
        let wire = serde_json::to_string(&fact).unwrap();
        assert_eq!(
            wire,
            concat!(
                r#"{"kind":"ysql-termination","data":{"node":"0123456789abcdef0123456789abcdef","database_oid":13,"#,
                r#""emitter_node":null,"query_id":"42","started_at":null,"ended_at":"2026-01-02T03:04:05Z","#,
                r#""reason":"temp-file-limit","history_complete":false}}"#,
            ),
        );
        let replayed: YugabyteFact<()> = serde_json::from_str(&wire).unwrap();
        assert!(replayed.matches_sample_key(key));
        assert!(replayed.matches_sample_source(YB_TERMINATED_QUERIES_SOURCE));
        assert!(!replayed.matches_sample_source(YB_SERVERS_METRICS_SOURCE));
        assert!(!replayed.is_operational_health());
        assert!(replayed.commit_context_summary().is_none());

        let maintenance: YugabyteFact<()> =
            YugabyteFact::MaintenanceProgress(Box::new(YsqlMaintenanceProgressObservation {
                observed_at: ENDED.into(),
                actor: culprit_model::ActivityKey {
                    session: culprit_model::NativeActivityIdentity { id: "42".into(), generation: ENDED.into() },
                    request: None,
                    transaction: None,
                },
                statement: None,
                database_oid: "16384".into(),
                relation_oid: "16385".into(),
                index_oid: Some("16386".into()),
                command: crate::family::maintenance_command::MaintenanceCommand::CreateIndex,
                phase: "backfilling".into(),
                progress: Box::default(),
            }));
        assert_eq!(maintenance.commit_context_summary(), Some(crate::maintenance_progress::commit_context()));
    }

    #[test]
    fn local_termination_rejects_an_invalid_member_database_and_reversed_native_clock() {
        assert!(YsqlTerminationObservation::from_local_event(&"0".repeat(32), 13, local_event()).is_err());
        assert!(YsqlTerminationObservation::from_local_event(NODE, 0, local_event()).is_err());
        let mut event = local_event();
        event.started_at = Some("2026-01-02T03:04:06Z".into());
        assert!(YsqlTerminationObservation::from_local_event(NODE, 13, event).is_err());
    }

    #[test]
    fn yugabyte_commit_observation_and_maintenance_limitations_require_maintenance_progress_variant() {
        let termination = YugabyteFact::<()>::Termination(Box::new(
            YsqlTerminationObservation::from_local_event(NODE, 13, local_event()).unwrap(),
        ));
        let maintenance = YugabyteFact::<()>::MaintenanceProgress(Box::new(YsqlMaintenanceProgressObservation {
            observed_at: ENDED.into(),
            actor: culprit_model::ActivityKey {
                session: culprit_model::NativeActivityIdentity { id: "7".into(), generation: "g1".into() },
                request: None,
                transaction: None,
            },
            statement: None,
            database_oid: "13".into(),
            relation_oid: "100".into(),
            index_oid: Some("101".into()),
            command: crate::family::maintenance_command::MaintenanceCommand::CreateIndex,
            phase: "backfilling".into(),
            progress: Default::default(),
        }));

        assert!(!termination.is_commit_observation());
        assert!(maintenance.is_commit_observation());

        let mut none = Vec::new();
        YugabyteFact::<()>::collect_maintenance_limitations([&termination], &mut none);
        assert!(none.is_empty());

        let mut once = Vec::new();
        YugabyteFact::<()>::collect_maintenance_limitations([&termination, &maintenance, &maintenance], &mut once);
        assert_eq!(once, vec![crate::maintenance_progress::limitation()]);
    }
}
