//! Native YugabyteDB observations and their archived measurement scopes.
use crate::family::maintenance_command::MaintenanceCommand;
use culprit_model::dialect::GrammarProfile;
use culprit_model::i18n::ReportText;
use culprit_model::{
    Counter, LocalizedText, MeasurementScope, ObservationBounds, Result, plan::digest, waits::ActivityHistory,
};
use culprit_model::{Error, locate_error};
use culprit_protocol::reports::maintenance_progress_report::MaintenanceProgressEntry;
use culprit_protocol::{CollectionStop, CollectionTarget, SourcePartition, redact::FactShareDisposition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::maintenance_progress::YsqlMaintenanceProgressObservation;
use culprit_yugabyte_portable::reports::{
    MemoryLimit, NodeResource, NodeResources, ProcessMemory, QueryTermination, TerminationHistory, TerminationReason,
};

pub mod incidents;

type SensitiveVisitor<'a> = dyn FnMut(culprit_model::SensitiveKind, &str) + 'a;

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
            && culprit_model::parse_utc_instant(&self.ended_at).is_ok()
            && self.started_at.as_deref().is_none_or(|start| ObservationBounds::new(start, &self.ended_at).is_some())
    }

    pub fn fits_capture<D>(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
        snapshot: &culprit_protocol::StateSnapshotDescription<culprit_protocol::DatasetFields<D>>,
    ) -> bool {
        matches!(snapshot.dataset, culprit_protocol::DatasetFields::Operational)
            && self.fits_node(target, partition, source, &snapshot.observed_until)
    }

    fn fits_node(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
        observed_until: &str,
    ) -> bool {
        self.is_valid()
            && target.engine() == culprit_yugabyte_portable::ID
            && target.database().is_some()
            && *partition == SourcePartition::Target
            && ysql_operational_node(source) == Some(self.node.as_str())
            && ObservationBounds::new(&self.ended_at, observed_until).is_some()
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
        self.fits_node(target, partition, source, observed_until)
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
    pub fn singleton_envelope(
        &self,
        maintenance_source: impl FnOnce(&Read) -> &str,
    ) -> Option<(&str, culprit_model::MeasurementScope)> {
        use culprit_model::MeasurementScope;
        match self {
            Self::ActivityHistory(_) => {
                Some((crate::DocdbRead::ActivityHistory.source().name, MeasurementScope::Database))
            }
            Self::TerminationHistory(_) => {
                Some((crate::DocdbRead::Terminations.source().name, MeasurementScope::Server))
            }
            Self::NodeResources(_) => Some((crate::DocdbRead::NodeResources.source().name, MeasurementScope::Server)),
            Self::MaintenanceProgressRead(v) => Some((maintenance_source(v), MeasurementScope::Database)),
            Self::Termination(_) | Self::MaintenanceProgress(_) => None,
        }
    }

    pub fn maintenance_progress(&self) -> Option<&Read> {
        match self {
            Self::MaintenanceProgressRead(v) => Some(v.as_ref()),
            _ => None,
        }
    }

    pub fn maintenance_progress_mut(&mut self) -> Option<&mut Read> {
        match self {
            Self::MaintenanceProgressRead(v) => Some(v.as_mut()),
            _ => None,
        }
    }

    pub fn snapshot_disposition(&self) -> FactShareDisposition {
        match self {
            Self::Termination(_) | Self::MaintenanceProgress(_) => FactShareDisposition::OutsideSnapshot,
            Self::ActivityHistory(_)
            | Self::TerminationHistory(_)
            | Self::NodeResources(_)
            | Self::MaintenanceProgressRead(_) => FactShareDisposition::Keep,
        }
    }

    pub fn commit_context_summary(&self) -> Option<ReportText> {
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

    pub fn maintenance_progress_entry<Wait>(
        &self,
        limitations: &mut Vec<String>,
    ) -> culprit_model::Result<MaintenanceProgressEntry<MaintenanceCommand, Wait>> {
        let row = self
            .maintenance_point()
            .ok_or_else(|| locate_error!(Error::invalid(culprit_model::t!("view.maintenance_progress.invalid"))))?;
        let entry = row.entry()?;
        Self::collect_maintenance_limitations([self], limitations);
        Ok(entry)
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

    /// The facts of a shared copy. A source and a memory tracker without a recipe hold the name YugabyteDB gives them.
    pub fn redact_presentation(&mut self, grammar: &GrammarProfile, lookup: &culprit_model::StampLookup<'_>) {
        let share_name = |name: &mut LocalizedText| {
            if name.source().is_some() {
                name.share(grammar);
            }
        };
        let share_notes = |notes: &mut [LocalizedText]| {
            for note in notes {
                note.share(grammar);
            }
        };
        let mask_node = |node: &str| lookup.mask(culprit_model::SensitiveKind::Node, node);
        match self {
            Self::NodeResources(resources) => {
                share_name(&mut resources.source);
                share_notes(&mut resources.notes);
                for node in &mut resources.nodes {
                    node.node = mask_node(&node.node);
                    if let Some(memory) = &mut node.process_memory {
                        share_name(&mut memory.name);
                    }
                }
            }
            Self::ActivityHistory(history) => {
                share_name(&mut history.period.source);
                share_notes(&mut history.period.notes);
                for node in &mut history.period.nodes {
                    *node = mask_node(node);
                }
                for event in &mut history.events {
                    event.node = event.node.as_deref().map(mask_node);
                }
            }
            Self::TerminationHistory(history) => {
                share_name(&mut history.source);
                history.visibility.share(grammar);
                share_notes(&mut history.notes);
                for node in &mut history.nodes {
                    *node = mask_node(node);
                }
                for event in &mut history.events {
                    event.node = event.node.as_deref().map(mask_node);
                }
            }
            Self::Termination(_) | Self::MaintenanceProgress(_) | Self::MaintenanceProgressRead(_) => {}
        }
    }

    /// Visit every sensitive node and message scope so workspace ingress stamps the exact set.
    pub fn visit_sensitive(&self, visit: &mut SensitiveVisitor<'_>) {
        use culprit_model::redact::visit_localized_text;
        match self {
            Self::NodeResources(resources) => {
                visit_localized_text(&resources.source, visit);
                for note in &resources.notes {
                    visit_localized_text(note, visit);
                }
                for node in &resources.nodes {
                    visit(culprit_model::SensitiveKind::Node, &node.node);
                    if let Some(memory) = &node.process_memory {
                        visit_localized_text(&memory.name, visit);
                    }
                }
            }
            Self::ActivityHistory(history) => {
                visit_localized_text(&history.period.source, visit);
                for note in &history.period.notes {
                    visit_localized_text(note, visit);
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
                visit_localized_text(&history.source, visit);
                visit_localized_text(&history.visibility, visit);
                for note in &history.notes {
                    visit_localized_text(note, visit);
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
            Self::Termination(_) | Self::MaintenanceProgress(_) | Self::MaintenanceProgressRead(_) => {}
        }
    }
}

impl<Read> culprit_protocol::SamplePayload for YugabyteFact<Read> {
    fn sample_scope(&self) -> MeasurementScope {
        match self {
            Self::Termination(point) => point.measurement_scope(),
            _ => MeasurementScope::Database,
        }
    }

    fn valid_sample_from(&self, source: &str) -> bool {
        match self {
            Self::Termination(point) => source == YB_TERMINATED_QUERIES_SOURCE && point.is_valid(),
            Self::MaintenanceProgress(point) => point.is_valid(),
            Self::ActivityHistory(_)
            | Self::TerminationHistory(_)
            | Self::NodeResources(_)
            | Self::MaintenanceProgressRead(_) => false,
        }
    }

    fn matches_sample_key(&self, key: &str) -> bool {
        match self {
            Self::Termination(point) => point.key().is_ok_and(|expected| expected == key),
            Self::MaintenanceProgress(point) => point.key().is_ok_and(|expected| expected == key),
            _ => false,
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
        use culprit_protocol::SamplePayload;
        assert_eq!(replayed.sample_scope(), MeasurementScope::Node);
        assert!(replayed.matches_sample_key(key));
        assert!(replayed.valid_sample_from(YB_TERMINATED_QUERIES_SOURCE));
        assert!(!replayed.valid_sample_from(YB_SERVERS_METRICS_SOURCE));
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
