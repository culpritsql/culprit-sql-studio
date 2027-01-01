//! Native YugabyteDB observations and their archived measurement scopes.
use culprit_check_kit::{
    incident_limit::{Extent, FailureWeight},
    sections::failures::{FailureView, RecordedFailure},
};
use culprit_model::dialect::GrammarProfile;
use culprit_model::{
    Counter, LocalizedText, MeasurementScope, ObservationBounds, Result, hide_secrets, plan::digest,
    waits::ActivityHistory,
};
use culprit_protocol::{
    CollectionStop, CollectionTarget, SourcePartition,
    declared_reads::{ReadRow, RowsOfReads, Shared, Texts},
    source_observation::StateRead,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    capture_dataset::YugabyteCaptureDataset,
    family::server_log::words,
    maintenance_progress::YsqlMaintenanceProgressObservation,
    native_failures::{YugabyteLogFailureObservation, YugabyteLogFailuresSnapshot},
    node_work::NodeWork,
    reads::{Listed, every_read},
    source_question::YugabyteQuestion,
};
use culprit_yugabyte_portable::reports::{
    MemoryLimit, NodeResource, NodeResources, ProcessMemory, QueryTermination, TerminationHistory, TerminationReason,
};

pub mod ended_query;
pub mod incidents;
pub mod rows;
pub mod scan;

pub const YSQL_OPERATIONAL_SOURCE_PREFIX: &str = "ysql-operational-";
pub const YB_TERMINATED_QUERIES_SOURCE: &str = "yb_terminated_queries";
pub const YB_SERVERS_METRICS_SOURCE: &str = "yb_servers_metrics";
pub const YSQL_ASH_SOURCE: &str = "yb_active_session_history";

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
    /// The record as a scan's history has it.
    pub fn event(&self) -> QueryTermination {
        QueryTermination {
            query_id: self.query_id.clone(),
            node: self.emitter_node.clone(),
            started_at: self.started_at.clone(),
            ended_at: self.ended_at.clone(),
            reason: self.reason,
        }
    }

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

    /// A read keeps its rows while pages are still to come, and nobody knows its end then. The statement only asks for what
    /// ended before the read began.
    pub fn fits_read<D>(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
        read: StateRead<'_, culprit_protocol::DatasetFields<D>>,
    ) -> bool {
        matches!(read.dataset, culprit_protocol::DatasetFields::Operational)
            && self.fits_node(target, partition, source, read.observed_until.unwrap_or(read.observed_from))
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
    let hard_limit = memory_limit(row.hard_limit.as_deref(), partial);
    let soft_limit = memory_limit(row.soft_limit.as_deref(), partial);
    entry.process_memory = Some(root_tracker(tracked_bytes, hard_limit, soft_limit));
    entry
}

/// What the server's own process keeps, as it counts that itself.
pub fn root_tracker(
    tracked_bytes: Option<f64>,
    hard_limit: Option<MemoryLimit>,
    soft_limit: Option<MemoryLimit>,
) -> ProcessMemory {
    let name = LocalizedText::new(culprit_model::message!("provider.yugabyte.resources.root_tracker"));
    ProcessMemory { name, tracked_bytes, hard_limit, soft_limit }
}

macro_rules! declare_facts {
    (
        poll { $($poll:tt)* }
        shared { $($shared:tt)* }
        own { $($own:ident = $own_read:ty => $own_fact:ident($own_row:ty);)* }
        asked { $($asked:ident = $asked_read:ty => $asked_fact:ident($asked_row:ty);)* }
    ) => {
        /// Closed catalog of YugabyteDB facts across live scans, captures, and warehouse storage. The last ones are the rows of
        /// the datasets that only YugabyteDB has, from the table of its reads.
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
            LogFailures(Box<YugabyteLogFailuresSnapshot>),
            LoggedFailure(Box<YugabyteLogFailureObservation>),
            /// The capture answers this question.
            SourceQuestion(YugabyteQuestion),
            $($own_fact(Box<$own_row>),)*
            $($asked_fact(Box<$asked_row>),)*
        }

        culprit_protocol::rows_of_reads! {
            impl[Read] YugabyteFact<Read> {
                Termination of crate::reads::operational::Operational,
                MaintenanceProgress of crate::reads::progress::MaintenanceProgress,
                $($own_fact of $own_read,)*
                $($asked_fact of $asked_read,)*
            }
        }

        impl YugabyteCaptureDataset {
            /// Whether such a fact is a row of this dataset.
            pub(crate) fn holds<Read>(self, fact: &YugabyteFact<Read>) -> bool {
                match (self, fact) {
                    $((Self::$own, YugabyteFact::$own_fact(_)) => true,)*
                    $((Self::$asked, YugabyteFact::$asked_fact(_)) => true,)*
                    _ => false,
                }
            }
        }

        /// The pattern of every row from a dataset that only YugabyteDB has. The row itself declares which of its texts a copy
        /// may show. So a match can name all facts, and a new read needs no line in it.
        macro_rules! own_row {
            () => { $(| YugabyteFact::$own_fact(_))* $(| YugabyteFact::$asked_fact(_))* };
        }
    };
}
every_read! { declare_facts }

impl ReadRow for YsqlTerminationObservation {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Node;

    fn key(&self) -> Result<String> {
        self.key()
    }

    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

impl<Read> YugabyteFact<Read> {
    pub fn termination_history(&self) -> Option<&TerminationHistory> {
        if let Self::TerminationHistory(history) = self { Some(history) } else { None }
    }

    pub fn node_resources(&self) -> Option<&NodeResources> {
        if let Self::NodeResources(resources) = self { Some(resources) } else { None }
    }

    pub fn node_work(&self) -> Option<&NodeWork> {
        if let Self::NodeWork(work) = self { Some(work) } else { None }
    }

    pub fn failure_weight(&self) -> Option<FailureWeight> {
        let Self::LoggedFailure(row) = self else { return None };
        words::incident_weight(row)
    }

    pub fn recorded_failure(&self) -> Option<RecordedFailure<'_>> {
        let Self::LoggedFailure(row) = self else { return None };
        Some(words::recorded_failure(row))
    }

    pub fn native_failure_buffer(&self) -> Option<FailureView<'_, YugabyteLogFailureObservation>> {
        let Self::LogFailures(buffer) = self else { return None };
        Some(words::view(buffer))
    }

    /// What this row adds to the trouble that it shows.
    pub fn incident_extent(&self) -> Extent {
        let happened = matches!(self, Self::Termination(_) | Self::LoggedFailure(_));
        if happened { Extent::times(1) } else { Extent::default() }
    }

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
            Self::LogFailures(v) => Some((v.source.as_str(), MeasurementScope::Node)),
            _ => None,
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

    /// Index builds are all that YugabyteDB reports, so the source can't contradict the point.
    pub fn maintenance_point_from(&self, _source: &str) -> Option<&YsqlMaintenanceProgressObservation> {
        self.maintenance_point()
    }

    pub(crate) fn collect_maintenance_limitations<'a>(
        facts: impl IntoIterator<Item = &'a Self>,
        limitations: &mut Vec<String>,
    ) where
        Self: 'a,
    {
        if facts.into_iter().any(|fact| fact.maintenance_point().is_some()) {
            limitations.push(crate::maintenance_progress::limitation());
        }
    }

    /// The facts of a shared copy. A source and a memory tracker without a recipe hold the name YugabyteDB gives them.
    pub fn redact_presentation(&mut self, grammar: &GrammarProfile) {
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
        match self {
            Self::NodeResources(resources) => {
                share_name(&mut resources.source);
                share_notes(&mut resources.notes);
                for node in &mut resources.nodes {
                    hide_secrets([&mut node.node]);
                    if let Some(memory) = &mut node.process_memory {
                        share_name(&mut memory.name);
                    }
                }
            }
            Self::ActivityHistory(history) => {
                share_name(&mut history.period.source);
                share_notes(&mut history.period.notes);
                hide_secrets(&mut history.period.nodes);
                hide_secrets(history.events.iter_mut().filter_map(|event| event.node.as_mut()));
            }
            Self::TerminationHistory(history) => {
                share_name(&mut history.source);
                history.visibility.share(grammar);
                share_notes(&mut history.notes);
                hide_secrets(&mut history.nodes);
                hide_secrets(history.events.iter_mut().filter_map(|event| event.node.as_mut()));
            }
            Self::LogFailures(failures) => {
                hide_secrets([&mut failures.source]);
                failures.redact_for_sharing();
            }
            Self::Termination(_)
            | Self::MaintenanceProgress(_)
            | Self::MaintenanceProgressRead(_)
            | Self::LoggedFailure(_)
            | Self::SourceQuestion(_) => {}
            own_row!() => {}
        }
    }
}

impl<Read> culprit_protocol::SamplePayload for YugabyteFact<Read> {
    fn sample_scope(&self) -> MeasurementScope {
        match self {
            Self::LoggedFailure(_) => MeasurementScope::Node,
            _ => self.read_row().map_or(MeasurementScope::Unknown, |row| row.scope()),
        }
    }

    fn valid_sample_from(&self, source: &str) -> bool {
        match self {
            // Its read has other sources too, and none of them lists the queries that the server ended.
            Self::Termination(point) => source == YB_TERMINATED_QUERIES_SOURCE && point.is_valid(),
            // The server's log file, and not a read.
            Self::LoggedFailure(row) => row.is_valid(),
            _ => self.is_read_from(source),
        }
    }

    fn matches_sample_key(&self, key: &str) -> bool {
        match self {
            Self::LoggedFailure(row) => row.key().is_ok_and(|expected| expected == key),
            _ => self.is_read_as(key),
        }
    }

    fn is_named_by_its_read(&self) -> bool {
        false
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
    }

    /// A scan has it as a whole, so nobody declared whose it is.
    #[test]
    fn a_fact_that_is_no_row_of_a_read_has_no_scope() {
        use culprit_protocol::SamplePayload;
        let whole = YugabyteFact::MaintenanceProgressRead(Box::new(()));
        assert_eq!(whole.sample_scope(), MeasurementScope::Unknown);
        assert!(!whole.valid_sample_from(YB_TERMINATED_QUERIES_SOURCE));
    }

    /// Another list, or one of another node, says nothing about this query. And a read can't show what ended after it.
    #[test]
    fn a_termination_belongs_only_to_the_operational_read_of_its_own_node() {
        use crate::operational_fixture::{NODE, OTHER, source};
        use culprit_protocol::{DatasetFields, source_observation::ReadSays};
        let row = YsqlTerminationObservation::from_local_event(NODE, 13, local_event()).unwrap();
        let (read, operational) =
            (source(vec![]), DatasetFields::<crate::capture_dataset::YugabyteCaptureDataset>::Operational);
        let late = "2026-01-02T03:04:04Z";
        for (dataset, node, until, expected) in [
            (&operational, NODE, ENDED, true),
            (&DatasetFields::Tables, NODE, ENDED, false),
            (&operational, OTHER, ENDED, false),
            (&operational, NODE, late, false),
        ] {
            let says = ReadSays::Nothing;
            let shown =
                StateRead { dataset, observed_from: late, observed_until: Some(until), hidden_start: None, says };
            let fits = row.fits_read(&read.target, &read.partition, &ysql_operational_source(node), shown);
            assert_eq!(fits, expected, "{dataset:?} of {node} until {until}");
        }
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
    fn a_report_on_maintenance_says_its_limitation_once_and_only_beside_an_index_build() {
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

        let mut none = Vec::new();
        YugabyteFact::<()>::collect_maintenance_limitations([&termination], &mut none);
        assert!(none.is_empty());

        let mut once = Vec::new();
        YugabyteFact::<()>::collect_maintenance_limitations([&termination, &maintenance, &maintenance], &mut once);
        assert_eq!(once, vec![crate::maintenance_progress::limitation()]);
    }
}
