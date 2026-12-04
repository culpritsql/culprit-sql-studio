//! YugabyteDB native facts (`YugabyteFact`).

use crate::facts::EngineFact;
use crate::operations::{NodeResources, TerminationHistory};
use crate::telemetry::*;
use crate::waits::ActivityHistory;
use crate::{MeasurementScope, Observation, ObservationBody, SnapshotDraft as Snapshot, source_id};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Closed catalog of YugabyteDB facts across live scans, captures, and warehouse storage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum YugabyteFact {
    #[serde(rename = "ysql-termination")]
    Termination(Box<YsqlTerminationObservation>),
    MaintenanceProgress(Box<YsqlMaintenanceProgressObservation>),
    ActivityHistory(Box<ActivityHistory>),
    TerminationHistory(Box<TerminationHistory>),
    NodeResources(Box<NodeResources>),
    MaintenanceProgressRead(Box<MaintenanceProgressSnapshot>),
}

impl YugabyteFact {
    pub(super) fn focused_analysis(&self) -> Option<crate::telemetry::FocusedAnalysis> {
        None
    }

    pub(super) fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        None
    }

    pub(crate) fn definition_key(&self) -> crate::Result<String> {
        Err(crate::telemetry::CollectionStop::InvalidPage.error())
    }

    pub(crate) fn is_valid_definition(&self) -> bool {
        false
    }

    pub(crate) fn redact_definition(&mut self, _profile: &crate::Profile) -> crate::Result<()> {
        Err(crate::telemetry::CollectionStop::InvalidPage.error())
    }

    pub(crate) fn as_cluster_health(&self) -> Option<&crate::operations::ClusterHealth> {
        None
    }

    pub(crate) fn as_multixact(&self) -> Option<&crate::operations::FreezeAge> {
        None
    }

    pub(crate) fn as_file_health(&self) -> Option<&crate::operations::SqliteFileHealth> {
        None
    }

    pub(crate) fn is_valid_sample(&self) -> bool {
        match self {
            Self::Termination(point) => point.is_valid(),
            Self::MaintenanceProgress(point) => point.is_valid(),
            Self::ActivityHistory(_)
            | Self::TerminationHistory(_)
            | Self::NodeResources(_)
            | Self::MaintenanceProgressRead(_) => false,
        }
    }

    pub(crate) fn matches_sample_key(&self, key: &str) -> bool {
        match self {
            Self::Termination(point) => point.key().is_ok_and(|expected| expected == key),
            Self::MaintenanceProgress(point) => point.key().is_ok_and(|expected| expected == key),
            _ => false,
        }
    }

    pub(crate) fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::Termination(_) => source == YB_TERMINATED_QUERIES_SOURCE,
            Self::MaintenanceProgress(point) => point.is_valid(),
            _ => false,
        }
    }

    pub(crate) fn redact_sample(&mut self) {}

    pub(crate) fn definition_fields(&self, _prefix: &str) -> Vec<DefinitionReference<'_>> {
        Vec::new()
    }

    pub(crate) fn default_sample_scope(&self) -> MeasurementScope {
        match self {
            Self::Termination(_) => MeasurementScope::Server,
            _ => MeasurementScope::Database,
        }
    }

    pub(crate) fn jobs_from_source(
        &self,
        _source: &CollectionDescription,
        _observations: Vec<Observation>,
        _read_complete: bool,
    ) -> crate::Result<Self> {
        Err(CollectionStop::InvalidPage.error())
    }

    pub(crate) fn is_valid_jobs_read(&self) -> bool {
        false
    }

    pub(crate) fn jobs_context(&self) -> Option<&NativeReadContext> {
        None
    }

    pub(crate) fn is_valid_native_failures_read(&self) -> bool {
        false
    }

    pub(crate) fn native_failures_count(&self) -> Option<usize> {
        None
    }

    pub(crate) fn is_operational_health(&self) -> bool {
        false
    }

    pub(crate) fn is_jobs_fact(&self) -> bool {
        false
    }

    pub(crate) fn is_native_failures_fact(&self) -> bool {
        false
    }

    pub(crate) fn maintenance_progress(&self) -> Option<&MaintenanceProgressSnapshot> {
        match self {
            Self::MaintenanceProgressRead(v) => Some(v.as_ref()),
            _ => None,
        }
    }

    pub(crate) fn maintenance_progress_mut(&mut self) -> Option<&mut MaintenanceProgressSnapshot> {
        match self {
            Self::MaintenanceProgressRead(v) => Some(v.as_mut()),
            _ => None,
        }
    }

    pub(crate) fn render_messages(&mut self) {
        match self {
            Self::NodeResources(resources) => {
                resources.source.render();
                resources.notes.iter_mut().for_each(crate::LocalizedText::render);
                for memory in resources.nodes.iter_mut().filter_map(|node| node.process_memory.as_mut()) {
                    memory.name.render();
                }
            }
            Self::ActivityHistory(history) => {
                history.period.source.render();
                history.period.notes.iter_mut().for_each(crate::LocalizedText::render);
            }
            Self::TerminationHistory(history) => {
                history.source.render();
                history.visibility.render();
                history.notes.iter_mut().for_each(crate::LocalizedText::render);
            }
            _ => {}
        }
    }

    pub(crate) fn clear_recorded_text(&mut self) {
        match self {
            Self::NodeResources(resources) => {
                resources.source.clear_rendered();
                resources.notes.iter_mut().for_each(crate::LocalizedText::clear_rendered);
                for memory in resources.nodes.iter_mut().filter_map(|node| node.process_memory.as_mut()) {
                    memory.name.clear_rendered();
                }
            }
            Self::ActivityHistory(history) => {
                history.period.source.clear_rendered();
                history.period.notes.iter_mut().for_each(crate::LocalizedText::clear_rendered);
            }
            Self::TerminationHistory(history) => {
                history.source.clear_rendered();
                history.visibility.clear_rendered();
                history.notes.iter_mut().for_each(crate::LocalizedText::clear_rendered);
            }
            _ => {}
        }
    }

    pub(crate) fn singleton_envelope(&self) -> Option<(&str, MeasurementScope)> {
        match self {
            Self::ActivityHistory(_) => Some((source_id::DOCDB_ACTIVITY_HISTORY, MeasurementScope::Database)),
            Self::TerminationHistory(_) => Some((source_id::DOCDB_TERMINATIONS, MeasurementScope::Server)),
            Self::NodeResources(_) => Some((source_id::DOCDB_NODE_RESOURCES, MeasurementScope::Server)),
            Self::MaintenanceProgressRead(v) => Some((v.source.as_str(), MeasurementScope::Database)),
            Self::Termination(_) | Self::MaintenanceProgress(_) => None,
        }
    }

    pub(crate) fn is_sample_history_scope(&self, _header: &SampleHistoryHeader) -> bool {
        false
    }

    pub(crate) fn is_valid_sample_header(&self, _header: &SampleHistoryHeader) -> bool {
        false
    }

    pub(crate) fn sample_covers_request(&self, _header: &SampleHistoryHeader) -> bool {
        false
    }

    pub(crate) fn is_valid_sample_scope(&self, _source: &CollectionDescription, _header: &SampleHistoryHeader) -> bool {
        false
    }

    pub(crate) fn sample_coverage_state(&self, _header: &SampleHistoryHeader) -> crate::Result<crate::SourceState> {
        Err(CollectionStop::InvalidPage.error())
    }

    pub(crate) fn accepts_resource_sample(
        &self,
        _source: &CollectionDescription,
        _header: &SampleHistoryHeader,
        _row: &ResourceMeasurement,
    ) -> bool {
        false
    }

    pub(crate) fn is_valid_focused_blocking_scope(
        &self,
        _snapshot: &ActivitySnapshotDescription,
        _result: &ActivityBlockingFocusResult,
    ) -> bool {
        false
    }

    pub(crate) fn is_valid_activity_source_read_header(
        &self,
        _snapshot: &ActivitySnapshotDescription,
        _header: &SourceReadHeader,
    ) -> bool {
        false
    }

    pub(crate) fn is_valid_activity_source_read_source(
        &self,
        _source: &CollectionDescription,
        _snapshot: &ActivitySnapshotDescription,
        _header: &SourceReadHeader,
    ) -> bool {
        false
    }

    pub(crate) fn accepts_activity_row(&self, _row: &ActivityObservation) -> bool {
        false
    }

    pub(crate) fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection {
        TelemetryCollection::Snapshot(snapshot.dataset)
    }

    pub(crate) fn activity_blocking_result(&self) -> Option<&crate::telemetry::ActivityBlockingFocusResult> {
        None
    }

    pub(crate) fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus> {
        None
    }

    pub(crate) fn scope_diagnostic_focus(&self) -> Option<DiagnosticFocus> {
        None
    }

    pub(crate) fn scope_focus_key(&self) -> crate::Result<Option<String>> {
        Ok(None)
    }

    pub(crate) fn snapshot_scope_covers_request(&self, _snapshot: &StateSnapshotDescription) -> bool {
        false
    }

    pub(crate) fn scope_database_writable(&self) -> Option<bool> {
        None
    }

    pub(crate) fn investigation_database_writable(&self, _is_shared_target: bool) -> Option<Option<bool>> {
        None
    }

    pub(crate) fn scope_partition_is_consistent(
        &self,
        _source: &CollectionDescription,
        _snapshot: &StateSnapshotDescription,
    ) -> bool {
        false
    }

    pub(crate) fn matches_selection_scope(
        &self,
        _source: &CollectionDescription,
        _snapshot: &StateSnapshotDescription,
        _request: &CollectionRequest,
    ) -> bool {
        false
    }

    pub(crate) fn selection_recipe_kind(&self, _dataset: SnapshotDataset) -> Option<FocusedRecipeKind> {
        None
    }

    pub(crate) fn is_valid_snapshot_selection(&self, _subject: &CollectionSubject, _dataset: SnapshotDataset) -> bool {
        false
    }

    pub(crate) fn selection_activity_focus(&self) -> Option<&ActivityRequestFocus> {
        None
    }

    pub(crate) fn selection_requires_authenticated_parent(&self) -> bool {
        false
    }

    pub(crate) fn selection_diagnostic_focus(&self, _dataset: SnapshotDataset) -> Option<DiagnosticFocus> {
        None
    }

    pub(crate) fn is_recorded_execution_selection(&self, _dataset: SnapshotDataset) -> bool {
        false
    }

    pub(crate) fn matches_recorded_execution_scope(&self, _dataset: SnapshotDataset, _scope: &DiagnosticScope) -> bool {
        false
    }

    pub(crate) fn accepts_scoped_operational_row(
        &self,
        _source: &CollectionDescription,
        _snapshot: &StateSnapshotDescription,
        _row: &Observation,
    ) -> crate::Result<Option<bool>> {
        Ok(None)
    }

    pub(crate) fn fits_focused_request_memory_source(
        &self,
        _source: &CollectionDescription,
        _result: &ActivityRequestMemoryFocusResult,
    ) -> bool {
        false
    }

    pub(crate) fn fits_restricted_source_read(
        &self,
        _source: &CollectionDescription,
        _dataset: SnapshotDataset,
        _execution: &NativeReadContext,
    ) -> bool {
        false
    }

    pub(crate) fn is_change_capture_sample(&self) -> bool {
        false
    }

    pub(crate) fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::Termination(point) => point.fits_source(source),
            Self::MaintenanceProgress(_) => false,
            _ => false,
        }
    }

    pub(crate) fn fits_readable_secondary_recovery_request(
        &self,
        _request: &ActivityRequestFocus,
        _source: &CollectionDescription,
    ) -> bool {
        false
    }

    pub(crate) fn matches_readable_secondary_recovery_answer(&self, _answer: &ReadableSecondaryRecoveryAnswer) -> bool {
        false
    }

    pub(crate) fn withdraw_for_sharing(&mut self) -> crate::redact::FactShareDisposition {
        crate::redact::FactShareDisposition::Keep
    }

    pub(crate) fn redact_for_sharing(
        &mut self,
        _obs_source: &mut crate::SourceId,
        _sources: &mut [crate::SourceOutcome],
    ) -> crate::redact::FactShareDisposition {
        crate::redact::yugabyte::redact_for_sharing(self)
    }

    pub(crate) fn is_withheld_replication_fact(&self) -> bool {
        false
    }

    pub(crate) fn redact_replication_for_sharing(&mut self) -> crate::Result<()> {
        Err(CollectionStop::InvalidPage.error())
    }

    pub(super) fn current_request_statement(&self) -> Option<&crate::telemetry::DefinitionPayload> {
        None
    }

    pub(crate) fn fits_current_request_work_source(&self, _source: &CollectionDescription) -> bool {
        false
    }

    pub(crate) fn matches_current_request_work_snapshot(
        &self,
        _profile: CurrentRequestWorkProfile,
        _context: &NativeReadContext,
        _result: &FocusedRequestResult,
    ) -> bool {
        false
    }

    pub(crate) fn is_maintenance_progress_sample(&self) -> bool {
        matches!(self, Self::MaintenanceProgress(_))
    }

    pub(crate) fn fits_maintenance_progress_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::MaintenanceProgress(point) => point.fits_source_scope(source),
            _ => false,
        }
    }

    pub(crate) fn matches_maintenance_progress_snapshot(
        &self,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool {
        match self {
            Self::MaintenanceProgress(point) => point.matches_result(context, result),
            _ => false,
        }
    }

    pub(crate) fn redact_maintenance_statement(&mut self, redact_fn: fn(&mut NativeIdentity)) {
        if let Self::MaintenanceProgress(point) = self
            && let Some(statement) = &mut point.statement
        {
            redact_fn(statement);
        }
    }

    pub(crate) fn tuning_key(&self) -> String {
        String::new()
    }

    pub(crate) fn tuning_attribution_is_complete(&self) -> bool {
        false
    }

    pub(crate) fn is_valid_tuning_fact(&self) -> bool {
        false
    }

    pub(crate) fn redact_tuning(&mut self, _grammar: &crate::dialect::GrammarProfile) {}
}

pub(super) fn native_failures_from_observations(
    _source: String,
    _observed_from: String,
    _observed_until: String,
    _resource: Option<SharedResourceIdentity>,
    _observations: &[Observation],
) -> crate::Result<YugabyteFact> {
    Err(CollectionStop::InvalidPage.error())
}

fn set_singleton(
    snapshot: &mut Snapshot,
    source: &str,
    scope: MeasurementScope,
    matches_variant: impl Fn(&YugabyteFact) -> bool,
    fact: Option<YugabyteFact>,
) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Yugabyte(f)) if matches_variant(f)));
    if let Some(fact) = fact {
        snapshot.observations.push(Observation::new(
            source,
            scope,
            ObservationBody::Engine(EngineFact::Yugabyte(fact)),
        ));
    }
}

pub fn activity_history(snapshot: &Snapshot) -> Option<&ActivityHistory> {
    snapshot.activity_history()
}

impl Snapshot {
    pub(crate) fn activity_history(&self) -> Option<&ActivityHistory> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::ActivityHistory(v))) => Some(v.as_ref()),
            _ => None,
        })
    }
}

pub fn activity_history_mut(snapshot: &mut Snapshot) -> Option<&mut ActivityHistory> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::ActivityHistory(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_activity_history(snapshot: &mut Snapshot, value: Option<ActivityHistory>) {
    set_singleton(
        snapshot,
        source_id::DOCDB_ACTIVITY_HISTORY,
        MeasurementScope::Database,
        |f| matches!(f, YugabyteFact::ActivityHistory(_)),
        value.map(|v| YugabyteFact::ActivityHistory(Box::new(v))),
    );
}

pub fn termination_history(snapshot: &Snapshot) -> Option<&TerminationHistory> {
    snapshot.termination_history()
}

impl Snapshot {
    pub(crate) fn termination_history(&self) -> Option<&TerminationHistory> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::TerminationHistory(v))) => Some(v.as_ref()),
            _ => None,
        })
    }
}

pub fn termination_history_mut(snapshot: &mut Snapshot) -> Option<&mut TerminationHistory> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::TerminationHistory(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_termination_history(snapshot: &mut Snapshot, value: Option<TerminationHistory>) {
    set_singleton(
        snapshot,
        source_id::DOCDB_TERMINATIONS,
        MeasurementScope::Server,
        |f| matches!(f, YugabyteFact::TerminationHistory(_)),
        value.map(|v| YugabyteFact::TerminationHistory(Box::new(v))),
    );
}

pub fn node_resources(snapshot: &Snapshot) -> Option<&NodeResources> {
    snapshot.node_resources()
}

impl Snapshot {
    pub(crate) fn node_resources(&self) -> Option<&NodeResources> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::NodeResources(v))) => Some(v.as_ref()),
            _ => None,
        })
    }
}

pub fn node_resources_mut(snapshot: &mut Snapshot) -> Option<&mut NodeResources> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::NodeResources(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_node_resources(snapshot: &mut Snapshot, value: Option<NodeResources>) {
    set_singleton(
        snapshot,
        source_id::DOCDB_NODE_RESOURCES,
        MeasurementScope::Server,
        |f| matches!(f, YugabyteFact::NodeResources(_)),
        value.map(|v| YugabyteFact::NodeResources(Box::new(v))),
    );
}

pub fn maintenance_progress_read(snapshot: &Snapshot) -> Option<&MaintenanceProgressSnapshot> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::MaintenanceProgressRead(v))) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn maintenance_progress_read_mut(snapshot: &mut Snapshot) -> Option<&mut MaintenanceProgressSnapshot> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::MaintenanceProgressRead(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_maintenance_progress_read(snapshot: &mut Snapshot, value: Option<MaintenanceProgressSnapshot>) {
    let source = value.as_ref().map_or("maintenance_progress", |v| v.source.as_str()).to_owned();
    set_singleton(
        snapshot,
        &source,
        MeasurementScope::Database,
        |f| matches!(f, YugabyteFact::MaintenanceProgressRead(_)),
        value.map(|v| YugabyteFact::MaintenanceProgressRead(Box::new(v))),
    );
}

pub(super) fn snapshot_question_scope(_question: crate::telemetry::SourceReadQuestion) -> Option<super::EngineFact> {
    None
}

mod report_projection;
