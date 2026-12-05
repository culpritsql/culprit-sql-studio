//! MySQL and MariaDB native facts (`MysqlFact`).

use crate::facts::EngineFact;
use crate::operations::ClusterHealth;
use crate::telemetry::*;
use crate::{MeasurementScope, Observation, ObservationBody, Result, SnapshotDraft as Snapshot, source_id};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Closed catalog of MySQL and MariaDB facts across live scans, captures, and warehouse storage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum MysqlFact {
    ClusterHealth(ClusterHealth),
    SessionMemorySnapshot(Box<SessionMemorySnapshot>),
    GroupReplication(RecordedOperationalRead),
    Galera(RecordedOperationalRead),
    ScheduledEvents { snapshot: Box<MysqlEventsSnapshot>, read_complete: bool },
    ErrorLog(Box<MysqlErrorLogSnapshot>),
    MysqlErrorLog(Box<MysqlErrorLogObservation>),
    MysqlScheduledEvent(Box<MysqlScheduledEvent>),
    MysqlGroupReplication(Box<MysqlGroupReplicationPoint>),
    MariadbGalera(Box<MariadbGaleraPoint>),
    SessionMemory(Box<SessionMemoryObservation>),
    CurrentRequestWork(Box<MysqlCurrentRequestWorkObservation>),
    MysqlEventsScope { metadata: Box<MysqlEventsMetadata> },
    GroupReplicationScope { metadata: Box<MysqlGroupReplicationMetadata> },
    GaleraScope { metadata: Box<MariadbGaleraMetadata> },
    MetadataLockContextScope(Box<MetadataLockContextDescription>),
}

impl MysqlFact {
    pub(super) fn focused_analysis(&self) -> Option<crate::telemetry::FocusedAnalysis> {
        None
    }

    pub(super) fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        match self {
            Self::MetadataLockContextScope(_) => Some(SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext)),
            _ => None,
        }
    }

    pub(crate) fn is_jobs_scope(&self) -> bool {
        matches!(self, Self::MysqlEventsScope { .. })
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

    pub(crate) fn as_cluster_health(&self) -> Option<&ClusterHealth> {
        match self {
            Self::ClusterHealth(c) => Some(c),
            _ => None,
        }
    }

    pub(crate) fn as_multixact(&self) -> Option<&crate::operations::FreezeAge> {
        None
    }

    pub(crate) fn as_file_health(&self) -> Option<&crate::operations::SqliteFileHealth> {
        None
    }

    pub(crate) fn is_valid_sample(&self) -> bool {
        match self {
            Self::MysqlErrorLog(obs) => obs.is_valid(),
            Self::MysqlScheduledEvent(point) => point.is_valid(),
            Self::MysqlGroupReplication(point) => point.is_valid(),
            Self::MariadbGalera(point) => point.is_valid(),
            Self::SessionMemory(obs) => obs.is_valid(),
            Self::CurrentRequestWork(point) => point.is_valid(),
            _ => false,
        }
    }

    pub(crate) fn matches_sample_key(&self, key: &str) -> bool {
        let expected = match self {
            Self::MysqlErrorLog(obs) => obs.key(),
            Self::MysqlScheduledEvent(point) => point.key(),
            Self::MysqlGroupReplication(point) => point.key(),
            Self::MariadbGalera(point) => point.key(),
            Self::SessionMemory(obs) => obs.key(),
            Self::CurrentRequestWork(point) => point.key(),
            _ => return false,
        };
        expected.is_ok_and(|expected| expected == key)
    }

    pub(crate) fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::MysqlErrorLog(_) => true,
            Self::MysqlScheduledEvent(_) => source == MYSQL_SCHEDULED_EVENTS_SOURCE,
            Self::MysqlGroupReplication(point) => source == point.source(),
            Self::MariadbGalera(point) => source == point.source(),
            Self::SessionMemory(obs) => obs.source == source,
            Self::CurrentRequestWork(point) => point.is_valid(),
            _ => false,
        }
    }

    pub(crate) fn redact_sample(&mut self) {
        match self {
            Self::MysqlErrorLog(obs) => obs.redact(),
            Self::CurrentRequestWork(obs) => obs.redact(crate::engines::native_policy::mysql().grammar()),
            _ => {}
        }
    }

    pub(crate) fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>> {
        match self {
            Self::CurrentRequestWork(value) => vec![DefinitionReference {
                kind: DefinitionContentKind::Sql,
                pointer: format!("{prefix}/statement").into(),
                payload: &value.statement,
            }],
            _ => Vec::new(),
        }
    }

    pub(crate) fn default_sample_scope(&self) -> MeasurementScope {
        match self {
            Self::MysqlErrorLog(_)
            | Self::MysqlGroupReplication(_)
            | Self::MariadbGalera(_)
            | Self::SessionMemory(_) => MeasurementScope::Server,
            _ => MeasurementScope::Database,
        }
    }

    pub(crate) fn jobs_from_source(
        &self,
        source: &CollectionDescription,
        observations: Vec<Observation>,
        read_complete: bool,
    ) -> Result<Self> {
        match self {
            Self::MysqlEventsScope { .. } => {
                let snapshot = reopen_mysql_events(source, observations)?;
                if !snapshot.is_valid_read(read_complete) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(Self::ScheduledEvents { snapshot: Box::new(snapshot), read_complete })
            }
            _ => Err(CollectionStop::InvalidPage.error()),
        }
    }

    pub(crate) fn is_valid_jobs_read(&self) -> bool {
        match self {
            Self::ScheduledEvents { snapshot, read_complete } => snapshot.is_valid_read(*read_complete),
            _ => false,
        }
    }

    pub(crate) fn jobs_context(&self) -> Option<&NativeReadContext> {
        match self {
            Self::ScheduledEvents { snapshot, .. } => Some(&snapshot.context),
            _ => None,
        }
    }

    pub(crate) fn is_valid_native_failures_read(&self) -> bool {
        match self {
            Self::ErrorLog(s) => s.is_valid(),
            _ => false,
        }
    }

    pub(crate) fn native_failures_count(&self) -> Option<usize> {
        match self {
            Self::ErrorLog(s) => Some(s.observations.len()),
            _ => None,
        }
    }

    pub(crate) fn is_operational_health(&self) -> bool {
        matches!(self, Self::ClusterHealth(_))
    }

    pub(crate) fn is_jobs_fact(&self) -> bool {
        matches!(self, Self::ScheduledEvents { .. })
    }

    pub(crate) fn is_native_failures_fact(&self) -> bool {
        matches!(self, Self::ErrorLog(_))
    }

    pub(crate) fn maintenance_progress(&self) -> Option<&MaintenanceProgressSnapshot> {
        None
    }

    pub(crate) fn maintenance_progress_mut(&mut self) -> Option<&mut MaintenanceProgressSnapshot> {
        None
    }

    pub(crate) fn render_messages(&mut self) {}

    pub(crate) fn clear_recorded_text(&mut self) {}

    pub(crate) fn singleton_envelope(&self) -> Option<(&str, MeasurementScope)> {
        match self {
            Self::ClusterHealth(_) => Some((source_id::CLUSTER_HEALTH, MeasurementScope::Server)),
            Self::SessionMemorySnapshot(_) => Some((source_id::SESSION_MEMORY, MeasurementScope::Server)),
            Self::ScheduledEvents { .. } => Some((MYSQL_SCHEDULED_EVENTS_SOURCE, MeasurementScope::Database)),
            Self::ErrorLog(v) => Some((v.source.as_str(), MeasurementScope::Server)),
            _ => None,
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

    pub(crate) fn sample_coverage_state(&self, _header: &SampleHistoryHeader) -> Result<crate::SourceState> {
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
        snapshot: &ActivitySnapshotDescription,
        _header: &SourceReadHeader,
    ) -> bool {
        match self {
            Self::MetadataLockContextScope(desc) => desc.is_valid_header(snapshot),
            _ => false,
        }
    }

    pub(crate) fn is_valid_activity_source_read_source(
        &self,
        source: &CollectionDescription,
        snapshot: &ActivitySnapshotDescription,
        _header: &SourceReadHeader,
    ) -> bool {
        match self {
            Self::MetadataLockContextScope(desc) => desc.is_valid_source(source, snapshot),
            _ => false,
        }
    }

    pub(crate) fn accepts_activity_row(&self, row: &ActivityObservation) -> bool {
        match self {
            Self::MetadataLockContextScope(desc) => desc.accepts_row(row),
            _ => false,
        }
    }

    pub(crate) fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection {
        let dataset = match self {
            Self::MysqlEventsScope { .. } => SnapshotDataset::Jobs,
            Self::GroupReplicationScope { .. } => SnapshotDataset::Mysql(MysqlDataset::GroupReplication),
            Self::GaleraScope { .. } => SnapshotDataset::Mysql(MysqlDataset::Galera),
            _ => snapshot.dataset,
        };
        TelemetryCollection::Snapshot(dataset)
    }

    pub(crate) fn activity_blocking_result(&self) -> Option<&crate::telemetry::ActivityBlockingFocusResult> {
        self.metadata_lock_context().map(|context| &context.request)
    }

    pub(crate) fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus> {
        self.activity_blocking_result().map(|result| &result.focus)
    }

    pub(crate) fn scope_diagnostic_focus(&self) -> Option<DiagnosticFocus> {
        None
    }

    pub(crate) fn scope_focus_key(&self) -> Result<Option<String>> {
        Ok(None)
    }

    pub(crate) fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription) -> bool {
        match self {
            Self::MysqlEventsScope { metadata } => event_metadata_matches_snapshot(metadata, snapshot),
            Self::GroupReplicationScope { metadata } => {
                group_replication_header_is_valid(snapshot) && metadata.is_valid()
            }
            Self::GaleraScope { metadata } => galera_header_is_valid(snapshot) && metadata.is_valid(),
            _ => false,
        }
    }

    pub(crate) fn scope_database_writable(&self) -> Option<bool> {
        match self {
            Self::MysqlEventsScope { metadata } => Some(metadata.database_writable),
            _ => None,
        }
    }

    pub(crate) fn investigation_database_writable(&self, _is_shared_target: bool) -> Option<Option<bool>> {
        None
    }

    pub(crate) fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool {
        match self {
            Self::MysqlEventsScope { metadata } => event_metadata_matches_source(metadata, source, snapshot),
            Self::GroupReplicationScope { .. } => {
                group_replication_context(source).is_ok() && source.is_partition_qualified()
            }
            Self::GaleraScope { .. } => galera_context(source).is_ok() && source.is_partition_qualified(),
            _ => false,
        }
    }

    pub(crate) fn matches_selection_scope(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        request: &CollectionRequest,
    ) -> bool {
        let CollectionSelection::Snapshot { dataset, source: None, focus: None, target: None, partition: None } =
            &request.selection
        else {
            return false;
        };
        match self {
            Self::MysqlEventsScope { metadata } => {
                *dataset == SnapshotDataset::Jobs
                    && event_metadata_matches_source(metadata, source, snapshot)
                    && snapshot.records <= request.budget.max_snapshot_rows
            }
            Self::GroupReplicationScope { .. } | Self::GaleraScope { .. } => {
                source.observation.covers_request()
                    && snapshot.dataset == *dataset
                    && snapshot.records <= request.budget.max_snapshot_rows
            }
            _ => false,
        }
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
        source: &CollectionDescription,
        _snapshot: &StateSnapshotDescription,
        row: &Observation,
    ) -> Result<Option<bool>> {
        match self {
            Self::MysqlEventsScope { .. } => match &row.body {
                ObservationBody::Engine(EngineFact::Mysql(Self::MysqlScheduledEvent(event))) => {
                    Ok(Some(event_fits_source(event, source)))
                }
                _ => Ok(Some(false)),
            },
            Self::GroupReplicationScope { .. } => match &row.body {
                ObservationBody::Engine(EngineFact::Mysql(Self::MysqlGroupReplication(point))) => {
                    Ok(Some(group_point_fits_source(point, source)))
                }
                _ => Ok(Some(false)),
            },
            Self::GaleraScope { .. } => match &row.body {
                ObservationBody::Engine(EngineFact::Mysql(Self::MariadbGalera(point))) => {
                    Ok(Some(galera_point_fits_source(point, source)))
                }
                _ => Ok(Some(false)),
            },
            _ => Ok(None),
        }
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
            Self::CurrentRequestWork(_) => false,
            Self::MysqlScheduledEvent(event) => event_fits_source(event, source),
            Self::MysqlGroupReplication(point) => group_point_fits_source(point, source),
            Self::MariadbGalera(point) => galera_point_fits_source(point, source),
            _ => true,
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
        crate::redact::mysql::withdraw_for_sharing(self)
    }

    pub(crate) fn redact_for_sharing(
        &mut self,
        _obs_source: &mut crate::SourceId,
        _sources: &mut [crate::SourceOutcome],
    ) -> crate::redact::FactShareDisposition {
        crate::redact::mysql::redact_for_sharing(self)
    }

    pub(crate) fn is_withheld_replication_fact(&self) -> bool {
        false
    }

    pub(crate) fn redact_replication_for_sharing(&mut self) -> Result<()> {
        Err(CollectionStop::InvalidPage.error())
    }

    pub(super) fn current_request_statement(&self) -> Option<&crate::telemetry::DefinitionPayload> {
        if let Self::CurrentRequestWork(point) = self { Some(&point.statement) } else { None }
    }

    pub(crate) fn fits_current_request_work_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::CurrentRequestWork(point) => mysql_request_work_fits_source(point, source),
            _ => false,
        }
    }

    pub(crate) fn matches_current_request_work_snapshot(
        &self,
        profile: CurrentRequestWorkProfile,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool {
        match self {
            Self::CurrentRequestWork(point) => {
                profile == CurrentRequestWorkProfile::MysqlStatementEvent
                    && mysql_request_work_matches_result(point, context, result)
            }
            _ => false,
        }
    }

    pub(crate) fn is_maintenance_progress_sample(&self) -> bool {
        false
    }

    pub(crate) fn fits_maintenance_progress_source(&self, _source: &CollectionDescription) -> bool {
        false
    }

    pub(crate) fn matches_maintenance_progress_snapshot(
        &self,
        _context: &NativeReadContext,
        _result: &FocusedRequestResult,
    ) -> bool {
        false
    }

    pub(crate) fn redact_maintenance_statement(&mut self, _redact_fn: fn(&mut NativeIdentity)) {}

    pub(crate) fn tuning_key(&self) -> String {
        String::new()
    }

    pub(crate) fn tuning_attribution_is_complete(&self) -> bool {
        false
    }

    pub(crate) fn is_valid_tuning_fact(&self) -> bool {
        false
    }

    pub fn metadata_lock_context_observation(
        snapshot: ActivitySnapshotDescription,
        focus_key: String,
        execution: impl Into<Box<NativeReadContext>>,
        result: impl Into<Box<MetadataLockContextDescription>>,
    ) -> SourceObservation {
        SourceObservation::activity_source_read(
            snapshot,
            focus_key,
            execution,
            Self::MetadataLockContextScope(result.into()),
        )
    }

    pub(crate) fn redact_tuning(&mut self, _grammar: &crate::dialect::GrammarProfile) {}
}

pub(super) fn native_failures_from_observations(
    source: String,
    observed_from: String,
    observed_until: String,
    resource: Option<SharedResourceIdentity>,
    observations: &[Observation],
) -> Result<MysqlFact> {
    let invalid = || CollectionStop::InvalidPage.error();
    let mut rows = observations
        .iter()
        .map(|obs| match &obs.body {
            ObservationBody::Engine(EngineFact::Mysql(MysqlFact::MysqlErrorLog(row))) => Ok(row.as_ref().clone()),
            _ => Err(invalid()),
        })
        .collect::<Result<Vec<_>>>()?;
    rows.sort_by_key(|row| row.position);
    let snapshot = MysqlErrorLogSnapshot { source, observed_from, observed_until, resource, observations: rows };
    snapshot.is_valid().then(|| MysqlFact::ErrorLog(Box::new(snapshot))).ok_or_else(invalid)
}

fn set_singleton(
    snapshot: &mut Snapshot,
    source: &str,
    scope: MeasurementScope,
    matches_variant: impl Fn(&MysqlFact) -> bool,
    fact: Option<MysqlFact>,
) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Mysql(f)) if matches_variant(f)));
    if let Some(fact) = fact {
        snapshot.observations.push(Observation::new(source, scope, ObservationBody::Engine(EngineFact::Mysql(fact))));
    }
}

pub fn cluster_health(snapshot: &Snapshot) -> Option<&ClusterHealth> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ClusterHealth(c))) => Some(c),
        _ => None,
    })
}

pub fn cluster_health_mut(snapshot: &mut Snapshot) -> Option<&mut ClusterHealth> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ClusterHealth(c))) => Some(c),
        _ => None,
    })
}

pub fn set_cluster_health(snapshot: &mut Snapshot, value: Option<ClusterHealth>) {
    set_singleton(
        snapshot,
        source_id::CLUSTER_HEALTH,
        MeasurementScope::Server,
        |f| matches!(f, MysqlFact::ClusterHealth(_)),
        value.map(MysqlFact::ClusterHealth),
    );
}

pub fn group_replication(snapshot: &Snapshot) -> Vec<RecordedOperationalRead> {
    snapshot
        .observations
        .iter()
        .filter_map(|obs| match &obs.body {
            ObservationBody::Engine(EngineFact::Mysql(MysqlFact::GroupReplication(v))) => Some(v.clone()),
            _ => None,
        })
        .collect()
}

pub fn set_group_replication(snapshot: &mut Snapshot, list: Vec<RecordedOperationalRead>) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Mysql(MysqlFact::GroupReplication(_)))));
    for read in list {
        snapshot.observations.push(Observation::server(
            MYSQL_GROUP_REPLICATION_SOURCE,
            ObservationBody::Engine(EngineFact::Mysql(MysqlFact::GroupReplication(read))),
        ));
    }
}

pub fn append_group_replication(snapshot: &mut Snapshot, read: Box<CapturedOperationalRead>) -> Result<()> {
    let mut list = group_replication(snapshot);
    append_recorded_operational_read(&mut list, read)?;
    set_group_replication(snapshot, list);
    Ok(())
}

pub fn galera(snapshot: &Snapshot) -> Vec<RecordedOperationalRead> {
    snapshot
        .observations
        .iter()
        .filter_map(|obs| match &obs.body {
            ObservationBody::Engine(EngineFact::Mysql(MysqlFact::Galera(v))) => Some(v.clone()),
            _ => None,
        })
        .collect()
}

pub fn set_galera(snapshot: &mut Snapshot, list: Vec<RecordedOperationalRead>) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Mysql(MysqlFact::Galera(_)))));
    for read in list {
        snapshot.observations.push(Observation::server(
            source_id::CLUSTER_HEALTH,
            ObservationBody::Engine(EngineFact::Mysql(MysqlFact::Galera(read))),
        ));
    }
}

pub fn append_galera(snapshot: &mut Snapshot, read: Box<CapturedOperationalRead>) -> Result<()> {
    let mut list = galera(snapshot);
    append_recorded_operational_read(&mut list, read)?;
    set_galera(snapshot, list);
    Ok(())
}

pub fn scheduled_events(snapshot: &Snapshot) -> Option<(&MysqlEventsSnapshot, bool)> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ScheduledEvents { snapshot, read_complete })) => {
            Some((snapshot.as_ref(), *read_complete))
        }
        _ => None,
    })
}

pub fn set_scheduled_events(snapshot: &mut Snapshot, value: Option<(Box<MysqlEventsSnapshot>, bool)>) {
    set_singleton(
        snapshot,
        MYSQL_SCHEDULED_EVENTS_SOURCE,
        MeasurementScope::Database,
        |f| matches!(f, MysqlFact::ScheduledEvents { .. }),
        value.map(|(snapshot, read_complete)| MysqlFact::ScheduledEvents { snapshot, read_complete }),
    );
}

pub fn take_scheduled_events(snapshot: &mut Snapshot) -> Option<(Box<MysqlEventsSnapshot>, bool)> {
    let idx = snapshot.observations.iter().position(|obs| {
        matches!(&obs.body, ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ScheduledEvents { .. })))
    })?;
    match snapshot.observations.remove(idx).body {
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ScheduledEvents { snapshot, read_complete })) => {
            Some((snapshot, read_complete))
        }
        _ => None,
    }
}

pub fn error_log(snapshot: &Snapshot) -> Option<&MysqlErrorLogSnapshot> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ErrorLog(v))) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn error_log_mut(snapshot: &mut Snapshot) -> Option<&mut MysqlErrorLogSnapshot> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ErrorLog(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_error_log(snapshot: &mut Snapshot, value: Option<MysqlErrorLogSnapshot>) {
    let source = value.as_ref().map_or(source_id::NATIVE_FAILURES, |v| v.source.as_str()).to_owned();
    set_singleton(
        snapshot,
        &source,
        MeasurementScope::Server,
        |f| matches!(f, MysqlFact::ErrorLog(_)),
        value.map(|v| MysqlFact::ErrorLog(Box::new(v))),
    );
}

pub fn session_memory(snapshot: &Snapshot) -> Option<&SessionMemorySnapshot> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::SessionMemorySnapshot(v))) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn session_memory_mut(snapshot: &mut Snapshot) -> Option<&mut SessionMemorySnapshot> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::SessionMemorySnapshot(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_session_memory(snapshot: &mut Snapshot, value: Option<SessionMemorySnapshot>) {
    set_singleton(
        snapshot,
        source_id::SESSION_MEMORY,
        MeasurementScope::Server,
        |f| matches!(f, MysqlFact::SessionMemorySnapshot(_)),
        value.map(|v| MysqlFact::SessionMemorySnapshot(Box::new(v))),
    );
}

pub fn metadata_lock_context_observation(
    snapshot: ActivitySnapshotDescription,
    focus_key: String,
    execution: impl Into<Box<NativeReadContext>>,
    result: impl Into<Box<MetadataLockContextDescription>>,
) -> SourceObservation {
    MysqlFact::metadata_lock_context_observation(snapshot, focus_key, execution, result)
}

impl crate::facts::EngineFact {
    pub fn metadata_lock_context(&self) -> Option<&crate::telemetry::MetadataLockContextDescription> {
        let Self::Mysql(fact) = self else { return None };
        fact.metadata_lock_context()
    }
}

impl MysqlFact {
    fn metadata_lock_context(&self) -> Option<&crate::telemetry::MetadataLockContextDescription> {
        match self {
            Self::MetadataLockContextScope(description) => Some(description),
            _ => None,
        }
    }
}

mod report_projection;
