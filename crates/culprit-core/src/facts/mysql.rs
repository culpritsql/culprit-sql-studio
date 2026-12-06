//! MySQL and MariaDB native facts (`MysqlFact`).

use crate::facts::EngineFact;
use crate::operations::ClusterHealth;
use crate::telemetry::*;
use crate::{MeasurementScope, Observation, ObservationBody, Result, SnapshotDraft as Snapshot, source_id};

/// Bind the owner's native catalog to the host's record, receipt and selected request carriers.
pub type MysqlFact =
    culprit_mysql_knowledge::facts::MysqlFact<Observation, RecordedOperationalRead, ActivityBlockingFocusResult>;

impl From<culprit_mysql_knowledge::catalog::CatalogChange> for crate::ChangeEvent {
    fn from(change: culprit_mysql_knowledge::catalog::CatalogChange) -> Self {
        use crate::{EventAction, EventKind, EventSource};
        use culprit_mysql_knowledge::catalog::CatalogChangeKind;

        let name = change.name.as_str();
        let (kind, action, table, object) = match &change.kind {
            CatalogChangeKind::Table => (EventKind::Table, EventAction::Changed, Some(name), None),
            CatalogChangeKind::View => (EventKind::Code, EventAction::Changed, None, Some(name)),
            CatalogChangeKind::Routine { created, .. } => {
                let action = if *created { EventAction::Created } else { EventAction::Changed };
                (EventKind::Code, action, None, Some(name))
            }
            CatalogChangeKind::Trigger { table } => {
                (EventKind::Code, EventAction::Created, Some(table.as_str()), Some(name))
            }
            CatalogChangeKind::Setting => (EventKind::Setting, EventAction::Changed, None, Some(name)),
        };
        let mut event = Self::new(kind, EventSource::Database, name, &change.at, change.title()).action(action);
        event.table = table.map(str::to_owned);
        event.object = object.map(str::to_owned);
        event
    }
}

/// Operations that bind the MySQL catalog to the host's authenticated capture and report unions.
pub(super) trait MysqlRecords: Sized {
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion>;
    fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>>;
    fn jobs_from_source(
        &self,
        source: &CollectionDescription,
        observations: Vec<Observation>,
        read_complete: bool,
    ) -> Result<Self>;
    fn is_valid_activity_source_read_header(
        &self,
        snapshot: &ActivitySnapshotDescription,
        _header: &SourceReadHeader,
    ) -> bool;
    fn is_valid_activity_source_read_source(
        &self,
        source: &CollectionDescription,
        snapshot: &ActivitySnapshotDescription,
        _header: &SourceReadHeader,
    ) -> bool;
    fn accepts_activity_row(&self, row: &ActivityObservation) -> bool;
    fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection;
    fn activity_blocking_result(&self) -> Option<&crate::telemetry::ActivityBlockingFocusResult>;
    fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus>;
    fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription) -> bool;
    fn scope_database_writable(&self) -> Option<bool>;
    fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool;
    fn matches_selection_scope(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        request: &CollectionRequest,
    ) -> bool;
    fn accepts_scoped_operational_row(
        &self,
        source: &CollectionDescription,
        _snapshot: &StateSnapshotDescription,
        row: &Observation,
    ) -> Result<Option<bool>>;
    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool;
    fn withdraw_for_sharing(&mut self) -> crate::redact::FactShareDisposition;
    fn redact_for_sharing(
        &mut self,
        _obs_source: &mut crate::SourceId,
        _sources: &mut [crate::SourceOutcome],
    ) -> crate::redact::FactShareDisposition;
    fn fits_current_request_work_source(&self, source: &CollectionDescription) -> bool;
    fn matches_current_request_work_snapshot(
        &self,
        profile: CurrentRequestWorkProfile,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool;
    fn native_failure_descriptor(&self)
    -> Option<crate::analysis::views::native_failures::NativeFailureDescriptor<'_>>;
    fn request_work_entry(&self) -> culprit_model::Result<crate::CurrentRequestWorkEntry>;
    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)>;
    fn failure_context(&self) -> Option<(u32, DefinitionPayload, Option<ActivityClient>)>;
    fn project_observation(&self, source: &SourceObservation) -> Result<serde_json::Value>;
}

impl MysqlRecords for MysqlFact {
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        match self {
            Self::MetadataLockContextScope(_) => Some(SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext)),
            _ => None,
        }
    }

    fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>> {
        match self {
            Self::CurrentRequestWork(value) => vec![DefinitionReference {
                kind: DefinitionContentKind::Sql,
                pointer: format!("{prefix}/statement").into(),
                payload: &value.statement,
            }],
            _ => Vec::new(),
        }
    }

    fn jobs_from_source(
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

    fn is_valid_activity_source_read_header(
        &self,
        snapshot: &ActivitySnapshotDescription,
        _header: &SourceReadHeader,
    ) -> bool {
        match self {
            Self::MetadataLockContextScope(desc) => desc.is_valid_header(snapshot),
            _ => false,
        }
    }

    fn is_valid_activity_source_read_source(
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

    fn accepts_activity_row(&self, row: &ActivityObservation) -> bool {
        match self {
            Self::MetadataLockContextScope(desc) => desc.accepts_row(row),
            _ => false,
        }
    }

    fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection {
        let dataset = match self {
            Self::MysqlEventsScope { .. } => SnapshotDataset::Jobs,
            Self::GroupReplicationScope { .. } => SnapshotDataset::Mysql(MysqlDataset::GroupReplication),
            Self::GaleraScope { .. } => SnapshotDataset::Mysql(MysqlDataset::Galera),
            _ => snapshot.dataset,
        };
        TelemetryCollection::Snapshot(dataset)
    }

    fn activity_blocking_result(&self) -> Option<&crate::telemetry::ActivityBlockingFocusResult> {
        self.metadata_lock_context().map(|context| &context.request)
    }

    fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus> {
        self.activity_blocking_result().map(|result| &result.focus)
    }

    fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription) -> bool {
        match self {
            Self::MysqlEventsScope { metadata } => event_metadata_matches_snapshot(metadata, snapshot),
            Self::GroupReplicationScope { metadata } => {
                group_replication_header_is_valid(snapshot) && metadata.is_valid()
            }
            Self::GaleraScope { metadata } => galera_header_is_valid(snapshot) && metadata.is_valid(),
            _ => false,
        }
    }

    fn scope_database_writable(&self) -> Option<bool> {
        match self {
            Self::MysqlEventsScope { metadata } => Some(metadata.database_writable),
            _ => None,
        }
    }

    fn scope_partition_is_consistent(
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

    fn matches_selection_scope(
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

    fn accepts_scoped_operational_row(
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

    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::CurrentRequestWork(_) => false,
            Self::MysqlScheduledEvent(event) => event_fits_source(event, source),
            Self::MysqlGroupReplication(point) => group_point_fits_source(point, source),
            Self::MariadbGalera(point) => galera_point_fits_source(point, source),
            _ => true,
        }
    }

    fn withdraw_for_sharing(&mut self) -> crate::redact::FactShareDisposition {
        crate::redact::mysql::withdraw_for_sharing(self)
    }

    fn redact_for_sharing(
        &mut self,
        _obs_source: &mut crate::SourceId,
        _sources: &mut [crate::SourceOutcome],
    ) -> crate::redact::FactShareDisposition {
        crate::redact::mysql::redact_for_sharing(self)
    }

    fn fits_current_request_work_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::CurrentRequestWork(point) => mysql_request_work_fits_source(point, source),
            _ => false,
        }
    }

    fn matches_current_request_work_snapshot(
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

    fn native_failure_descriptor(
        &self,
    ) -> Option<crate::analysis::views::native_failures::NativeFailureDescriptor<'_>> {
        use crate::analysis::views::native_failures::{NativeFailureDescriptor, explanation_entry};
        let Self::ErrorLog(evidence) = self else { return None };
        Some(NativeFailureDescriptor {
            source: &evidence.source,
            has_resource: evidence.resource.is_some(),
            is_valid: evidence.is_valid(),
            engine_limitations: Vec::new(),
            entries: evidence
                .observations
                .iter()
                .map(|row| {
                    let (title, explanation, investigation) = culprit_mysql_knowledge::native_failures::explanation(
                        row.error_code.as_deref(),
                        row.subsystem.as_deref(),
                        &row.priority,
                    )
                    .unwrap_or_else(culprit_check_kit::sections::unclassified_failure_texts);
                    explanation_entry(row.position, title, explanation, investigation)
                })
                .collect(),
        })
    }

    fn request_work_entry(&self) -> culprit_model::Result<crate::CurrentRequestWorkEntry> {
        use crate::analysis::current_request_work::build_entry;
        use culprit_model::{Error, locate_error, t};
        use culprit_mysql_knowledge::request_work as statement_event;
        let Self::CurrentRequestWork(row) = self else {
            return Err(locate_error!(Error::invalid(t!("view.current_request_work.invalid"))));
        };
        Ok(build_entry(
            row.key()?,
            row.observed_at.clone(),
            row.actor.clone(),
            row.database.clone(),
            row.scope,
            row.statement_identity.clone(),
            row.statement.clone(),
            None,
            statement_event::details(&row.work),
        ))
    }

    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)> {
        match self {
            Self::ScheduledEvents { snapshot, read_complete } => Some((snapshot.as_ref(), *read_complete)),
            _ => None,
        }
    }

    fn failure_context(&self) -> Option<(u32, DefinitionPayload, Option<ActivityClient>)> {
        let Self::MysqlErrorLog(row) = self else { return None };
        Some((row.position, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }, None))
    }

    fn project_observation(&self, source: &SourceObservation) -> Result<serde_json::Value> {
        crate::telemetry::publication::project_mysql_observation(self, source)
    }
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
    SourceObservation::activity_source_read(
        snapshot,
        focus_key,
        execution,
        MysqlFact::MetadataLockContextScope(result.into()),
    )
}

impl crate::facts::EngineFact {
    pub fn metadata_lock_context(&self) -> Option<&crate::telemetry::MetadataLockContextDescription> {
        let Self::Mysql(fact) = self else { return None };
        fact.metadata_lock_context()
    }
}

impl EngineFact {
    pub(super) fn mysql_failure_point(&self) -> Option<&MysqlErrorLogObservation> {
        let Self::Mysql(MysqlFact::MysqlErrorLog(row)) = self else { return None };
        Some(row.as_ref())
    }
}

impl From<MysqlErrorLogSnapshot> for EngineFact {
    fn from(snapshot: MysqlErrorLogSnapshot) -> Self {
        MysqlFact::ErrorLog(Box::new(snapshot)).into()
    }
}
