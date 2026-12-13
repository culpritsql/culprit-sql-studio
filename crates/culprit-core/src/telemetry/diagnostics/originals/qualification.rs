//! One original-input scope policy serves the queue and its source-free qualification disclosure.
use super::{
    CollectionDescription, CollectionTarget, Deserialize, DiagnosticOriginalCondition, DiagnosticPopulation,
    DiagnosticScope, DiagnosticSourceKind, ProviderIncidentSource, Serialize, SnapshotDataset, SourcePartition, TS,
};
use crate::telemetry::NativeDataset;
use crate::telemetry::SourceObservation;
use culprit_clickhouse_knowledge::health::original::{owns_operational_source, qualifies_diagnostic_target};
use culprit_model::{EngineId, MeasurementScope, SharedResourceKind, t};
use culprit_mssql::dataset::IncidentFamily;
use culprit_mssql::diagnostic_signal::original::MssqlOriginalCondition;
use culprit_mssql::query_store::identity::{qualify_query_history_namespace, qualify_query_history_owner};
use culprit_protocol::DiagnosticInputIneligibility;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum DiagnosticInputQualification {
    Qualified { source: DiagnosticSourceKind },
    Ineligible { reason: DiagnosticInputIneligibility },
}
impl DiagnosticInputQualification {
    pub fn source(self) -> Option<DiagnosticSourceKind> {
        match self {
            Self::Qualified { source } => Some(source),
            Self::Ineligible { .. } => None,
        }
    }
    pub fn explanation(self) -> String {
        match self {
            Self::Qualified { .. } => t!("view.incident_input.qualified"),
            Self::Ineligible { reason } => match reason {
                DiagnosticInputIneligibility::OriginalSourceUnavailable => {
                    t!("view.incident_input.original_unavailable")
                }
                DiagnosticInputIneligibility::SharedOwnershipUnavailable => {
                    t!("view.incident_input.shared_unavailable")
                }
                DiagnosticInputIneligibility::SharedOwnerMismatch => t!("view.incident_input.shared_mismatch"),
                DiagnosticInputIneligibility::NativeEpochUnavailable => t!("view.incident_input.epoch_unavailable"),
                DiagnosticInputIneligibility::DatabaseReadOwnerUnavailable => {
                    t!("view.incident_input.read_owner_unavailable")
                }
                DiagnosticInputIneligibility::HistoricalNamespaceUnavailable => {
                    t!("view.incident_input.history_namespace_unavailable")
                }
                DiagnosticInputIneligibility::UnsupportedSource => t!("view.incident_input.unsupported"),
                DiagnosticInputIneligibility::InvalidSource => t!("view.incident_input.invalid"),
            },
        }
    }
}
pub fn diagnostic_original_input_qualification(source: Option<&CollectionDescription>) -> DiagnosticInputQualification {
    let result = source.ok_or(DiagnosticInputIneligibility::OriginalSourceUnavailable).and_then(qualify);
    match result {
        Ok((source, _)) => DiagnosticInputQualification::Qualified { source },
        Err(reason) => DiagnosticInputQualification::Ineligible { reason },
    }
}

type QualifiedInput = Result<(DiagnosticSourceKind, MeasurementScope), DiagnosticInputIneligibility>;

pub(super) fn qualify(source: &CollectionDescription) -> QualifiedInput {
    let target = &source.target;
    let partition = &source.partition;
    let name = &source.source;
    if !target.is_valid() {
        return Err(DiagnosticInputIneligibility::InvalidSource);
    }
    let engine = target.engine();
    let input = match &source.observation {
        SourceObservation::QueryHistory(history) => {
            qualify_query_history_owner(name, target, partition, history.acquisition_owner.as_deref())?;
            if !history.is_valid() {
                return Err(DiagnosticInputIneligibility::InvalidSource);
            }
            (DiagnosticSourceKind::QueryHistory, MeasurementScope::Database)
        }
        SourceObservation::EventHistory { history: events, scope: None } => {
            if events.unavailable_error.is_some() {
                return Err(DiagnosticInputIneligibility::OriginalSourceUnavailable);
            }
            if !owns_failure_history(&engine) {
                return Err(DiagnosticInputIneligibility::UnsupportedSource);
            }
            if !events.is_valid() || !partition.is_valid_for(target) {
                return Err(DiagnosticInputIneligibility::InvalidSource);
            }
            deadlock_scope(target, partition)?
        }
        _ => {
            if let Some((input, measurement)) = ProviderIncidentSource::classify(source) {
                return Ok((DiagnosticSourceKind::Provider(input), measurement));
            }
            qualify_snapshot(source)?
        }
    };
    source.partition_is_consistent().then_some(input).ok_or(DiagnosticInputIneligibility::InvalidSource)
}

fn qualify_snapshot(source: &CollectionDescription) -> QualifiedInput {
    let snapshot = source.observation.snapshot().ok_or(DiagnosticInputIneligibility::UnsupportedSource)?;
    let target = &source.target;
    let partition = &source.partition;
    let engine = target.engine();
    let validate = || {
        (snapshot.is_valid() && partition.is_valid_for(target))
            .then_some(())
            .ok_or(DiagnosticInputIneligibility::InvalidSource)
    };
    match snapshot.dataset {
        SnapshotDataset::Operational
            if matches!(source.observation, SourceObservation::Snapshot { header: None, scope: None, .. })
                && owns_operational_source(&engine, &source.source) =>
        {
            validate()?;
            qualifies_diagnostic_target(target, partition, &source.source)
                .then(|| (DiagnosticSourceKind::ClickHouseOperational, target.measurement_scope()))
                .ok_or(DiagnosticInputIneligibility::DatabaseReadOwnerUnavailable)
        }
        SnapshotDataset::NativeFailures if owns_failure_history(&engine) => {
            validate()?;
            failure_scope(target, partition, &source.source)
        }
        dataset => {
            let family = dataset
                .try_map_native(NativeDataset::mssql)
                .and_then(|dataset| IncidentFamily::for_dataset(dataset, &engine))
                .ok_or(DiagnosticInputIneligibility::UnsupportedSource)?;
            validate()?;
            resource_scope(family, target, partition)
        }
    }
}

fn owns_failure_history(engine: &EngineId) -> bool {
    culprit_mssql::native_failures::owns_failure_history(engine)
        || culprit_mysql_knowledge::native_failures::owns_failure_history(engine)
        || culprit_postgres_knowledge::native_failures::owns_failure_history(engine)
}

fn deadlock_scope(target: &CollectionTarget, partition: &SourcePartition) -> QualifiedInput {
    let measurement = match target {
        CollectionTarget::Shared(_) => {
            partition.diagnostic_member(target, |kind| kind == SharedResourceKind::Instance)?;
            MeasurementScope::Server
        }
        CollectionTarget::Database(_) if *partition == SourcePartition::Target => MeasurementScope::Database,
        CollectionTarget::Database(_) => return Err(DiagnosticInputIneligibility::DatabaseReadOwnerUnavailable),
        CollectionTarget::ConfiguredConnection(_) => return Err(DiagnosticInputIneligibility::UnsupportedSource),
    };
    Ok((DiagnosticSourceKind::Deadlocks, measurement))
}

fn failure_scope(target: &CollectionTarget, partition: &SourcePartition, source: &str) -> QualifiedInput {
    let measurement = if matches!(target, CollectionTarget::Shared(_)) {
        partition.diagnostic_member(target, |kind| kind == SharedResourceKind::Instance)?;
        MeasurementScope::Server
    } else {
        culprit_mssql::native_failures::extended_events::qualify_database_events(target, partition, source)?;
        MeasurementScope::Database
    };
    Ok((DiagnosticSourceKind::NativeFailures, measurement))
}

impl From<IncidentFamily> for DiagnosticSourceKind {
    fn from(family: IncidentFamily) -> Self {
        match family {
            IncidentFamily::WorkerQueues => DiagnosticSourceKind::WorkerQueues,
            IncidentFamily::Cleanup => DiagnosticSourceKind::Cleanup,
            IncidentFamily::MemoryFailures => DiagnosticSourceKind::MemoryFailures,
            IncidentFamily::TaskSpace => DiagnosticSourceKind::TaskSpace,
        }
    }
}

fn resource_scope(family: IncidentFamily, target: &CollectionTarget, partition: &SourcePartition) -> QualifiedInput {
    Ok((family.into(), family.qualify(target, partition)?))
}

impl DiagnosticOriginalCondition {
    /// A retained condition keeps its original owner, measurement and process epoch.
    /// Reopening evidence still authenticates the source header and row separately.
    pub(super) fn fits_original_scope(&self, scope: &DiagnosticScope) -> bool {
        let DiagnosticPopulation::Source { source, .. } = &scope.population else { return false };
        let target = &scope.target;
        let partition = &scope.partition;
        let engine = target.engine();
        if scope.native_epoch.as_deref() != partition.native_epoch()
            || self.admission_owner().is_some_and(|owner| owner != engine)
        {
            return false;
        }
        let qualified = match self {
            Self::Provider { incident } => {
                let input = incident.source();
                return *source == DiagnosticSourceKind::Provider(input) && input.fits_scope(scope);
            }
            Self::ClickHouse(condition) => {
                return *source == DiagnosticSourceKind::ClickHouseOperational
                    && condition.fits_scope(target, partition, &scope.source, scope.measurement_scope);
            }
            Self::Mssql(MssqlOriginalCondition::QueryHistory { .. }) => {
                qualify_query_history_namespace(&scope.source, target, partition)
                    .map(|()| (DiagnosticSourceKind::QueryHistory, MeasurementScope::Database))
            }
            Self::MysqlError | Self::PostgresFailure | Self::Mssql(MssqlOriginalCondition::ExtendedEvent) => {
                failure_scope(target, partition, &scope.source)
            }
            Self::Mssql(condition) => condition
                .resource_family()
                .ok_or(DiagnosticInputIneligibility::UnsupportedSource)
                .and_then(|family| resource_scope(family, target, partition)),
            Self::DeadlockEvent if owns_failure_history(&engine) => deadlock_scope(target, partition),
            Self::DeadlockEvent => return false,
        };
        qualified == Ok((*source, scope.measurement_scope))
    }
}
