//! One original-input scope policy serves the queue and its source-free qualification disclosure.
use super::{
    CollectionDescription, CollectionTarget, DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticScope,
    DiagnosticSourceKind, ProviderIncidentSource, SnapshotDataset, SourcePartition,
};
use crate::facts::FailureHistory;
use crate::telemetry::SourceObservation;
use crate::{NativeDiagnosticInputs, QualifiedDiagnosticInput};
use culprit_model::{MeasurementScope, SharedResourceKind};
use culprit_mssql::diagnostic_signal::original::MssqlOriginalCondition;
use culprit_protocol::DiagnosticInputIneligibility;

pub type DiagnosticInputQualification = culprit_protocol::DiagnosticInputQualification<DiagnosticSourceKind>;

pub fn diagnostic_original_input_qualification(source: Option<&CollectionDescription>) -> DiagnosticInputQualification {
    let result = source.ok_or(DiagnosticInputIneligibility::OriginalSourceUnavailable).and_then(qualify);
    match result {
        Ok((source, _)) => DiagnosticInputQualification::Qualified { source },
        Err(reason) => DiagnosticInputQualification::Ineligible { reason },
    }
}

pub(super) fn qualify(source: &CollectionDescription) -> QualifiedDiagnosticInput {
    let target = &source.target;
    let partition = &source.partition;
    let name = &source.source;
    if !target.is_valid() {
        return Err(DiagnosticInputIneligibility::InvalidSource);
    }
    let engine = target.engine();
    if !<dyn NativeDiagnosticInputs>::permits_source(&engine, name) {
        return Err(DiagnosticInputIneligibility::UnsupportedSource);
    }
    let input = match &source.observation {
        SourceObservation::QueryHistory(history) => {
            <dyn NativeDiagnosticInputs>::for_target(target, |owner| {
                owner.query_history_owner(name, target, partition, history.acquisition_owner.as_deref())
            })?;
            if !history.is_valid() {
                return Err(DiagnosticInputIneligibility::InvalidSource);
            }
            (DiagnosticSourceKind::QueryHistory, MeasurementScope::Database)
        }
        SourceObservation::EventHistory { history: events, scope: None } => {
            if events.unavailable_error.is_some() {
                return Err(DiagnosticInputIneligibility::OriginalSourceUnavailable);
            }
            if FailureHistory::for_engine(&engine).is_none() {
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

fn qualify_snapshot(source: &CollectionDescription) -> QualifiedDiagnosticInput {
    let snapshot = source.observation.snapshot().ok_or(DiagnosticInputIneligibility::UnsupportedSource)?;
    let target = &source.target;
    let partition = &source.partition;
    let input = if snapshot.dataset == SnapshotDataset::NativeFailures
        && FailureHistory::for_engine(&target.engine()).is_some()
    {
        failure_scope(target, partition, &source.source)
    } else {
        <dyn NativeDiagnosticInputs>::for_target(target, |owner| owner.snapshot(source))
            .ok_or(DiagnosticInputIneligibility::UnsupportedSource)?
    };
    if !snapshot.is_valid() || !partition.is_valid_for(target) {
        return Err(DiagnosticInputIneligibility::InvalidSource);
    }
    input
}

fn deadlock_scope(target: &CollectionTarget, partition: &SourcePartition) -> QualifiedDiagnosticInput {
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

fn failure_scope(target: &CollectionTarget, partition: &SourcePartition, source: &str) -> QualifiedDiagnosticInput {
    let measurement = if matches!(target, CollectionTarget::Shared(_)) {
        partition.diagnostic_member(target, |kind| kind == SharedResourceKind::Instance)?;
        MeasurementScope::Server
    } else {
        <dyn NativeDiagnosticInputs>::for_target(target, |owner| {
            owner.database_failure_events(target, partition, source)
        })?;
        MeasurementScope::Database
    };
    Ok((DiagnosticSourceKind::NativeFailures, measurement))
}

impl DiagnosticOriginalCondition {
    /// A retained condition keeps its original owner, measurement and process epoch.
    /// Reopening evidence still authenticates the source header and row separately.
    pub(in crate::telemetry::diagnostics) fn fits_original_scope(&self, scope: &DiagnosticScope) -> bool {
        let DiagnosticPopulation::Source { source, .. } = &scope.population else { return false };
        let target = &scope.target;
        let partition = &scope.partition;
        let engine = target.engine();
        if scope.native_epoch.as_deref() != partition.native_epoch()
            || self.admission_owner().is_some_and(|owner| owner != engine)
            || !<dyn NativeDiagnosticInputs>::permits_source(&engine, &scope.source)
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
                <dyn NativeDiagnosticInputs>::for_target(target, |owner| {
                    owner.query_history_namespace(&scope.source, target, partition)
                })
                .map(|()| (DiagnosticSourceKind::QueryHistory, MeasurementScope::Database))
            }
            Self::MysqlError | Self::PostgresFailure | Self::Mssql(MssqlOriginalCondition::ExtendedEvent) => {
                failure_scope(target, partition, &scope.source)
            }
            Self::Mssql(condition) => condition
                .resource_family()
                .ok_or(DiagnosticInputIneligibility::UnsupportedSource)
                .and_then(|family| crate::engines::mssql::resource_scope(family, target, partition)),
            Self::DeadlockEvent if FailureHistory::for_engine(&engine).is_some() => deadlock_scope(target, partition),
            Self::DeadlockEvent => return false,
        };
        qualified == Ok((*source, scope.measurement_scope))
    }
}
