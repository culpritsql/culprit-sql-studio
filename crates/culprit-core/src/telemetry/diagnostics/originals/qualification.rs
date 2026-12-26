//! One original-input scope policy serves the queue and its source-free qualification disclosure.
use super::{
    CollectionDescription, CollectionTarget, DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticScope,
    DiagnosticSourceKind, ProviderIncidentSource, SnapshotDataset, SourcePartition, conditions,
};
use crate::NativeDiagnosticInputs;
use crate::facts::FailureHistory;
use crate::retained_synthesis::collected_evidence::own::permits_source;
use crate::telemetry::{SourceObservation, recorded_history::counted_source};
use culprit_model::{MeasurementScope, SharedResourceKind};
use culprit_protocol::{DiagnosticInputIneligibility, QueryIdGeneration, qualify_history_reader};

type QualifiedDiagnosticInput = Result<(DiagnosticSourceKind, MeasurementScope), DiagnosticInputIneligibility>;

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
    if !permits_source(&engine, name) {
        return Err(DiagnosticInputIneligibility::UnsupportedSource);
    }
    let input = match &source.observation {
        SourceObservation::QueryHistory(history) => {
            <dyn NativeDiagnosticInputs>::for_target(target, |owner| {
                owner.query_history_namespace(name, target, partition, &history.query_ids)
            })?;
            qualify_history_reader(target, history.acquisition_owner.as_deref())?;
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
    } else if snapshot.dataset == SnapshotDataset::StatementCounters
        && let Some(counted) = counted_source(target, &source.source)
    {
        (counted.history)(partition).map(|_| (DiagnosticSourceKind::StatementCounters, MeasurementScope::Database))
    } else {
        conditions::qualify(source)
            .ok_or(DiagnosticInputIneligibility::UnsupportedSource)?
            .map(|(family, measured)| (DiagnosticSourceKind::Engine(family), measured))
    };
    if !snapshot.is_valid() || !partition.is_valid_for(target) {
        return Err(DiagnosticInputIneligibility::InvalidSource);
    }
    input
}

/// Whether the hours of this history belong to one database, so that an incident can go on from one to the next.
fn qualify_hours(scope: &DiagnosticScope) -> Result<(), DiagnosticInputIneligibility> {
    let DiagnosticScope { target, partition, source, .. } = scope;
    let query_ids = QueryIdGeneration::of_scope(scope);
    match (&scope.population, counted_source(target, source)) {
        (DiagnosticPopulation::QueryHistory { .. }, None) => {
            <dyn NativeDiagnosticInputs>::for_target(target, |owner| {
                owner.query_history_namespace(source, target, partition, &query_ids)
            })
        }
        // The history itself names the server that counts.
        (DiagnosticPopulation::CountedHistory { .. }, Some(_))
            if *partition == SourcePartition::Target && query_ids.owner(target).is_some() =>
        {
            Ok(())
        }
        _ => Err(DiagnosticInputIneligibility::HistoricalNamespaceUnavailable),
    }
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
        let target = &scope.target;
        let partition = &scope.partition;
        let engine = target.engine();
        let is_history = scope.population.history().is_some();
        // The hours of a history aren't tied to a run of the server, but to the IDs of its queries.
        if (!is_history && scope.native_epoch.as_deref() != partition.native_epoch())
            || self.admission_owner().is_some_and(|owner| owner != engine)
            || !permits_source(&engine, &scope.source)
        {
            return false;
        }
        let source = match (&scope.population, self) {
            (_, Self::HeavyStatement { .. }) if is_history => {
                return qualify_hours(scope).is_ok() && scope.measurement_scope == MeasurementScope::Database;
            }
            (DiagnosticPopulation::Source { source, .. }, _) => source,
            _ => return false,
        };
        let qualified = match self {
            Self::Provider { incident } => {
                let input = incident.source();
                return *source == DiagnosticSourceKind::Provider(input) && input.fits_scope(scope);
            }
            Self::RepeatedFailure { .. } => failure_scope(target, partition, &scope.source),
            Self::Engine(condition) => match condition.family() {
                None => failure_scope(target, partition, &scope.source),
                Some(_) if !condition.known().fits_measurement(scope.measurement_scope) => return false,
                Some(family) => family
                    .qualify(target, partition, &scope.source)
                    .map(|measured| (DiagnosticSourceKind::Engine(family), measured)),
            },
            Self::DeadlockEvent if FailureHistory::for_engine(&engine).is_some() => deadlock_scope(target, partition),
            Self::DeadlockEvent | Self::HeavyStatement { .. } => return false,
        };
        qualified == Ok((*source, scope.measurement_scope))
    }
}
