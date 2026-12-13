//! One original-input scope policy serves the queue and its source-free qualification disclosure.
use super::{
    CollectionDescription, CollectionTarget, Deserialize, DiagnosticSourceKind, ProviderIncidentSource, Serialize,
    SharedResourceKind, SnapshotDataset, SourcePartition, TS,
};
use crate::telemetry::NativeDataset;
use crate::telemetry::SourceObservation;
use culprit_clickhouse_knowledge::health::original::{owns_operational_source, qualifies_diagnostic_target};
use culprit_model::t;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum DiagnosticInputIneligibility {
    OriginalSourceUnavailable,
    SharedOwnershipUnavailable,
    SharedOwnerMismatch,
    NativeEpochUnavailable,
    DatabaseReadOwnerUnavailable,
    HistoricalNamespaceUnavailable,
    UnsupportedSource,
    InvalidSource,
}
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
        Ok(source) => DiagnosticInputQualification::Qualified { source },
        Err(reason) => DiagnosticInputQualification::Ineligible { reason },
    }
}
fn qualify(source: &CollectionDescription) -> std::result::Result<DiagnosticSourceKind, DiagnosticInputIneligibility> {
    use DiagnosticInputIneligibility as Issue;
    if !source.target.is_valid() {
        return Err(Issue::InvalidSource);
    }
    if let SourceObservation::QueryHistory(history) = &source.observation {
        use culprit_mssql::query_store::identity::{QueryHistoryOwnerGap, qualify_query_history_owner};
        qualify_query_history_owner(
            &source.source,
            &source.target,
            &source.partition,
            history.acquisition_owner.as_deref(),
        )
        .map_err(|gap| match gap {
            QueryHistoryOwnerGap::UnsupportedSource => Issue::UnsupportedSource,
            QueryHistoryOwnerGap::HistoricalNamespaceUnavailable => Issue::HistoricalNamespaceUnavailable,
            QueryHistoryOwnerGap::ReadOwnerUnavailable => Issue::DatabaseReadOwnerUnavailable,
        })?;
        return (history.is_valid() && source.partition_is_consistent())
            .then_some(DiagnosticSourceKind::QueryHistory)
            .ok_or(Issue::InvalidSource);
    }
    if let SourceObservation::EventHistory { history: events, scope: None } = &source.observation {
        if events.unavailable_error.is_some() {
            return Err(Issue::OriginalSourceUnavailable);
        }
        let engine = source.target.engine();
        if !(culprit_mssql::native_failures::owns_failure_history(&engine)
            || culprit_mysql_knowledge::native_failures::owns_failure_history(&engine)
            || culprit_postgres_knowledge::native_failures::owns_failure_history(&engine))
        {
            return Err(Issue::UnsupportedSource);
        }
        if !events.is_valid() || !source.partition.is_valid_for(&source.target) {
            return Err(Issue::InvalidSource);
        }
        match &source.target {
            CollectionTarget::Shared(owner) => {
                if owner.kind != SharedResourceKind::Instance {
                    return Err(Issue::SharedOwnershipUnavailable);
                }
                let SourcePartition::InstanceLocal { member, epoch } = &source.partition else {
                    return Err(Issue::SharedOwnershipUnavailable);
                };
                let member = member.as_ref().ok_or(Issue::SharedOwnershipUnavailable)?;
                if member != owner {
                    return Err(Issue::SharedOwnerMismatch);
                }
                if epoch.is_none() {
                    return Err(Issue::NativeEpochUnavailable);
                }
            }
            CollectionTarget::Database(_) => {
                if source.partition != SourcePartition::Target || !source.is_partition_qualified() {
                    return Err(Issue::DatabaseReadOwnerUnavailable);
                }
            }
            CollectionTarget::ConfiguredConnection(_) => return Err(Issue::UnsupportedSource),
        }
        return source.partition_is_consistent().then_some(DiagnosticSourceKind::Deadlocks).ok_or(Issue::InvalidSource);
    }
    if let Some(input) = ProviderIncidentSource::classify(source) {
        return Ok(DiagnosticSourceKind::Provider(input));
    }
    let snapshot = source.observation.snapshot().ok_or(Issue::UnsupportedSource)?;
    let engine = source.target.engine();
    let kind = if snapshot.dataset == SnapshotDataset::Operational
        && matches!(source.observation, SourceObservation::Snapshot { header: None, scope: None, .. })
        && owns_operational_source(&engine, &source.source)
    {
        DiagnosticSourceKind::ClickHouseOperational
    } else if snapshot.dataset == SnapshotDataset::NativeFailures
        && (culprit_mssql::native_failures::owns_failure_history(&engine)
            || culprit_mysql_knowledge::native_failures::owns_failure_history(&engine)
            || culprit_postgres_knowledge::native_failures::owns_failure_history(&engine))
    {
        DiagnosticSourceKind::NativeFailures
    } else if let Some(kind) = incident_family(snapshot.dataset, &engine) {
        kind
    } else {
        return Err(Issue::UnsupportedSource);
    };
    if !snapshot.is_valid() || !source.partition.is_valid_for(&source.target) {
        return Err(Issue::InvalidSource);
    }
    match (&source.target, kind) {
        (_, DiagnosticSourceKind::ClickHouseOperational)
            if qualifies_diagnostic_target(&source.target, &source.partition, &source.source) => {}
        (
            CollectionTarget::Shared(owner),
            DiagnosticSourceKind::MemoryFailures
            | DiagnosticSourceKind::NativeFailures
            | DiagnosticSourceKind::WorkerQueues,
        ) => {
            // The existing pool header has no member/process binding. Its native rows remain useful, but a pool
            // name, target-only namespace or instance member does not fill that missing pool authority.
            if owner.kind != SharedResourceKind::Instance
                && !(kind == DiagnosticSourceKind::WorkerQueues && owner.kind == SharedResourceKind::Node)
            {
                return Err(Issue::SharedOwnershipUnavailable);
            }
            let SourcePartition::InstanceLocal { member, epoch } = &source.partition else {
                return Err(Issue::SharedOwnershipUnavailable);
            };
            let member = member.as_ref().ok_or(Issue::SharedOwnershipUnavailable)?;
            if member != owner {
                return Err(Issue::SharedOwnerMismatch);
            }
            if epoch.is_none() {
                return Err(Issue::NativeEpochUnavailable);
            }
        }
        (
            CollectionTarget::Database(_),
            DiagnosticSourceKind::Cleanup | DiagnosticSourceKind::TaskSpace | DiagnosticSourceKind::WorkerQueues,
        ) => {
            let SourcePartition::InstanceLocal { member: Some(member), epoch } = &source.partition else {
                return Err(Issue::DatabaseReadOwnerUnavailable);
            };
            if member.kind != SharedResourceKind::Instance
                && !(kind == DiagnosticSourceKind::WorkerQueues && member.kind == SharedResourceKind::Node)
            {
                return Err(Issue::DatabaseReadOwnerUnavailable);
            }
            if epoch.is_none() {
                return Err(Issue::NativeEpochUnavailable);
            }
        }
        (CollectionTarget::Database(database), DiagnosticSourceKind::NativeFailures)
            if culprit_mssql::native_failures::extended_events::owns_database_events(database, &source.source) =>
        {
            if database.incarnation.is_none() {
                return Err(Issue::DatabaseReadOwnerUnavailable);
            }
            let SourcePartition::InstanceLocal { member: None, epoch } = &source.partition else {
                return Err(Issue::DatabaseReadOwnerUnavailable);
            };
            if epoch.is_none() {
                return Err(Issue::NativeEpochUnavailable);
            }
        }
        (_, DiagnosticSourceKind::MemoryFailures | DiagnosticSourceKind::NativeFailures) => {
            return Err(Issue::SharedOwnershipUnavailable);
        }
        _ => return Err(Issue::DatabaseReadOwnerUnavailable),
    }
    source.partition_is_consistent().then_some(kind).ok_or(Issue::InvalidSource)
}

fn incident_family(snapshot: SnapshotDataset, engine: &culprit_model::EngineId) -> Option<DiagnosticSourceKind> {
    use culprit_mssql::dataset::{IncidentDataset, IncidentFamily};

    let dataset = match snapshot {
        SnapshotDataset::Operational => IncidentDataset::Operational,
        SnapshotDataset::Cleanup => IncidentDataset::Cleanup,
        SnapshotDataset::Native(NativeDataset::Mssql(native)) => IncidentDataset::Native(native),
        _ => return None,
    };
    Some(match dataset.incident_family(engine)? {
        IncidentFamily::WorkerQueues => DiagnosticSourceKind::WorkerQueues,
        IncidentFamily::Cleanup => DiagnosticSourceKind::Cleanup,
        IncidentFamily::MemoryFailures => DiagnosticSourceKind::MemoryFailures,
        IncidentFamily::TaskSpace => DiagnosticSourceKind::TaskSpace,
    })
}
