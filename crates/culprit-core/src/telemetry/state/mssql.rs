use super::{
    CollectionDescription, CollectionRequest, CollectionStop, CollectionSubject, Result, SnapshotDataset,
    SourceObservation, SourcePartition,
};
use crate::telemetry::MssqlDiagnosticFocus;
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    DiagnosticFocus, FocusedRecipeKind, SnapshotSelectionFocus, cpu_profile_header_is_valid,
    cpu_profile_observation_fits, numa_node_header_is_valid, unscoped_operational_row_fits,
};
use culprit_mssql::dataset::DatasetRules;
use culprit_mssql::request_work::participant::MssqlRequestFocus;
use culprit_mssql::resources::numa_nodes::numa_node_candidate;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;

pub fn is_cached_runtime(snapshot: SnapshotDataset) -> bool {
    snapshot == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime))
}

/// Existing native SQL Server catalog profiles can retain an exact local database acquisition owner.
/// This is data-shape eligibility, not live platform, permission, role or source admission.
pub fn is_mssql_database_catalog(snapshot: SnapshotDataset) -> bool {
    matches!(
        snapshot,
        SnapshotDataset::Tables
            | SnapshotDataset::Indexes
            | SnapshotDataset::Partitions
            | SnapshotDataset::Columns
            | SnapshotDataset::Statistics
            | SnapshotDataset::ForeignKeys
            | SnapshotDataset::CheckConstraints
            | SnapshotDataset::Objects
            | SnapshotDataset::Triggers
    ) || matches!(snapshot, SnapshotDataset::Native(NativeDataset::Mssql(dataset)) if dataset.is_local_catalog())
}

pub(in crate::telemetry) fn validate_focused_request(
    dataset: MssqlDataset,
    request: &CollectionRequest,
    focus: &SnapshotSelectionFocus,
    partition: Option<&SourcePartition>,
) -> Result<()> {
    match (dataset, focus, partition) {
        (MssqlDataset::CurrentRequestMemory, SnapshotSelectionFocus::Request(focus), None) => {
            request.subject.require_database()?;
            if !(DiagnosticFocus::Mssql(MssqlDiagnosticFocus::RequestMemory { focus: focus.clone() })).is_valid() {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
        }
        (MssqlDataset::CompilerAdmission, SnapshotSelectionFocus::Request(focus), None) => {
            request.subject.require_database()?;
            if !focus.is_compilation_admission_focus() {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
        }
        (MssqlDataset::CompilerAdmission, SnapshotSelectionFocus::Request(focus), Some(partition)) => {
            if !focus.is_compilation_admission_focus() {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
            request.validate_shared_participant(focus, partition)?;
        }
        (MssqlDataset::PageWaitTargets, SnapshotSelectionFocus::Wait(focus), None) => {
            if request.subject != CollectionSubject::Database || !focus.is_valid_for(&request.subject) {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
        }
        (MssqlDataset::PageWaitTargets, SnapshotSelectionFocus::Wait(focus), Some(partition)) => {
            if !focus.is_valid_for(&request.subject) {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
            request.validate_shared_participant(focus.participant(), partition)?;
        }
        _ => return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
    }
    Ok(())
}

pub(in crate::telemetry) fn accepts_unscoped_row(
    dataset: MssqlDataset,
    row: &crate::Observation,
    source: &CollectionDescription,
) -> Result<bool> {
    match dataset {
        MssqlDataset::ProcessCpu => Ok(cpu_profile_observation_fits(row, source)),
        MssqlDataset::NumaNodes if !matches!(&row.body, crate::ObservationBody::CounterSet(sample) if numa_node_candidate(sample)) => {
            Ok(false)
        }
        MssqlDataset::Cdc | MssqlDataset::ChangeFeed if !matches!(&row.body, crate::ObservationBody::Engine(fact) if fact.is_change_capture_sample()) => {
            Ok(false)
        }
        _ => unscoped_operational_row_fits(row, source),
    }
}

pub(in crate::telemetry) fn focused_recipe(
    dataset: MssqlDataset,
    focus: &SnapshotSelectionFocus,
    partition: Option<&SourcePartition>,
) -> Option<FocusedRecipeKind> {
    match (dataset, focus, partition) {
        (MssqlDataset::CurrentRequestMemory, SnapshotSelectionFocus::Request(_), None) => {
            Some(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::RequestMemory))
        }
        (MssqlDataset::CompilerAdmission, SnapshotSelectionFocus::Request(_), _) => {
            Some(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CompilationAdmission))
        }
        (MssqlDataset::PageWaitTargets, SnapshotSelectionFocus::Wait(_), _) => {
            Some(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait))
        }
        _ => None,
    }
}
pub(in crate::telemetry) fn partition_verdict(dataset: MssqlDataset, source: &CollectionDescription) -> Option<bool> {
    match dataset {
        _ if !dataset.permits_target(&source.target) => Some(false),
        MssqlDataset::ProcessCpu => Some(cpu_profile_header_is_valid(source)),
        MssqlDataset::NumaNodes => Some(numa_node_header_is_valid(source)),
        MssqlDataset::SuspectPages | MssqlDataset::DatabasePerformanceCounters | MssqlDataset::BackupHistory => {
            Some(false)
        }
        MssqlDataset::PageWaitTargets
            if matches!(source.observation, SourceObservation::Snapshot { header: None, scope: None, .. }) =>
        {
            Some(false)
        }
        _ => None,
    }
}
