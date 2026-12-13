//! An ordinary snapshot's actual read owner is separate from its native data population and reset evidence.
use super::{
    CollectionDescription, NativeSettingsContext, PagedCaptureHeader, Result, SnapshotCaptureHeader, SnapshotDataset,
    SourceObservation, StateSnapshotDescription, same_time,
};
use culprit_model::{error_detail::CollectionStop, identity::SharedResourceKind};
use culprit_protocol::{NativeReadContext, SourcePartition};

impl SourceObservation {
    /// Completed original acquisition facts only. The caller still authenticates this source and its rows;
    /// public projections, pending headers and matching keys do not restore this private native context.
    pub fn snapshot_acquisition_context(&self) -> Option<&NativeReadContext> {
        match self {
            Self::Snapshot {
                header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }), scope: None, ..
            } => Some(execution),
            _ => None,
        }
    }
    /// Original completed native decoder metadata only, independent of read ownership and public labels.
    pub fn snapshot_settings_context(&self) -> Option<&NativeSettingsContext> {
        match self {
            Self::Snapshot {
                header: Some(SnapshotCaptureHeader::Acquisition { settings_context, .. }),
                scope: None,
                ..
            } => settings_context.as_ref(),
            _ => None,
        }
    }
}

fn execution_is_valid(dataset: SnapshotDataset, from: &str, execution: &NativeReadContext) -> bool {
    matches!(
        dataset,
        SnapshotDataset::Settings
            | SnapshotDataset::StatementCounters
            | SnapshotDataset::StatementDefinitions
            | SnapshotDataset::Replication
    ) && (dataset != SnapshotDataset::Replication
        || culprit_mysql_knowledge::replication::owns_database_replication(&execution.target.engine())
        || culprit_postgres_knowledge::replication::owns_database_replication(&execution.target.engine()))
        && execution.has_qualified_local_owner()
        && execution.target.database().is_some()
        && execution.database_writable.is_some()
        && matches!(&execution.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
            if member.kind == SharedResourceKind::Instance)
        && same_time(from, &execution.observed_from)
}
fn settings_context_is_valid(
    dataset: SnapshotDataset,
    execution: &NativeReadContext,
    settings_context: Option<&NativeSettingsContext>,
) -> bool {
    match (dataset, settings_context) {
        (SnapshotDataset::Settings, Some(context)) => context.is_valid_for(execution.target.engine()),
        (SnapshotDataset::Settings, None) => false,
        (_, None) => true,
        (_, Some(_)) => false,
    }
}
pub(super) fn completed_header_is_valid(
    snapshot: &StateSnapshotDescription,
    execution: &NativeReadContext,
    settings_context: Option<&NativeSettingsContext>,
) -> bool {
    snapshot.is_valid()
        && settings_context_is_valid(snapshot.dataset, execution, settings_context)
        && execution_is_valid(snapshot.dataset, &snapshot.observed_from, execution)
        && same_time(&snapshot.observed_until, &execution.observed_until)
}

pub(super) fn source_is_consistent(source: &CollectionDescription) -> Option<bool> {
    let (dataset, execution, valid) = match &source.observation {
        SourceObservation::PagedSnapshot {
            snapshot,
            header: Some(PagedCaptureHeader::Acquisition { execution, settings_context }),
            scope: None,
        } => (
            snapshot.dataset,
            execution,
            snapshot.is_valid()
                && execution_is_valid(snapshot.dataset, &snapshot.observed_from, execution)
                && settings_context_is_valid(snapshot.dataset, execution, settings_context.as_ref()),
        ),
        SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::Acquisition { execution, settings_context }),
            scope: None,
        } => (snapshot.dataset, execution, completed_header_is_valid(snapshot, execution, settings_context.as_ref())),
        _ => return None,
    };
    let namespace_matches = match dataset {
        SnapshotDataset::Settings => {
            if culprit_mssql::read_sources::settings_acquisition_uses_execution_partition(&execution.target.engine()) {
                source.partition == execution.partition
            } else {
                source.partition == SourcePartition::Target
            }
        }
        SnapshotDataset::StatementCounters | SnapshotDataset::StatementDefinitions | SnapshotDataset::Replication => {
            source.partition == execution.partition
        }
        _ => false,
    };
    Some(valid && namespace_matches && source.target == execution.target)
}

pub(super) fn complete(
    source: &CollectionDescription,
    snapshot: StateSnapshotDescription,
    execution: Box<NativeReadContext>,
    settings_context: Option<NativeSettingsContext>,
) -> Result<CollectionDescription> {
    let SourceObservation::PagedSnapshot {
        snapshot: declared,
        header: Some(PagedCaptureHeader::Acquisition { execution: initial, settings_context: initial_settings }),
        scope: None,
    } = &source.observation
    else {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    };
    if source_is_consistent(source) != Some(true)
        || !declared.accepts_completion(&snapshot)
        || initial_settings != &settings_context
        || !execution.completes_read(initial)
        || !completed_header_is_valid(&snapshot, &execution, settings_context.as_ref())
    {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    };
    let mut completed = source.clone();
    completed.observation = SourceObservation::snapshot_acquisition(snapshot, execution, settings_context);
    if source_is_consistent(&completed) != Some(true) {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(completed)
}

#[cfg(test)]
mod tests;
