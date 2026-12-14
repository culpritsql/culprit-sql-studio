//! Profile-backed SQL Server readers installed by Workspace.
use super::super::MssqlBinding;
use crate::SourceProfileAdmission;
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::{
    CollectionRequest, RecipeSelector, SnapshotDataset, TelemetryCollection, TelemetrySource,
};
use culprit_model::{Error, ErrorCode, Result, t};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_provider::CounterRead;

#[derive(Clone, Copy)]
enum ProfileRead {
    Activity,
    Cleanup,
    Settings,
    Deadlock,
    Counters(CounterRead),
    Operational,
}

const PROFILE_READS: &[(TelemetryCollection, ProfileRead)] = &[
    (TelemetryCollection::Activity, ProfileRead::Activity),
    (TelemetryCollection::DeadlockHistory, ProfileRead::Deadlock),
    (TelemetryCollection::Snapshot(SnapshotDataset::Cleanup), ProfileRead::Cleanup),
    (
        TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::MemoryFailures))),
        ProfileRead::Counters(CounterRead::MemoryFailures),
    ),
    (TelemetryCollection::Snapshot(SnapshotDataset::Operational), ProfileRead::Operational),
    (TelemetryCollection::Snapshot(SnapshotDataset::Settings), ProfileRead::Settings),
    (
        TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters))),
        ProfileRead::Counters(CounterRead::Waits),
    ),
];

#[cfg(feature = "collector")]
pub(crate) fn profile_selectors() -> Vec<RecipeSelector> {
    PROFILE_READS.iter().map(|(collection, _)| RecipeSelector::Collection(*collection)).collect()
}

pub(in crate::registry::mssql) fn profile_source(
    binding: &MssqlBinding,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
) -> Result<Box<TelemetrySource>> {
    let selector = profile.selector();
    let (_, read) = PROFILE_READS
        .iter()
        .find(|(collection, _)| selector == RecipeSelector::Collection(*collection))
        .ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("collection.unsupported")))?;
    match read {
        ProfileRead::Activity => binding.census_source(request, Some(profile)),
        ProfileRead::Settings => binding.settings_source(request, Some(profile)),
        ProfileRead::Cleanup => binding.cleanup_source(request, Some(profile)),
        ProfileRead::Deadlock => {
            binding.deadlock_source(request, super::deadlock_selection(request, true)?, Some(profile))
        }
        ProfileRead::Counters(point) => binding.counter_source(*point, request, Some(profile)),
        ProfileRead::Operational => binding.operational_source(request, Some(profile)),
    }
}
