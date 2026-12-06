//! Profile-backed SQL Server readers installed by Workspace.
use super::super::MssqlBinding;
use culprit_core::telemetry::{
    CollectionRequest, MssqlDataset, RecipeSelector, SnapshotDataset, SourceProfileAdmission, TelemetryCollection,
    TelemetrySource,
};
use culprit_model::{Error, ErrorCode, Result, t};

#[derive(Clone, Copy)]
enum ProfileRead {
    Activity,
    Cleanup,
    Settings,
    Deadlock,
    State,
}

const PROFILE_READS: &[(TelemetryCollection, ProfileRead)] = &[
    (TelemetryCollection::Activity, ProfileRead::Activity),
    (TelemetryCollection::DeadlockHistory, ProfileRead::Deadlock),
    (TelemetryCollection::Snapshot(SnapshotDataset::Cleanup), ProfileRead::Cleanup),
    (TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::MemoryFailures)), ProfileRead::State),
    (TelemetryCollection::Snapshot(SnapshotDataset::Operational), ProfileRead::State),
    (TelemetryCollection::Snapshot(SnapshotDataset::Settings), ProfileRead::Settings),
    (TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::WaitCounters)), ProfileRead::State),
];

#[cfg(any(feature = "collector", test))]
pub(crate) fn profile_selectors() -> Vec<RecipeSelector> {
    PROFILE_READS.iter().map(|(collection, _)| RecipeSelector::Collection(*collection)).collect()
}

pub(in crate::registry::mssql) fn profile_source(
    binding: &MssqlBinding,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
) -> Result<Box<dyn TelemetrySource>> {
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
        ProfileRead::State => {
            binding.0.telemetry_source_for_profile(request, profile, super::super::builtin_safety::verify)
        }
    }
}
