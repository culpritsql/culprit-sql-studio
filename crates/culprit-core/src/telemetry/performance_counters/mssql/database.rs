//! The selected population binds one original native database identity, never a database-looking counter label.
use crate::SourceState;
use crate::telemetry::MssqlDataset;
use crate::telemetry::{
    CollectionDescription, DATABASE_PERFORMANCE_NAME_PROPERTY, NativeCounterSet, SnapshotDataset, SourceObservation,
    StateSnapshotDescription, database_performance_name_is_admissible, validate_database_performance_identity,
};
use crate::{Error, Result};
use culprit_model::{ObservationBounds, SharedResourceKind};
use culprit_mssql::resources::performance::PROFILE;
use culprit_protocol::{CollectionStop, NativeReadContext, SourcePartition};

pub fn database_performance_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::DatabasePerformanceCounters)
        && snapshot.records <= 1
        && matches!(snapshot.sources.as_slice(),[source] if source.source==crate::source_id::PERFORMANCE_COUNTERS && source.records==snapshot.records && source.state!=SourceState::Empty)
}

pub fn database_performance_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::DatabasePerformanceCountersScope {
                native_database,
                database_writable,
            })),
    } = &source.observation
    else {
        return Err(crate::locate_error!(invalid()));
    };
    let context = NativeReadContext {
        target: source.target.clone(),
        partition: source.partition.clone(),
        observed_from: snapshot.observed_from.clone(),
        observed_until: snapshot.observed_until.clone(),
        database_writable: Some(*database_writable),
    };
    if !database_performance_header_is_valid(snapshot)
        || context.target.engine() != culprit_mssql::ID
        || !context.has_qualified_local_owner()
        || !*database_writable
        || !matches!(&context.partition,SourcePartition::InstanceLocal{member:Some(member),epoch:Some(epoch)} if member.kind==SharedResourceKind::Instance && native_database.key().ok().as_ref()==Some(epoch))
        || !validate_database_performance_identity(native_database)
        || source.target.database().is_none_or(|database| !database_performance_name_is_admissible(&database.database))
        || PROFILE.database_field_ids.is_empty()
    {
        return Err(crate::locate_error!(invalid()));
    }
    Ok(context)
}

pub fn database_performance_sample_fits_source(sample: &NativeCounterSet, source: &CollectionDescription) -> bool {
    let Ok(context) = database_performance_context(source) else { return false };
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::DatabasePerformanceCountersScope {
                native_database,
                ..
            })),
        ..
    } = &source.observation
    else {
        return false;
    };
    let profile = &PROFILE;
    profile.validate(sample).is_ok()
        && sample.identity == **native_database
        && source.observation.snapshot().is_some_and(|snapshot| {
            !snapshot.sources[0].complete_scope || sample.counters.len() == profile.database_field_ids.len()
        })
        && source.target.database().is_some_and(|database| {
            sample.properties.get(DATABASE_PERFORMANCE_NAME_PROPERTY) == Some(&database.database)
        })
        && profile.observed_at(sample).ok().flatten().is_some_and(|at| {
            ObservationBounds::new(&context.observed_from, &context.observed_until)
                .is_some_and(|bounds| bounds.contains(at))
        })
}
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
