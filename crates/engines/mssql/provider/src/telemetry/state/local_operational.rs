//! Explicit database-local Operational families over the original held acquisition and final authority.
//! Native SQL, decoders, pressure admission and per-family outcomes remain with their existing owners.
use super::{point, subject};
use crate::operations::native;
use crate::read::invalid_data;
use culprit_model::{
    MeasurementScope, Result,
    native_counters::{CounterNature, CounterUnit},
    resources::FileScope,
};
use culprit_mssql_knowledge::operations::reads::cleanup::CleanupFamily;
use culprit_mssql_knowledge::{
    cleanup::capture::CleanupRow,
    operations::{
        current::{OperationalBatch, OperationalPopulation},
        storage::OperationalRows,
    },
    resources::space::StoragePopulation,
};
use culprit_protocol::CollectionStop;

pub(super) fn allows(family: point::Family) -> bool {
    matches!(
        family,
        point::Family::Operation(native::Kind::Log | native::Kind::Filegroups)
            | point::Family::FileIo
            | point::Family::Cleanup(CleanupFamily::Tempdb)
            | point::Family::Cleanup(CleanupFamily::Persistent)
    )
}
pub(super) fn validate(
    owner: &subject::Identity,
    family: point::Family,
    result: &Result<Option<OperationalBatch>>,
) -> Result<()> {
    let subject::Identity::LocalDatabase(owner) = owner else { return Err(invalid_data()) };
    if !allows(family) {
        return Err(invalid_data());
    }
    let Ok(Some(batch)) = result else { return Ok(()) };
    if batch.source != family.source().name {
        return Err(invalid_data());
    }
    let id = owner.database_id.to_string();
    let database = owner.activity.database.database.as_str();
    let same_space = |row: &culprit_mssql_knowledge::resources::space::SpaceReading, population| {
        row.space.population == population && row.space.database.as_deref() == Some(database)
    };
    let matches = match (family, &batch.population) {
        (point::Family::Operation(native::Kind::Filegroups), OperationalPopulation::Storage(rows)) => {
            let OperationalRows::Files { spaces, files } = rows.as_ref() else { return Err(invalid_data()) };
            spaces.iter().all(|row| same_space(row, StoragePopulation::WritableOnlineDataFilegroups))
                && files.iter().all(|file| file.native_database_id == id && file.database == database)
        }
        (point::Family::Operation(native::Kind::Log), OperationalPopulation::Storage(rows)) => {
            let OperationalRows::Spaces(rows) = rows.as_ref() else { return Err(invalid_data()) };
            rows.iter().all(|row| same_space(row, StoragePopulation::DatabaseTransactionLog))
        }
        (point::Family::FileIo, OperationalPopulation::Files(files)) => files.iter().all(|file| {
            file.scope == FileScope::Database
                && file.native_database_id == id
                && file.database.as_deref().is_none_or(|name| name == database)
        }),
        (point::Family::Cleanup(CleanupFamily::Tempdb), OperationalPopulation::Cleanup(row)) => {
            matches!(row.as_ref(),CleanupRow::Tempdb(sample) if sample.is_valid() && sample.scope==MeasurementScope::Database && sample.nature==CounterNature::Gauge && sample.unit==CounterUnit::Kibibytes)
        }
        (point::Family::Cleanup(CleanupFamily::Persistent), OperationalPopulation::Cleanup(row)) => {
            matches!(row.as_ref(),CleanupRow::Persistent(sample) if sample.is_valid())
        }
        _ => false,
    };
    if !matches {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
