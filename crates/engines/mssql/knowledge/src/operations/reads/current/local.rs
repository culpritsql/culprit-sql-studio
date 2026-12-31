//! Explicit database-local Operational families over the original held acquisition and final authority.
//! Native SQL, decoders, pressure admission and per-family outcomes remain with their existing owners.
use super::{point, reads::InstanceOperational, subject};
use crate::activity::reads::held::memory::CurrentRequestMemory;
use crate::cleanup::capture::CleanupRow;
use crate::operations::current::{OperationalBatch, OperationalPopulation};
use crate::operations::queues::QueueKind;
use crate::operations::reads as native;
use crate::operations::reads::cleanup::{Cleanup, CleanupFamily};
use crate::operations::storage::OperationalRows;
use crate::reads::DeclaredRecipe;
use crate::resources::space::StoragePopulation;
use crate::row::invalid_data;
use crate::suspect_pages::SuspectPages;
use culprit_model::native_counters::{CounterNature, CounterUnit};
use culprit_model::resources::FileScope;
use culprit_model::{MeasurementScope, Result};
use culprit_protocol::CollectionStop;

impl point::Family {
    /// Which read has a source that the read of one database on a server of its own doesn't ask for. The whole server
    /// shares the queues, so to ask for them in each database would only repeat the answer.
    pub fn read_elsewhere(self) -> Option<&'static str> {
        Some(match self {
            Self::Operation(native::Kind::SuspectPages) => SuspectPages::RECIPE.id.name(),
            Self::Queue(QueueKind::MemoryGrants) => CurrentRequestMemory::RECIPE.id.name(),
            Self::Queue(QueueKind::WorkerTasks | QueueKind::CompilationRequests) => {
                InstanceOperational::RECIPE.id.name()
            }
            Self::Cleanup(CleanupFamily::Horizon) => Cleanup::RECIPE.id.name(),
            _ => return None,
        })
    }

    /// What the read of one database asks for on a server of its own.
    pub fn allowed_locally(self) -> bool {
        matches!(
            self,
            Self::Operation(native::Kind::Log | native::Kind::Filegroups)
                | Self::FileIo
                | Self::Cleanup(CleanupFamily::Tempdb | CleanupFamily::Persistent)
        )
    }
}
pub(super) fn validate(
    owner: &subject::Identity,
    family: point::Family,
    result: &Result<Option<OperationalBatch>>,
) -> Result<()> {
    let subject::Identity::LocalDatabase(owner) = owner else { return Err(invalid_data()) };
    if !family.allowed_locally() {
        return Err(invalid_data());
    }
    let Ok(Some(batch)) = result else { return Ok(()) };
    if batch.source != family.source().name {
        return Err(invalid_data());
    }
    let id = owner.database_id.to_string();
    let database = owner.activity.database.database.as_str();
    let same_space = |row: &crate::resources::space::SpaceReading, population| {
        row.space.population == population && row.space.database.as_deref() == Some(database)
    };
    let matches = match (family, &batch.population) {
        (point::Family::Operation(native::Kind::Filegroups), OperationalPopulation::Storage(rows)) => {
            let OperationalRows::Files { spaces, files, .. } = rows.as_ref() else { return Err(invalid_data()) };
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
