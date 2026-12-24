//! Stable catalog deadlines may yield briefly to admitted focused work; live observations remain hard.
use super::*;

const MAX_CATALOG_GRACE: Duration = Duration::from_secs(300);

pub(super) fn grace<N>(schedule: &FleetSchedule<N>) -> Duration {
    match schedule.collection {
        ScheduledCollection::Snapshot {
            dataset:
                DatasetFields::Settings
                | DatasetFields::Tables
                | DatasetFields::Columns
                | DatasetFields::Indexes
                | DatasetFields::ForeignKeys
                | DatasetFields::CheckConstraints
                | DatasetFields::Objects
                | DatasetFields::Triggers
                | DatasetFields::Partitions,
        } => (Duration::from_secs(u64::from(schedule.every_seconds)) / 2).min(MAX_CATALOG_GRACE),
        _ => Duration::ZERO,
    }
}

pub(super) fn deadline<N>(schedule: &FleetSchedule<N>, due: Duration) -> Result<Duration> {
    due.checked_add(grace(schedule)).ok_or_else(|| locate_error!(state_failed()))
}
