//! Stable catalog deadlines may yield briefly to admitted focused work; live observations remain hard.
use super::*;

const MAX_CATALOG_GRACE: Duration = Duration::from_secs(300);
/// The shortest time between two reads of a large list.
const LARGE_LIST_SECONDS: u32 = 24 * 60 * 60;

/// Whether it lists what a schema has.
fn is_list<N>(schedule: &FleetSchedule<N>) -> bool {
    matches!(
        schedule.collection,
        ScheduledCollection::Snapshot {
            dataset: DatasetFields::Tables
                | DatasetFields::Columns
                | DatasetFields::Indexes
                | DatasetFields::ForeignKeys
                | DatasetFields::CheckConstraints
                | DatasetFields::Objects
                | DatasetFields::Triggers
                | DatasetFields::Partitions,
        }
    )
}

/// How long it is until the next read after a complete one, if the list is large.
pub(super) fn longest_period<N>(schedule: &FleetSchedule<N>) -> u32 {
    if is_list(schedule) { schedule.every_seconds.max(LARGE_LIST_SECONDS) } else { schedule.every_seconds }
}

pub(super) fn grace<N>(schedule: &FleetSchedule<N>) -> Duration {
    let is_settings = matches!(schedule.collection, ScheduledCollection::Snapshot { dataset: DatasetFields::Settings });
    if is_settings || is_list(schedule) {
        (Duration::from_secs(u64::from(schedule.every_seconds)) / 2).min(MAX_CATALOG_GRACE)
    } else {
        Duration::ZERO
    }
}

pub(super) fn deadline<N>(schedule: &FleetSchedule<N>, due: Duration) -> Result<Duration> {
    due.checked_add(grace(schedule)).ok_or_else(|| locate_error!(state_failed()))
}
