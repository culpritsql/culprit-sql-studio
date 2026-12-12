//! Bind MariaDB thread pool evidence to the exact original observation.
use crate::{
    Observation, Result,
    telemetry::{StateSnapshotDescription, TelemetryRecord},
};
pub use culprit_mysql_knowledge::thread_pool::{MARIADB_THREAD_POOL_GROUPS, MariadbThreadGroup};

pub fn bind_mariadb_thread_group(point: MariadbThreadGroup) -> Result<TelemetryRecord> {
    Ok(TelemetryRecord::Operational(Observation::from_counters(MARIADB_THREAD_POOL_GROUPS, point.counters()?)?))
}

pub(crate) fn recorded_thread_group(
    snapshot: &StateSnapshotDescription,
    row: &Observation,
) -> Option<MariadbThreadGroup> {
    culprit_mysql_knowledge::thread_pool::read_group(
        snapshot.records,
        &snapshot.sources,
        row.plain_counter_sample(MARIADB_THREAD_POOL_GROUPS)?,
    )
}
