//! Bind MariaDB thread pool evidence to the exact original observation.
use crate::{
    Observation,
    telemetry::{StateSnapshotDescription, TelemetryRecord},
};
use culprit_model::error::Result;
pub use culprit_mysql_knowledge::thread_pool::{MARIADB_THREAD_POOL_GROUPS, MariadbThreadGroup};

pub fn bind_mariadb_thread_group(point: MariadbThreadGroup) -> Result<TelemetryRecord> {
    Ok(TelemetryRecord::Operational(Observation::from_counters(MARIADB_THREAD_POOL_GROUPS, point.counters()?)?))
}

impl Observation {
    pub(in crate::telemetry) fn recorded_thread_group(
        &self,
        snapshot: &StateSnapshotDescription,
    ) -> Option<MariadbThreadGroup> {
        culprit_mysql_knowledge::thread_pool::read_group(
            snapshot.records,
            &snapshot.sources,
            self.plain_counter_sample(MARIADB_THREAD_POOL_GROUPS)?,
        )
    }
}
