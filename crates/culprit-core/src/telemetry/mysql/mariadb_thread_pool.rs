//! Bind MariaDB thread pool evidence to the exact original observation.
use crate::{Observation, telemetry::StateSnapshotDescription};
use culprit_mysql_knowledge::thread_pool::{MARIADB_THREAD_POOL_GROUPS, MariadbThreadGroup};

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
