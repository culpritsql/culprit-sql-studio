//! Adapters for concrete telemetry routes and their source-owned settlement.

mod activity;
pub(crate) use activity::{activity_frame, blocking_frame};
mod frozen;
mod mysql;
mod pgwire_activity;
mod profile;
mod request_work;
pub(crate) use request_work::current_work_frame;
mod snapshot;
pub use pgwire_activity::{bind_postgres_activity, bind_yugabyte_activity};
mod yugabyte;
pub use yugabyte::{
    YugabyteOperationalBinding, YugabytePageBinding, bind_yugabyte_progress, bind_yugabyte_progress_snapshot,
    yugabyte_progress_origin,
};

pub use culprit_read::ObservationReader;
pub use culprit_read::PageBinding;
pub use culprit_read::bind_profiled_source;
use culprit_read::invalid_source;
pub use frozen::{FrozenObservation, FrozenSource};
pub use mysql::{
    MysqlPageBinding, bind_mysql_activity_point, bind_mysql_current_request, bind_mysql_frozen, bind_mysql_instance,
    bind_mysql_progress, mysql_instance_discovery_budget, mysql_profile_selectors, mysql_read_catalog,
    prepare_mysql_capture, prepare_mysql_profile,
};
pub use snapshot::{SnapshotRecheck, SnapshotRecord, SnapshotSource};

mod postgres;
pub use postgres::{
    BoundPostgresProgress, PostgresPageBinding, PostgresProgressRead, bind_postgres_blocking,
    bind_postgres_focused_frame, bind_postgres_jobs, bind_postgres_progress, bind_postgres_recovery,
    bind_postgres_transaction, postgres_progress_focus,
};

#[cfg(test)]
mod activity_tests;
