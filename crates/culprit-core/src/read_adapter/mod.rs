//! Adapters for concrete telemetry routes and their source-owned settlement.

mod frozen;
mod mysql;
mod paged;
pub use paged::{BoundPagedReader, PageBinding};
mod pgwire_activity;
mod profile;
#[cfg(test)]
mod progress;
mod snapshot;
pub use pgwire_activity::{bind_postgres_activity, bind_yugabyte_activity};
mod yugabyte;
pub use yugabyte::{
    YugabyteOperationalBinding, YugabytePageBinding, bind_yugabyte_progress, bind_yugabyte_progress_snapshot,
    yugabyte_page_dataset, yugabyte_progress_origin,
};

use culprit_read::invalid_source;
pub use culprit_read::{PagedProgress, SourceProgress};
pub use frozen::{BoundFrozenReader, FrozenObservation, FrozenSource, ObservationReader};
pub use mysql::{
    MysqlPageBinding, bind_mysql_activity_point, bind_mysql_catalog, bind_mysql_current_request,
    bind_mysql_digest_counters, bind_mysql_digest_definition, bind_mysql_frozen, bind_mysql_instance,
    bind_mysql_progress, mysql_blocking_request, mysql_catalog_verifies, mysql_host_read_signature,
    mysql_instance_discovery_budget, mysql_profile_selectors, mysql_read_catalog, mysql_read_selector,
    mysql_read_subject, mysql_snapshot_dataset, mysql_work_origin, mysql_work_request, prepare_mysql_capture,
    prepare_mysql_profile,
};
pub use profile::{GuardedTelemetrySource, SourceProfileGuard};
pub use snapshot::{SnapshotBuffer, SnapshotReader, SnapshotRecheck, SnapshotRecord, SnapshotScope, SnapshotSource};

mod postgres;
pub use postgres::{
    PostgresPageBinding, bind_postgres_blocking, bind_postgres_jobs, bind_postgres_recovery, bind_postgres_transaction,
    postgres_page_dataset,
};
mod postgres_progress;
pub use postgres_progress::{
    BoundPostgresProgress, PostgresProgressRead, bind_postgres_focused_frame, bind_postgres_progress,
    postgres_progress_focus,
};
