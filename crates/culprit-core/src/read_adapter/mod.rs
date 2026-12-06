//! Adapters for concrete telemetry routes and their source-owned settlement.

mod frozen;
mod mysql;
mod paged;
pub use paged::{BoundPagedReader, PageBinding};
mod profile;
#[cfg(test)]
mod progress;
mod snapshot;
mod yugabyte;
pub use yugabyte::{
    YugabyteOperationalBinding, YugabytePageBinding, bind_yugabyte_activity, bind_yugabyte_progress,
    bind_yugabyte_progress_snapshot, yugabyte_page_dataset, yugabyte_progress_origin,
};

use culprit_read::invalid_source;
pub use culprit_read::{PagedProgress, SourceProgress};
pub use frozen::{BoundFrozenReader, FrozenObservation, FrozenSource, ObservationReader};
pub use mysql::{
    MysqlPageBinding, bind_mysql_activity_point, bind_mysql_catalog, bind_mysql_current_request,
    bind_mysql_digest_counters, bind_mysql_digest_definition, bind_mysql_frozen, bind_mysql_instance,
    bind_mysql_progress, mysql_instance_discovery_budget, mysql_snapshot_dataset,
};
pub use profile::{GuardedTelemetrySource, SourceProfileGuard};
pub use snapshot::{SnapshotBuffer, SnapshotReader, SnapshotRecheck, SnapshotRecord, SnapshotScope, SnapshotSource};

mod postgres_progress;
pub use postgres_progress::{BoundPostgresProgress, PostgresProgressRead, bind_postgres_progress};
