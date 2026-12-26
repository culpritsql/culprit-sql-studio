//! Adapters for concrete telemetry routes and their source-owned settlement.

mod frozen;
mod pgwire_activity;
mod profile;
mod snapshot;
pub use pgwire_activity::{bind_postgres_activity, bind_yugabyte_activity};
mod yugabyte;
pub use yugabyte::{
    YugabyteOperationalBinding, YugabytePageBinding, bind_yugabyte_progress, bind_yugabyte_progress_snapshot,
    yugabyte_progress_origin,
};

use culprit_protocol::invalid_source;
pub use culprit_protocol::{PageBinding, SettingsBinding};
pub use frozen::{FrozenBinding, FrozenObservation};
pub use snapshot::{SnapshotRecheck, SnapshotRecord};

mod postgres;
pub use postgres::{
    BoundPostgresProgress, PostgresPageBinding, PostgresProgressRead, bind_postgres_blocking,
    bind_postgres_focused_frame, bind_postgres_jobs, bind_postgres_progress, bind_postgres_recovery,
    bind_postgres_transaction, postgres_progress_focus,
};
