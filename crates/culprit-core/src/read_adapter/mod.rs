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
pub use yugabyte::{YugabytePageBinding, bind_yugabyte_activity, yugabyte_page_dataset};

use culprit_read::invalid_source;
pub use culprit_read::{PagedProgress, SourceProgress};
pub use frozen::{BoundFrozenReader, FrozenObservation, FrozenSource, ObservationReader};
pub use mysql::{bind_mysql_activity_point, bind_mysql_current_request, bind_mysql_frozen};
pub use profile::{GuardedTelemetrySource, SourceProfileGuard};
pub use snapshot::{SnapshotBuffer, SnapshotReader, SnapshotRecheck, SnapshotRecord, SnapshotScope, SnapshotSource};
