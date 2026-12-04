//! Adapters for concrete telemetry routes and their source-owned settlement.

use crate::{Error, ErrorCode, ErrorDetail, t, telemetry::CollectionStop};

mod frozen;
mod profile;
mod progress;
mod scope;
mod snapshot;

pub use frozen::{FrozenObservation, FrozenSource, ObservationReader};
pub use profile::{GuardedTelemetrySource, SourceProfileGuard};
pub use progress::{PagedProgress, SourceProgress};
pub use snapshot::{SnapshotBuffer, SnapshotReader, SnapshotRecheck, SnapshotRecord, SnapshotScope, SnapshotSource};

fn invalid_source() -> Error {
    Error::new(ErrorCode::QueryFailed, t!("collection.invalid_source"))
        .with_detail(ErrorDetail::CollectionStopped(CollectionStop::InvalidPage))
}
