//! Adapters for concrete telemetry routes and their source-owned settlement.

mod frozen;
mod profile;
#[cfg(test)]
mod progress;
mod snapshot;

use culprit_read::invalid_source;
pub use culprit_read::{PagedProgress, SourceProgress};
pub use frozen::{FrozenObservation, FrozenSource, ObservationReader};
pub use profile::{GuardedTelemetrySource, SourceProfileGuard};
pub use snapshot::{SnapshotBuffer, SnapshotReader, SnapshotRecheck, SnapshotRecord, SnapshotScope, SnapshotSource};
