//! Adapters for concrete telemetry routes and their source-owned settlement.

mod frozen;
mod profile;
mod snapshot;

use culprit_protocol::invalid_source;
pub use culprit_protocol::{PageBinding, SettingsBinding};
pub use frozen::{FrozenBinding, FrozenObservation};
pub use snapshot::{SnapshotRecheck, SnapshotRecord};
