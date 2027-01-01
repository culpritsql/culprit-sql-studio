//! Shared read admission, capture and settlement contracts. Drivers own their
//! connections and deliver provisional rows through the batch contract below.
mod application;
mod capture;
mod capture_buffer;
mod connecting;
pub use connecting::{Connecting, ConnectionStep};
mod connection_accounting;
pub use connection_accounting::{ReadConnectionAttemptRecorder, ReadConnectionPhaseGuard, ReadConnectionRecorder};
mod declared_rights;
pub use declared_rights::{name_missing_right, with_declared_rights};
mod driver_profile;
pub use driver_profile::DriverProfile;
mod fence;
mod frozen;
pub use frozen::{BindFrozenFrame, FrozenBinding, FrozenDomain, FrozenObservation, FrozenSource, ObservationReader};
mod history_capture;
mod journal;
mod last_read;
pub use last_read::LastRead;
#[cfg(test)]
mod lifecycle_tests;
mod observation;
pub use history_capture::{HistoryBinding, HistorySource, NativeHistoryCapture};
pub use journal::{QuestionSessions, SessionRecord};
mod paged_capture;
pub use paged_capture::NativePagedCapture;
mod profile;
pub mod provider_observation;
mod read_time;
pub use read_time::ReadTime;
#[cfg(any(test, feature = "test-support"))]
pub use read_time::slow_record;
#[cfg(any(test, feature = "test-support"))]
pub mod scripted_trouble;
#[cfg(test)]
mod session;
mod settle;
#[cfg(any(test, feature = "test-support"))]
pub mod stopped_client;
pub use settle::{DRAIN_GRACE, Ended, STREAMING_DRAIN_GRACE, until_ended};
mod stop;
pub use stop::{Unanswered, stoppable, until_settled};
mod snapshot;
pub use snapshot::{PageBinding, SettingsBinding, SnapshotDomain, SnapshotSource};
mod snapshot_pages;
pub use snapshot_pages::SnapshotPages;
mod statement_accounting;
pub use statement_accounting::{ReadMetricsRecorder, ReadTaskOutcome, locate_stop};
mod whole_read;
pub use whole_read::{WholeRead, read_whole};

pub use application::application_budget;
pub use capture::{NativeFrozenCapture, PagedProgress, PendingDescription, PendingPage, invalid_source};
pub use capture_buffer::{FrozenStream, RecordEnvelope, SnapshotBuffer};
pub use culprit_protocol::{SettledSession, confirm_shutdown};
pub use fence::{ReadFence, ReadWork, shutdown_unknown};
pub use observation::{
    ReadApproval, ReadProgress, ReaderCheckpoint, ReaderObservation, ReaderObserver, StatementObserver,
    StatementSettlement,
};
pub use profile::{
    NativeProfileApproval, NativeProfileGuard, ProfileDomain, ProfileSelection, SourceProfileAdmission,
    bind_profiled_source,
};

/// A page of a native read. The driver settles the source before final publication.
pub struct ReadBatch<T> {
    pub rows: Vec<T>,
    pub complete: bool,
}
