//! A retained database or instance deadlock window, observed before opening its native payload.
#[cfg(feature = "plan-codecs")]
pub mod reads;
use culprit_protocol::{CollectionTarget, EventHistoryDescription, SourcePartition};

/// One database capture can cover the entire configured ring, across several delivery pages.
pub const DATABASE_RING_EVENTS: u32 = 256;

#[derive(Clone)]
pub struct DeadlockHistoryHeader {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub history: EventHistoryDescription,
}
