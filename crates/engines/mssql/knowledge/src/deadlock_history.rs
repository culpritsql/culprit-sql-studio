//! A retained database or instance deadlock window, observed before opening its native payload.
use culprit_protocol::{CollectionTarget, EventHistoryDescription, SourcePartition};
#[derive(Clone)]
pub struct DeadlockHistoryHeader {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub history: EventHistoryDescription,
}
