//! What an engine counted for the session that a read ran in. Its record is its own, and only the engine says what it
//! means. The host keeps it beside what the client saw, and says which read it has to belong to.
use super::{NativeReadSettlement, NativeSummary, NativeWork, ReadCost};
use crate::{CollectionTarget, NativeReadContext, SourcePartition};

/// What a capture says about the read that a record has to belong to.
pub struct ReadOfSession<'a> {
    pub target: &'a CollectionTarget,
    pub partition: &'a SourcePartition,
    /// Its first and its last moment, if the capture has them.
    pub window: Option<(&'a str, &'a str)>,
    pub database_writable: Option<bool>,
}

/// The record of an engine whose server counts what each session does.
pub trait SessionWork {
    /// What a report may say about it.
    type Summary: NativeSummary;
    /// So large may a saved record be, with the envelope of its host.
    const MAX_BYTES: usize;

    fn is_sound(&self) -> bool;
    fn settlement(&self) -> NativeReadSettlement;
    /// Whether its session ended before anything was counted for it.
    fn counted_nothing(&self) -> bool;
    /// Whether it holds the finished counters of this read, from the member of the server that answered it.
    fn measures(&self, read: &ReadOfSession<'_>) -> bool;
    /// Adds what the session did, if it ran on this member of the server.
    fn charge_to(&self, owner: &NativeReadContext, cost: &mut ReadCost);
    /// `reference` stands for the whole record, which no report shows.
    fn summary_for(&self, reference: String, read: Option<&ReadOfSession<'_>>) -> Self::Summary;
}

/// The facts of such an engine, one of which is its record.
pub trait OwnSessionWork: Sized {
    type Work: SessionWork;

    fn of_session_work(work: Self::Work) -> Self;
    /// `None` for any other fact.
    fn session_work(&self) -> Option<&Self::Work>;
    fn session_work_mut(&mut self) -> Option<&mut Self::Work>;
    /// Whether a failed read stopped at its engine's capability check, before it opened any dataset.
    fn is_empty_profile_probe<Native: HoldsSessionWork<Self::Work>>(
        metrics: &super::ReadWorkMetrics<Native>,
        first: &crate::ReadConnectionPhase,
        code: culprit_model::ErrorCode,
    ) -> bool;
}

/// The work of a read, with the record of the engine `Work` belongs to.
pub trait HoldsSessionWork<Work>: NativeWork + From<Work> {
    fn session_work(&self) -> Option<&Work>;
}
