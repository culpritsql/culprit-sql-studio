//! The failures that an engine writes into its log, as a saved capture holds them.
//!
//! The host proves which log was read, when and how far, and that every row belongs to that read. The engine says what
//! one row is, and where such a log can come from.

use crate::{CollectionTarget, own_rows::FactOwner};
use culprit_model::native_failures::{NativeFailureBatch, NativeFailureEvent};

pub trait OwnFailures: FactOwner {
    type Event: NativeFailureEvent + Clone + 'static;

    /// Whether a capture of this target from this source can hold them.
    fn recorded_on(target: &CollectionTarget, source: &str) -> bool;
    /// The failure, if this fact is one row of the log.
    fn event(&self) -> Option<&Self::Event>;
    /// The rows of one read as one fact.
    fn of_batch(failures: NativeFailureBatch<Self::Event>) -> Self;
}
