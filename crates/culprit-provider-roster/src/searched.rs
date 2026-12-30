//! Core decides in which answers it looks for incidents. An engine can expect another header there than the one that its
//! read has. Then the collector keeps every answer, and nothing ever opens.
use culprit_core::telemetry::{CollectionDescription, diagnostic_custody::eligible_source};
use culprit_protocol::recipes::Questions;

/// Whether this answer is searched for incidents. `None` for a read that shows none first.
pub(crate) fn is_searched_for_incidents(
    questions: &Questions,
    read: &str,
    answer: &CollectionDescription,
) -> Option<bool> {
    questions.opening_reads().contains_key(read).then(|| eligible_source(answer, None).unwrap())
}
