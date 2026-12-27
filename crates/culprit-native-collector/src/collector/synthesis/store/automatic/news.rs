//! Whether anybody needs the analysis of a diagnosis. Each step of an incident says itself whether it tells a reader
//! something new. Here is only decided what the queue does with that.

use super::*;
use crate::collector::outbox::repository::JournalRead;
use std::collections::BTreeSet;

/// The revisions of this capture that say nothing that a reader doesn't know, and of whose incidents no reader still waits
/// for something that an earlier step said. The others are analyzed without them. A busy server often has several
/// incidents at once, and the news of one is no news of the others.
///
/// None if there is nothing else, because then nobody needs the analysis. A capture that names what a diagnosis couldn't
/// have always gets one.
pub(super) fn unchanged(conn: &JournalRead<'_>, primary: &SynthesisCapture) -> Result<Option<BTreeSet<String>>> {
    let SourceObservation::Diagnostics(diagnosis) = &primary.source().observation else {
        return Ok(Some(BTreeSet::new()));
    };
    let capture = &primary.original().capture.observation_id;
    let mut unchanged = BTreeSet::new();
    let mut says_something = !diagnosis.refusals.is_empty();
    for revision in answers::revisions(primary.records()) {
        let incident = &revision.episode;
        if incident.is_news() || waiting::is_owed(conn, &incident.id, capture)? {
            says_something = true;
        } else {
            unchanged.insert(revision.id.clone());
        }
    }
    Ok((says_something || unchanged.is_empty()).then_some(unchanged))
}
