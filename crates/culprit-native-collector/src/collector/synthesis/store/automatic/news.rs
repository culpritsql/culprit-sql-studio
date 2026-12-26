//! Whether anybody needs the analysis of a diagnosis. Each step of an incident says itself whether it tells a reader
//! something new. Here is only decided what the queue does with that.

use super::*;
use crate::collector::outbox::repository::JournalRead;

/// The steps of this capture say nothing that a reader doesn't know, and no reader still waits for something that an
/// earlier step said. A capture that names what a diagnosis couldn't have always goes out.
pub(super) fn is_nothing_new(conn: &JournalRead<'_>, primary: &SynthesisCapture) -> Result<bool> {
    let SourceObservation::Diagnostics(diagnosis) = &primary.source().observation else { return Ok(false) };
    let capture = &primary.original().capture.observation_id;
    let mut incidents = answers::episodes(primary.records()).peekable();
    if !diagnosis.refusals.is_empty() || incidents.peek().is_none() {
        return Ok(false);
    }
    for incident in incidents {
        if incident.is_news() || waiting::is_owed(conn, &incident.id, capture)? {
            return Ok(false);
        }
    }
    Ok(true)
}
