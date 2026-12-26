//! The incidents of a database that nobody reads any more end. No poll can ever see what became of their trouble, so they
//! say just that.

use super::store::{Judged, Rejected};
use super::transition::commit_revisions;
use super::*;
use crate::collector::outbox::Files;
use culprit_protocol::DiagnosticCaptureRef;

/// False if the caller waits no longer, or if there is nothing left to end. The change is saved with the last sample of
/// this database, and that one is nearly always in the archive by now.
pub(crate) async fn stop_observing(
    outbox: &mut Outbox,
    checkpoint: &DiagnosticCheckpoint<DiagnosticEpisode>,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    wait: &dyn ArchiveWait,
) -> Judged<bool> {
    let at = culprit_collector::clock::now().to_rfc3339();
    let goes_on = |episode: &DiagnosticEpisode| !matches!(episode.stop_observing(&at), Ok(None));
    if !checkpoint.episodes.iter().any(goes_on) {
        return Ok(false);
    }
    // Nobody configures its connection any more.
    let connection = checkpoint.target.telemetry_id()?;
    let sample = &checkpoint.input;
    let read =
        EvidenceRead { operation: "end-incidents", connection: &connection, capture: &sample.capture, row: None };
    if whole_input(outbox, read, sample, recovery, wait).await?.is_none() {
        return Ok(false);
    }
    let end = || {
        let (sample, at) = (sample.clone(), at.clone());
        move |files: &mut Files| match end_all(files, &sample, &at) {
            Err(Rejected::Rule(error)) => Ok(Err(error)),
            ended => Ok(Ok(ended?)),
        }
    };
    outbox.files.run(end).await?.map_err(Rejected::Rule)?;
    Ok(true)
}

/// One that its own rules refuse stays as it is and costs no other one its end.
fn end_all(files: &mut Files, sample: &DiagnosticCaptureRef, at: &str) -> Judged<()> {
    files.finish_leftovers()?;
    let input = files.diagnostic_input(&sample.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
    let Some(mut checkpoint) = input.checkpoint.clone() else { return Ok(()) };
    let (mut revisions, mut refused) = (Vec::new(), None);
    for episode in &mut checkpoint.episodes {
        match episode.stop_observing(at) {
            Ok(Some(revision)) => {
                *episode = revision.episode.clone();
                revisions.push(revision);
            }
            Ok(None) => {}
            Err(error) => refused = Some(error),
        }
    }
    commit_revisions(files, &input, checkpoint, revisions)?;
    refused.map_or(Ok(()), |error| Err(Rejected::Rule(error)))
}
