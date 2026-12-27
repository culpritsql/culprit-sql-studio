//! The incidents of a database or of a server that nobody reads any more end. No poll can ever see what became of their
//! trouble, so they say just that.

use super::store::{Judged, Rejected};
use super::transition::commit_revisions;
use super::*;
use crate::collector::outbox::Files;
use culprit_model::UtcInstant;
use culprit_protocol::DiagnosticCaptureRef;
use std::{collections::BTreeMap, sync::Arc};

/// Whose incidents end.
pub(crate) enum Unread {
    /// Those of the whole database.
    Database,
    /// These ones, each since nobody has read its server. Another one answers for the database, and its incidents go
    /// on.
    Servers(BTreeMap<String, UtcInstant>),
}

impl Unread {
    fn end(&self, episode: &DiagnosticEpisode, at: &UtcInstant) -> Result<Option<DiagnosticRevision>> {
        match self {
            Self::Database => episode.stop_observing(at.as_str()),
            Self::Servers(incidents) => {
                incidents.get(&episode.id).map_or(Ok(None), |since| episode.lose_server(since, at))
            }
        }
    }
}

/// False if the caller waits no longer, or if there is nothing left to end. The change is saved with the last sample of
/// this database. If nobody reads it, that one is nearly always in the archive by now.
pub(crate) async fn stop_observing(
    outbox: &mut Outbox,
    (checkpoint, unread): (&DiagnosticCheckpoint<DiagnosticEpisode>, Unread),
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    wait: &dyn ArchiveWait,
) -> Judged<bool> {
    let at = UtcInstant::from_datetime(culprit_collector::clock::now())?;
    let goes_on = |episode: &DiagnosticEpisode| !matches!(unread.end(episode, &at), Ok(None));
    if !checkpoint.episodes.iter().any(goes_on) {
        return Ok(false);
    }
    // It can be a database whose connection nobody configures any more.
    let connection = checkpoint.target.telemetry_id()?;
    let sample = &checkpoint.input;
    let read =
        EvidenceRead { operation: "end-incidents", connection: &connection, capture: &sample.capture, row: None };
    if whole_input(outbox, read, sample, recovery, wait).await?.is_none() {
        return Ok(false);
    }
    let unread = Arc::new(unread);
    let end = || {
        let (sample, at, unread) = (sample.clone(), at.clone(), unread.clone());
        move |files: &mut Files| match end_all(files, &sample, &unread, &at) {
            Err(Rejected::Rule(error)) => Ok(Err(error)),
            ended => Ok(Ok(ended?)),
        }
    };
    outbox.files.run(end).await?.map_err(Rejected::Rule)?;
    Ok(true)
}

/// One that its own rules refuse stays as it is and costs no other one its end.
fn end_all(files: &mut Files, sample: &DiagnosticCaptureRef, unread: &Unread, at: &UtcInstant) -> Judged<()> {
    files.finish_leftovers()?;
    let input = files.diagnostic_input(&sample.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
    let Some(mut checkpoint) = input.checkpoint.clone() else { return Ok(()) };
    let (mut revisions, mut refused) = (Vec::new(), None);
    for episode in &mut checkpoint.episodes {
        match unread.end(episode, at) {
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
