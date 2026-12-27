//! Keeps the last answer about each incident. An incident can go on for much longer than its originals are kept here, and
//! then only the last answer still has who took part and with which SQL.
use crate::collector::outbox::{
    records::{
        answers::{self as saved, LastAnswer, SavedAnswer},
        diagnostics::answers_since,
    },
    repository::{CaptureTx, JournalRead, decode, encode},
};
use culprit_core::{
    retained_synthesis::EarlierAnswers,
    telemetry::{
        CollectionDescription, DIAGNOSTIC_CONTROLLER_VERSION, DerivedIncident, DiagnosticEpisode, DiagnosticRevision,
        ExportedRecord, ObservationBody, TelemetryRecord,
    },
};
use culprit_model::{Result, UtcInstant, parse_utc_instant};
use culprit_protocol::{OutboxLimits, diagnostic_checkpoint_key};
use std::{collections::BTreeSet, time::Duration};

/// A plan or a closed hour can explain an incident a day after it ended. As long as it goes on, it doesn't get too old.
const SECONDS_KEPT: i64 = 2 * 24 * 3600;
const MOST_BYTES: u64 = 32 * 1024 * 1024;
/// The rest of the journal belongs to what isn't delivered yet.
const PART_OF_JOURNAL: u64 = 16;
/// For a failure, the answers about other incidents from so long before it are read, and at most so many. Which of them
/// has to do with it, the analysis decides.
const BEFORE_FAILURE: Duration = Duration::from_secs(3600);
const MOST_OTHERS: u32 = 32;

pub(crate) struct NewAnswer {
    pub incident: DerivedIncident,
    /// The incident goes on, or a question about it still has to be asked.
    pub is_open: bool,
}

pub(crate) fn revisions(rows: &[ExportedRecord]) -> impl Iterator<Item = &DiagnosticRevision> {
    rows.iter().filter_map(|row| match &row.record {
        TelemetryRecord::Operational(sample) => match &sample.body {
            ObservationBody::DiagnosticRevision(revision) => Some(revision.as_ref()),
            _ => None,
        },
        _ => None,
    })
}

pub(crate) fn episodes(rows: &[ExportedRecord]) -> impl Iterator<Item = &DiagnosticEpisode> {
    revisions(rows).map(|revision| &revision.episode)
}

/// The last answers about the incidents that these rows diagnose. If a server's log showed one of them, also those about
/// other incidents, because an error names nobody who held the lock. The log of a server has the errors of all its
/// databases, so theirs count too.
///
/// The `unchanged` revisions get no answer. The last one about such an incident is like that of any other incident here.
pub(crate) fn about(
    conn: &JournalRead<'_>,
    source: &CollectionDescription,
    rows: &[ExportedRecord],
    unchanged: BTreeSet<String>,
) -> Result<EarlierAnswers> {
    let mut answers = EarlierAnswers { unchanged, ..EarlierAnswers::default() };
    let answered: Vec<_> = revisions(rows).filter(|revision| !answers.unchanged.contains(&revision.id)).collect();
    let ids: BTreeSet<_> = answered.iter().map(|revision| &revision.episode.id).collect();
    for id in &ids {
        match saved::read(conn, id)? {
            Some(LastAnswer::Kept(answer)) => answers.kept.push(decode(&answer)?),
            Some(LastAnswer::NotKept) => answers.not_kept.push((*id).clone()),
            None => {}
        }
    }
    let failed = answered.iter().map(|revision| &revision.episode).filter(|episode| episode.is_from_failure_log());
    if let Some(first) = failed.map(|episode| &episode.last_seen_at).min() {
        let key = diagnostic_checkpoint_key(&source.target, DIAGNOSTIC_CONTROLLER_VERSION)?;
        let since = UtcInstant::from_datetime(first.datetime() - BEFORE_FAILURE)?;
        answers.others = answers_since(conn, &key, &source.target.telemetry_id()?, &since, MOST_OTHERS)?;
        answers.others.retain(|other: &DerivedIncident| !ids.contains(&other.entry.episode_id));
    }
    Ok(answers)
}

/// What the analysis of these rows said about their incidents.
pub(crate) fn of(rows: &[ExportedRecord], incidents: &[DerivedIncident]) -> Vec<NewAnswer> {
    let is_open = |incident: &DerivedIncident| {
        let entry = &incident.entry;
        let mut same = episodes(rows).filter(|it| it.id == entry.episode_id && it.revision == entry.revision);
        // One that ended with quiet hours can come back. Its answer gets old from its end on all the same.
        same.any(DiagnosticEpisode::goes_on)
    };
    incidents.iter().map(|incident| NewAnswer { incident: incident.clone(), is_open: is_open(incident) }).collect()
}

/// The caller's transaction also takes the original off the queue. So an analysis that is repeated starts from the same
/// answers and gives the same result.
///
/// `output` is the capture that takes them to their readers.
pub(crate) fn save(
    tx: &CaptureTx<'_>,
    answers: &[NewAnswer],
    output: &str,
    at: &str,
    journal: &OutboxLimits,
) -> Result<()> {
    if answers.is_empty() {
        return Ok(());
    }
    let saved_at = parse_utc_instant(at)?.timestamp();
    for NewAnswer { incident, is_open } in answers {
        let (episode_id, revision) = (&incident.entry.episode_id, incident.entry.revision.get());
        let answer = &encode(incident)?;
        saved::save(tx, &SavedAnswer { episode_id, revision, saved_at, is_open: *is_open, answer, output })?;
    }
    saved::forget_ended_before(tx, saved_at - SECONDS_KEPT)?;
    saved::make_room(tx, room(journal))
}

fn room(journal: &OutboxLimits) -> u64 {
    MOST_BYTES.min(journal.max_bytes / PART_OF_JOURNAL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answers_leave_most_of_the_journal_to_the_captures() {
        let room_of = |max_bytes| room(&OutboxLimits { max_bytes, max_captures: 2 });
        assert_eq!(room_of(64 * 1024 * 1024), 4 * 1024 * 1024);
        assert_eq!(room_of(u64::MAX), MOST_BYTES);
    }
}
