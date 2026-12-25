//! Keeps the last answer about each incident. An incident can go on for much longer than its originals are kept here, and
//! then only the last answer still has who took part and with which SQL.
use crate::collector::outbox::{
    records::answers::{self as saved, SavedAnswer},
    repository::{CaptureTx, JournalRead, decode, encode},
};
use culprit_core::telemetry::{DerivedIncident, ExportedRecord, ObservationBody, TelemetryRecord};
use culprit_model::{Result, parse_utc_instant};
use culprit_protocol::OutboxLimits;

/// A plan or a closed hour can explain an incident a day after it ended.
const SECONDS_KEPT: i64 = 2 * 24 * 3600;
const MOST_BYTES: u64 = 32 * 1024 * 1024;
/// The rest of the journal belongs to what isn't delivered yet.
const PART_OF_JOURNAL: u64 = 16;

/// The last answers about the incidents that these rows diagnose.
pub(crate) fn about(conn: &JournalRead<'_>, rows: &[ExportedRecord]) -> Result<Vec<DerivedIncident>> {
    let mut answers: Vec<DerivedIncident> = Vec::new();
    for row in rows {
        let TelemetryRecord::Operational(sample) = &row.record else { continue };
        let ObservationBody::DiagnosticRevision(revision) = &sample.body else { continue };
        let episode_id = &revision.episode.id;
        if answers.iter().all(|answer| answer.entry.episode_id != *episode_id)
            && let Some(answer) = saved::read(conn, episode_id)?
        {
            answers.push(decode(&answer)?);
        }
    }
    Ok(answers)
}

/// The caller's transaction also takes the original off the queue. So an analysis that is repeated starts from the same
/// answers and gives the same result.
pub(crate) fn save(tx: &CaptureTx<'_>, answers: &[DerivedIncident], at: &str, journal: &OutboxLimits) -> Result<()> {
    if answers.is_empty() {
        return Ok(());
    }
    let saved_at = parse_utc_instant(at)?.timestamp();
    for answer in answers {
        let entry = &answer.entry;
        let answer = &encode(answer)?;
        saved::save(
            tx,
            &SavedAnswer { episode_id: &entry.episode_id, revision: entry.revision.get(), saved_at, answer },
        )?;
    }
    saved::forget_before(tx, saved_at - SECONDS_KEPT)?;
    saved::keep_newest(tx, room(journal))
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
