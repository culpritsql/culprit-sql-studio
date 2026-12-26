//! Compares the incidents of a database with a read of its query history that came after them. If the read says more about
//! their statements, the incident gets a new revision, and its next answer uses the read. `culprit-checks` decides what
//! more is.
use super::*;
use super::{
    one_at_a_time::{Waiting, do_next},
    transition::{Refused, lose_only_the_change},
};
use crate::collector::outbox::{
    Files,
    records::diagnostics as stored,
    repository::{CaptureTx, JournalRead},
};
use culprit_collector::failing::Stage;
use culprit_core::{retained_synthesis::LaterHistory, telemetry::DerivedIncident};
use culprit_model::UtcInstant;
use std::sync::Arc;

/// One read is compared with so many incidents before something else has its turn.
const CASES_AT_ONCE: u32 = 32;

/// False when every incident was compared. At most one of them changes, because each change is a capture of its own.
pub(crate) async fn compare_later_read(outbox: &mut Outbox, policies: &Arc<DiagnosticPolicies>) -> Result<bool> {
    do_next::<stored::LaterRead>(outbox, policies).await
}

impl Waiting for stored::LaterRead {
    const STAGE: Stage = Stage::LaterReads;

    fn next(conn: &JournalRead<'_>, resting: &[String]) -> Result<Option<Self>> {
        stored::next_later_read(conn, DIAGNOSTIC_CONTROLLER_VERSION, resting)
    }

    fn piece(&self) -> String {
        self.observation_id.clone()
    }

    fn connection(&self) -> &str {
        &self.connection
    }

    fn observation_id(&self) -> &str {
        &self.observation_id
    }

    /// The read answers what the incidents already asked, so it needs no policy for new questions.
    fn work(&self, files: &mut Files, _: &DiagnosticPolicies, analyzed_at: &str) -> Result<Vec<Refused>> {
        let at = UtcInstant::parse(analyzed_at).map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
        Ok(compare(files, self, &at)?.into_iter().collect())
    }

    /// The incidents keep what they say, and the next read of their database can say more.
    fn give_up(&self, tx: &CaptureTx<'_>) -> Result<()> {
        stored::discard_later_read(tx, &self.observation_id)
    }
}

fn compare(files: &mut Files, read: &stored::LaterRead, at: &UtcInstant) -> Result<Option<Refused>> {
    let cases = files
        .journal
        .with_conn(|conn| stored::cases_to_compare::<DerivedIncident, DiagnosticEpisode>(conn, read, CASES_AT_ONCE))?;
    let mut input = files.diagnostic_input(&read.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
    let originals = files.diagnostic_reference_rows(&read.observation_id)?;
    let engine = files.capture_admission.require(&originals.source.target.engine())?;
    let rows = originals.rows.iter().map(|row| (&row.row.record, row.reference.clone()));
    let history = LaterHistory::new(engine, &originals.source, &originals.parent, rows)
        .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
    let mut compared = Vec::new();
    let mut refused = None;
    for case in cases {
        let incident = case.answer.entry.episode_id;
        let says_more = history.improve(&case.answer.case.participants).is_some();
        compared.push(incident.clone());
        if says_more && let Some(update) = with_read(&input, &incident, case.over, at)? {
            files.add_closed_cases(&mut input, &update)?;
            let changed = files.commit_change(&input, update);
            refused = lose_only_the_change(&input, &incident, changed)?;
            break;
        }
    }
    // After a crash before this, the changed incident has no answer yet. The next one uses the read, so then it says
    // nothing new any more.
    files.journal.with_accounted_tx(|tx| stored::compared(tx, read, compared.iter().map(String::as_str), at))?;
    Ok(refused)
}

/// The step that gives this incident the read. The checkpoint doesn't have an incident that is over. `None` if neither
/// has it, or if it has the read already.
fn with_read(
    input: &DiagnosticInput,
    incident: &str,
    over: Option<DiagnosticEpisode>,
    at: &UtcInstant,
) -> Result<Option<DiagnosticUpdate>> {
    let Some(mut checkpoint) = input.checkpoint.clone() else { return Ok(None) };
    let mut open = checkpoint.episodes.iter_mut().find(|episode| episode.id == incident);
    let Some(episode) = over.as_ref().or(open.as_deref()) else { return Ok(None) };
    let Some(revision) = episode.with_query_history(&input.parent, at.as_str())? else { return Ok(None) };
    if let Some(open) = &mut open {
        **open = revision.episode.clone();
    }
    checkpoint.input = input.parent.clone();
    let step_id = capture_digest(&("later-history-v1", DIAGNOSTIC_CONTROLLER_VERSION, &revision.id, &input.parent))?;
    Ok(Some(DiagnosticUpdate {
        step_id,
        analyzed_at: at.clone(),
        historical_episodes: over.into_iter().collect(),
        revisions: vec![revision],
        checkpoint,
    }))
}
