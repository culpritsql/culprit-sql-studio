//! Brings the incidents of statements up to date with one hour whose analysis is done. `culprit-checks` decides which
//! of them open, go on or end.
use super::*;
use super::{
    one_at_a_time::{Waiting, do_next},
    store::Rejected,
    transition::Refused,
};
use crate::collector::{
    ledger::SavedPages,
    outbox::{
        Files,
        records::diagnostics as stored,
        repository::{CaptureTx, JournalRead},
    },
};
use culprit_checks::ledger::{self as rules, Ledger};
use culprit_collector::failing::Stage;
use culprit_core::telemetry::{HeavyStatementEvidence, can_change_incidents};
use culprit_model::ledger::UtcHour;
use std::sync::Arc;

/// False when no hour waits. The oldest one goes first. The policies say which questions a new incident may ask.
pub(crate) async fn follow_hour(outbox: &mut Outbox, policies: &Arc<DiagnosticPolicies>) -> Result<bool> {
    do_next::<stored::WaitingHour>(outbox, policies).await
}

impl Waiting for stored::WaitingHour {
    const STAGE: Stage = Stage::Hours;

    fn next(conn: &JournalRead<'_>, resting: &[String]) -> Result<Option<Self>> {
        stored::next_hour(conn, DIAGNOSTIC_CONTROLLER_VERSION, resting)
    }

    fn piece(&self) -> String {
        Self::piece(self)
    }

    fn connection(&self) -> &str {
        &self.connection
    }

    fn observation_id(&self) -> &str {
        &self.observation_id
    }

    fn work(&self, files: &mut Files, policies: &DiagnosticPolicies, analyzed_at: &str) -> Result<Vec<Refused>> {
        let refused = change_incidents(files, policies, self, analyzed_at)?;
        // After a crash before this, the step is found by its ID.
        files.journal.with_accounted_tx(|tx| stored::remove_hour(tx, self))?;
        Ok(refused)
    }

    /// The incidents of its statements stay as they were.
    fn give_up(&self, tx: &CaptureTx<'_>) -> Result<()> {
        stored::remove_hour(tx, self)
    }
}

fn change_incidents(
    files: &mut Files,
    policies: &DiagnosticPolicies,
    waiting: &stored::WaitingHour,
    analyzed_at: &str,
) -> Result<Vec<Refused>> {
    let (observation_id, recorded) = (&waiting.observation_id, &waiting.recorded()?);
    let source = files.diagnostic_source(observation_id)?;
    let Some(scope) = rules::scope(&source.target.telemetry_id()?, &recorded.history)? else { return Ok(Vec::new()) };
    let window = rules::hours_to_follow(UtcHour::containing(&recorded.hour));
    let ledger = files.journal.with_conn(|conn| Ledger::open(&SavedPages(conn), &scope, window))?;
    let checkpoint = files.diagnostic_checkpoint(&source.target, DIAGNOSTIC_CONTROLLER_VERSION)?;
    if !can_change_incidents(checkpoint.as_ref(), recorded, &ledger) {
        return Ok(Vec::new());
    }
    let input = files.diagnostic_input(observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
    let assignment = policies.assignment(&input)?;
    // What may be asked is a part of the change.
    let recipes = assignment.and_then(|assignment| assignment.recipes.as_ref());
    let step_id =
        capture_digest(&("statement-hour-v2", DIAGNOSTIC_CONTROLLER_VERSION, &input.parent, recorded, recipes))?;
    if files
        .journal
        .with_conn(|conn| stored::existing_step(conn, observation_id, &step_id))?
        .is_some_and(|step| step.result.is_some())
    {
        return Ok(Vec::new());
    }
    let analyzed = culprit_model::UtcInstant::parse(analyzed_at)
        .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
    let refused = |refusal| (input.connection.clone(), input.source.target.clone(), refusal);
    let rows = input.original_rows();
    let observed = HeavyStatementEvidence::new(&input.source, &input.parent, &rows, recorded)
        .and_then(|evidence| evidence.observe(input.checkpoint.as_ref(), &ledger, analyzed_at));
    let observed = match observed {
        Ok(Some(observed)) => observed,
        Ok(None) => return Ok(Vec::new()),
        // Only this hour breaks a rule. It would do so at every try, and nothing that is saved is damaged.
        Err(error) => return Ok(vec![refused(broken_rule(&error))]),
    };
    // An incident that breaks one costs only itself.
    let mut refusals = observed.refusals.into_iter().map(refused).collect::<Vec<_>>();
    if observed.revisions.is_empty() {
        return Ok(refusals);
    }
    let mut update = DiagnosticUpdate {
        step_id: step_id.clone(),
        analyzed_at: analyzed,
        historical_episodes: Vec::new(),
        revisions: observed.revisions,
        checkpoint: observed.checkpoint,
    };
    if let Some(assignment) = assignment {
        // A question that can't be planned costs only itself.
        let questions = planning::source_read::qualify(&input, assignment, &mut update)?;
        refusals.extend(questions.into_iter().map(refused));
        update.step_id = step_id;
    }
    match files.commit_change(&input, update) {
        Err(Rejected::Rule(error)) => refusals.push(refused(broken_rule(&error))),
        saved => saved?,
    }
    Ok(refusals)
}
