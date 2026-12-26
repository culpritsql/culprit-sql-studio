//! Brings the incidents of statements up to date with one hour whose analysis is done. `culprit-checks` decides which
//! of them open, go on or end.
use super::*;
use super::{
    store::Rejected,
    transition::{Refused, report},
};
use crate::collector::{
    ledger::SavedPages,
    outbox::{Files, records::diagnostics as stored},
};
use culprit_checks::ledger::{self as rules, Ledger};
use culprit_collector::failing::{Failed, Stage, is_its_own};
use culprit_core::telemetry::{HeavyStatementEvidence, can_change_incidents};
use culprit_model::ledger::UtcHour;
use std::sync::Arc;

/// False when no hour waits. The oldest one goes first, and only one at a time, because its capture is read again. One
/// that fails holds up the later hours of its database, and no other. The policies say which questions a new incident may
/// ask.
pub(crate) async fn follow_hour(outbox: &mut Outbox, policies: &Arc<DiagnosticPolicies>) -> Result<bool> {
    let resting = outbox.records().waiting_groups(Stage::Hours);
    let undiagnosed = outbox.returning().undiagnosed();
    let find = move |files: &mut Files| {
        files.finish_leftovers()?;
        next_hour(files, resting, &undiagnosed)
    };
    let Some(waiting) = outbox.files.run(|| find).await? else { return Ok(false) };
    let (piece, connection) = (waiting.piece(), waiting.connection.clone());
    let (hour, policies) = (waiting.clone(), policies.clone());
    let at = culprit_collector::clock::now().to_rfc3339();
    match outbox.files.run(|| move |files| follow(files, &policies, &hour, &at)).await {
        Ok(refused) => {
            for refused in refused {
                report(outbox, Some(refused));
            }
            outbox.records().went_well(Stage::Hours, &piece).await?;
        }
        Err(error) if is_its_own(&error) => {
            let failed =
                Failed { connection: Some(&connection), group: Some(&connection), ..Failed::new(Stage::Hours, &piece) };
            // The incidents of its statements stay as they were.
            if outbox.records().failed(failed, &error).await?.is_given_up() {
                outbox.files.run(|| move |files| finish(files, &waiting)).await?;
            }
        }
        Err(error) => return Err(error),
    }
    Ok(true)
}

/// The incidents of a database go on from its last diagnosis, so without that its hours wait.
fn next_hour(files: &Files, mut resting: Vec<String>, undiagnosed: &[String]) -> Result<Option<stored::WaitingHour>> {
    loop {
        let next = files.journal.with_conn(|conn| stored::next_hour(conn, DIAGNOSTIC_CONTROLLER_VERSION, &resting))?;
        let Some(hour) = next else { return Ok(None) };
        let target = files.diagnostic_source(&hour.observation_id).and_then(|source| source.target.telemetry_id());
        // Nobody knows whose hour it is if this fails. Then its own turn says so.
        if !target.is_ok_and(|target| undiagnosed.contains(&target)) {
            return Ok(Some(hour));
        }
        resting.push(hour.connection);
    }
}

fn follow(
    files: &mut Files,
    policies: &DiagnosticPolicies,
    waiting: &stored::WaitingHour,
    analyzed_at: &str,
) -> Result<Vec<Refused>> {
    let refused = change_incidents(files, policies, waiting, analyzed_at)?;
    // After a crash before this, the step is found by its ID.
    finish(files, waiting)?;
    Ok(refused)
}

fn finish(files: &mut Files, waiting: &stored::WaitingHour) -> Result<()> {
    files.journal.with_accounted_tx(|tx| stored::remove_hour(tx, waiting))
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
    let mut update = DiagnosticUpdate {
        step_id: step_id.clone(),
        analyzed_at: analyzed,
        historical_episodes: Vec::new(),
        revisions: observed.revisions,
        checkpoint: observed.checkpoint,
    };
    let mut refusals = Vec::new();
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
