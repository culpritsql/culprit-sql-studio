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
use culprit_core::telemetry::{HeavyStatementEvidence, can_change_incidents};
use culprit_model::ledger::UtcHour;

/// False when no hour waits. The oldest one goes first, and only one at a time, because its capture is read again.
pub(crate) async fn follow_hour(outbox: &mut Outbox) -> Result<bool> {
    let followed =
        outbox.files.run(|| |files| follow_next_hour(files, &culprit_collector::clock::now().to_rfc3339())).await?;
    let has_followed = followed.is_some();
    report(outbox, followed.flatten());
    Ok(has_followed)
}

fn follow_next_hour(files: &mut Files, analyzed_at: &str) -> Result<Option<Option<Refused>>> {
    files.finish_leftovers()?;
    let next = files.journal.with_conn(|conn| stored::next_hour(conn, DIAGNOSTIC_CONTROLLER_VERSION))?;
    let Some(waiting) = next else { return Ok(None) };
    let refused = change_incidents(files, &waiting, analyzed_at)?;
    // After a crash before this, the step is found by its ID.
    files.journal.with_accounted_tx(|tx| stored::remove_hour(tx, &waiting))?;
    Ok(Some(refused))
}

fn change_incidents(files: &mut Files, waiting: &stored::WaitingHour, analyzed_at: &str) -> Result<Option<Refused>> {
    let stored::WaitingHour { observation_id, recorded, .. } = waiting;
    let source = files.diagnostic_source(observation_id)?;
    let Some(scope) = rules::scope(&source.target.telemetry_id()?, &recorded.history)? else { return Ok(None) };
    let window = rules::hours_to_follow(UtcHour::containing(&recorded.hour));
    let ledger = files.journal.with_conn(|conn| Ledger::open(&SavedPages(conn), &scope, window))?;
    let checkpoint = files.diagnostic_checkpoint(&source.target, DIAGNOSTIC_CONTROLLER_VERSION)?;
    if !can_change_incidents(checkpoint.as_ref(), recorded, &ledger) {
        return Ok(None);
    }
    let input = files.diagnostic_input(observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
    let step_id = capture_digest(&("statement-hour-v1", DIAGNOSTIC_CONTROLLER_VERSION, &input.parent, recorded))?;
    if files
        .journal
        .with_conn(|conn| stored::existing_step(conn, observation_id, &step_id))?
        .is_some_and(|step| step.result.is_some())
    {
        return Ok(None);
    }
    let analyzed = culprit_model::UtcInstant::parse(analyzed_at)
        .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
    let refused = |refusal| Some((input.connection.clone(), input.source.target.clone(), refusal));
    let rows = input.original_rows();
    let observed = HeavyStatementEvidence::new(&input.source, &input.parent, &rows, recorded)
        .and_then(|evidence| evidence.observe(input.checkpoint.as_ref(), &ledger, analyzed_at));
    let observed = match observed {
        Ok(Some(observed)) => observed,
        Ok(None) => return Ok(None),
        // Only this hour breaks a rule. It would do so at every try, and nothing that is saved is damaged.
        Err(error) => return Ok(refused(broken_rule(&error))),
    };
    let update = DiagnosticUpdate {
        step_id,
        analyzed_at: analyzed,
        historical_episodes: Vec::new(),
        revisions: observed.revisions,
        checkpoint: observed.checkpoint,
    };
    match files.commit_change(&input, update) {
        Err(Rejected::Rule(error)) => Ok(refused(broken_rule(&error))),
        judged => Ok(judged?.and_then(refused)),
    }
}
