//! What the ledger knows about requests that run for long. `culprit-checks` decides what is asked and what it means.
use super::*;
use crate::collector::{
    ledger::SavedPages,
    outbox::{Files, records::ledger as saved, repository::JournalRead},
};
use culprit_checks::blocking::EarlierRuns;
use culprit_checks::ledger::{self as rules, DAYS_WITH_HOURS, HoursBefore, Ledger};
use culprit_model::ledger::UtcHour;
use culprit_protocol::{activity::RunKey, blocking::UsualRun};
use std::collections::BTreeMap;

/// Of the work that this poll saw run for long. The ledger is only read when there is some that no earlier poll asked for.
pub(super) async fn earlier_runs(
    outbox: &mut Outbox,
    input: &DiagnosticInput,
) -> Result<BTreeMap<EarlierRuns, UsualRun>> {
    let wanted = analysis_of(input, &input.original_rows(), None).runs_to_look_up()?;
    let Some(poll) = input.source.observation.activity().filter(|_| !wanted.is_empty()) else {
        return Ok(BTreeMap::new());
    };
    let at =
        culprit_model::UtcInstant::parse(&poll.at).map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
    let window =
        HoursBefore { before: UtcHour(UtcHour::containing(&at).0 + 1), hours: DAYS_WITH_HOURS.saturating_mul(24) };
    let database = input.source.target.telemetry_id()?;
    let read = move |files: &mut Files| {
        files.journal.with_conn(|conn| {
            let ledgers = open(conn, &database, window, wanted.iter().any(|run| has_statistics(&run.key)))?;
            Ok(wanted
                .into_iter()
                .filter_map(|run| Some((rules::usual_run(&ledgers, &run.key, run.began)?, run)))
                .collect::<Vec<_>>())
        })
    };
    let known = outbox.files.run(|| read).await?;
    Ok(known.into_iter().map(|(usual, run)| (run, usual)).collect())
}

/// The statistics of a server have each statement, but no procedure and no batch.
fn has_statistics(key: &RunKey) -> bool {
    matches!(key, RunKey::Statement { .. })
}

fn open(conn: &JournalRead<'_>, database: &str, window: HoursBefore, with_statistics: bool) -> Result<Vec<Ledger>> {
    let histories = if with_statistics { saved::scope_names(conn)? } else { vec![] };
    let histories = histories.into_iter().filter(|scope| rules::is_history_of(database, scope));
    histories
        .chain([rules::scope_of_polls(database)])
        .map(|scope| Ledger::open(&SavedPages(conn), &scope, window))
        .collect()
}
