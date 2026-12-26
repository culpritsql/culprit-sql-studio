//! Keeps the short waits that the polls of an hour saw, and finds them when that hour is explained. `culprit-checks`
//! decides which of them say something.
use crate::collector::{
    answers,
    outbox::{
        records::diagnostics as stored,
        repository::{CaptureTx, JournalRead},
    },
};
use culprit_checks::{
    blocking::{MAX_THINGS_OF_AN_HOUR, seen_in_hour},
    ledger::hour_of,
};
use culprit_core::telemetry::{CollectionDescription, DIAGNOSTIC_CONTROLLER_VERSION, ExportedRecord};
use culprit_model::{Result, ledger::UtcHour};
use culprit_protocol::{
    CollectionTarget,
    blocking::{SeenWaits, ShortWait},
    diagnostic_checkpoint_key,
};
use std::collections::BTreeSet;

/// A poll that is analyzed again finds its waits here and adds nothing.
pub(crate) fn keep(tx: &CaptureTx<'_>, target: &CollectionTarget, version: u32, short: &[ShortWait]) -> Result<()> {
    let key = diagnostic_checkpoint_key(target, version)?;
    for ShortWait { waited_for, wait } in short {
        let Some(hour) = UtcHour::containing(&wait.at).start() else { continue };
        let earlier = stored::seen_waits_for(tx, &key, &hour, waited_for.as_ref())?;
        if let Some(page) = seen_in_hour(earlier, waited_for.as_ref(), wait.clone()) {
            stored::save_seen_waits(tx, &key, &page)?;
        }
    }
    Ok(())
}

/// What the polls saw in the hours that this original measures, or in which its incidents opened.
pub(crate) fn during(
    conn: &JournalRead<'_>,
    source: &CollectionDescription,
    rows: &[ExportedRecord],
) -> Result<Vec<SeenWaits>> {
    let measured = source.query_history().and_then(|history| hour_of(&history.interval));
    let opened = answers::episodes(rows).filter_map(|episode| episode.signal.heavy_statement());
    let opened = opened.map(|heavy| UtcHour::containing(&heavy.hour));
    let hours: BTreeSet<_> = measured.into_iter().chain(opened).collect();
    if hours.is_empty() {
        return Ok(Vec::new());
    }
    let key = diagnostic_checkpoint_key(&source.target, DIAGNOSTIC_CONTROLLER_VERSION)?;
    let mut seen = Vec::new();
    for hour in hours.into_iter().filter_map(UtcHour::start) {
        seen.extend(stored::seen_waits_in(conn, &key, &hour, MAX_THINGS_OF_AN_HOUR)?);
    }
    Ok(seen)
}

#[cfg(test)]
mod tests;
