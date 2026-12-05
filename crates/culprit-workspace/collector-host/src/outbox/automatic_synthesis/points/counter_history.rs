//! A database key discovers adjacent operational captures. Only their signed rows prove a common counter owner.
use super::*;
use crate::failure::journal_failure;
use culprit_model::locate_error;

pub(super) fn pin_and_retain(
    tx: &Transaction<'_>,
    parent: &DiagnosticCaptureRef,
    source: &CollectionDescription,
    from: &str,
    until: &str,
) -> Result<()> {
    let scope = counter_history_series_key(source, &parent.source_scope_id)?;
    let candidates = heads::select(tx, &scope)?;
    for hint in &candidates {
        if hint.source.captured_range()?.scope_id != hint.capture.source_scope_id
            || counter_history_series_key(&hint.source, &hint.capture.source_scope_id)? != scope
            || hint.source.source != source.source
            || hint.source.target != source.target
            || hint.family != scope
        {
            return Err(locate_error!(integrity()));
        }
    }
    let headers = candidates
        .iter()
        .enumerate()
        .filter(|(_, hint)| hint.capture != *parent)
        .map(|(index, hint)| (index, &hint.source));
    for index in counter_history_predecessors(source, headers)? {
        tx.execute(
            "INSERT OR IGNORE INTO diagnostic_pins VALUES(?1,?2)",
            rusqlite::params![
                format!("input:{}", parent.capture.observation_id),
                candidates[index].capture.capture.observation_id
            ],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    }
    heads::retain(tx, parent, source, &scope, &scope, from, until)?;
    journal::enforce_metadata_bound(tx)
}
