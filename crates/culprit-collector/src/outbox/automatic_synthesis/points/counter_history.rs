//! A database key discovers adjacent operational captures. Only their signed rows prove a common counter owner.
use super::*;

pub(super) fn pin_and_retain(
    tx: &Transaction<'_>,
    parent: &DiagnosticCaptureRef,
    source: &CollectionDescription,
    from: &str,
    until: &str,
) -> Result<()> {
    let family =
        if postgres_error_history_source(source) { "postgres-error-history-v1" } else { "native-counter-history-v1" };
    let scope = crate::synthesis::synthesis_metadata_key(&(family, &parent.source_scope_id))?;
    let candidates = heads::select(tx, &scope)?;
    for hint in &candidates {
        if !counter_history_source(&hint.source)
            || hint.capture.source_scope_id != parent.source_scope_id
            || hint.source.source != source.source
            || hint.source.partition != source.partition
            || hint.source.target != source.target
            || hint.family != scope
        {
            return Err(integrity());
        }
    }
    let headers = candidates
        .iter()
        .enumerate()
        .filter(|(_, hint)| hint.capture != *parent)
        .map(|(index, hint)| (index, &hint.source));
    if let Some(index) = counter_history_predecessor(source, headers)? {
        tx.execute(
            "INSERT OR IGNORE INTO diagnostic_pins VALUES(?1,?2)",
            rusqlite::params![
                format!("input:{}", parent.capture.observation_id),
                candidates[index].capture.capture.observation_id
            ],
        )
        .map_err(storage)?;
    }
    heads::retain(tx, parent, source, &scope, &scope, from, until)?;
    journal::enforce_metadata_bound(tx)
}
