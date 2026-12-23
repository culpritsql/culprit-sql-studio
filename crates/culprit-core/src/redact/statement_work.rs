//! Sharing preserves valid counter relationships; it never repairs malformed native evidence.

use crate::telemetry::*;
use culprit_model::error::Result;

pub(super) fn redact(
    read: Box<StatementCounterSnapshot>,
    sources: &mut super::SourceLabels,
) -> Result<Box<StatementCounterSnapshot>> {
    culprit_protocol::redact::redact_statement_work(read, sources, |row| match &mut row.body {
        crate::ObservationBody::StatementCounters(sample) => Some((&mut row.key, sample.as_mut())),
        _ => None,
    })
}

#[cfg(test)]
mod tests;
