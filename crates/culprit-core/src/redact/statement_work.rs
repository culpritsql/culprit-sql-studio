//! Sharing preserves valid counter relationships; it never repairs malformed native evidence.

use crate::telemetry::*;
use culprit_model::StampLookup;
use culprit_model::error::Result;

pub(super) fn redact(
    read: Box<StatementCounterSnapshot>,
    lookup: &StampLookup<'_>,
    sources: &mut super::SourceLabels<'_, '_>,
) -> Result<Box<StatementCounterSnapshot>> {
    culprit_protocol::redact::redact_statement_work(read, lookup, sources, |row| match &mut row.body {
        crate::ObservationBody::StatementCounters(sample) => Some((&mut row.key, sample.as_mut())),
        _ => None,
    })
}

#[cfg(test)]
mod tests;
