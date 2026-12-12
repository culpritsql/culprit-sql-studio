//! Sharing preserves valid counter relationships; it never repairs malformed native evidence.
use super::redact_read_context;
use crate::{Result, telemetry::*};
use culprit_model::StampLookup;

pub(super) fn redact(
    mut read: Box<StatementCounterSnapshot>,
    lookup: &StampLookup<'_>,
    sources: &mut super::SourceLabels<'_, '_>,
) -> Result<Box<StatementCounterSnapshot>> {
    if !read.is_valid_read(false) {
        return Err(CollectionStop::InvalidPage.error());
    }
    if let Some(context) = &mut read.context {
        redact_read_context(context, lookup);
    }
    read.source = sources.name(&read.source);
    read.coverage.source.clone_from(&read.source);
    for row in &mut read.observations {
        sources.observation(row);
        let crate::ObservationBody::StatementCounters(sample) = &mut row.body else {
            return Err(CollectionStop::InvalidPage.error());
        };
        row.key = culprit_protocol::redact::redact_statement_counter_sample(sample, lookup)?;
    }
    read.is_valid_read(false).then_some(read).ok_or_else(|| CollectionStop::InvalidPage.error())
}

#[cfg(test)]
mod tests;
