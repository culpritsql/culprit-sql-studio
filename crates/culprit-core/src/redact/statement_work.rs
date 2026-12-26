//! Sharing preserves valid counter relationships; it never repairs malformed native evidence.

use crate::telemetry::*;
use culprit_model::error::Result;

pub(super) fn redact(
    read: Box<StatementCounterSnapshot>,
    sources: &mut super::SourceLabels,
) -> Result<Box<StatementCounterSnapshot>> {
    let grammar = sources.grammar();
    culprit_protocol::redact::redact_statement_work(read, sources, |row| match &mut row.body {
        crate::ObservationBody::StatementCounters(sample) => {
            Some((&mut row.key, std::slice::from_mut(sample.as_mut())))
        }
        crate::ObservationBody::StatementCounterBlock(block) => Some((&mut row.key, &mut block.samples)),
        crate::ObservationBody::StatementPopulation(_) => Some((&mut row.key, &mut [])),
        crate::ObservationBody::ShownStatements(shown) => {
            culprit_protocol::redact::redact_shown_statements(shown, grammar);
            Some((&mut row.key, &mut []))
        }
        _ => None,
    })
}

#[cfg(test)]
mod tests;
