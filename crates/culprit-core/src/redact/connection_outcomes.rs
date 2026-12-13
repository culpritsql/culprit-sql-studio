//! Sharing keeps native counter schemas and meanings while removing physical source identifiers.
use crate::ConnectionOutcomeSnapshot;
use culprit_model::StampLookup;
use culprit_model::error::Result;
#[cfg(test)]
use culprit_model::time::ResetMarker;

pub(super) fn redact(
    mut read: Box<ConnectionOutcomeSnapshot>,
    lookup: &StampLookup<'_>,
) -> Result<Box<ConnectionOutcomeSnapshot>> {
    let engine = read.target.engine();
    culprit_protocol::redact::redact_connection_outcomes(
        &mut read.target,
        &mut read.context,
        &mut read.sources,
        &mut read.observations,
        |row| crate::engines::native_spec_for_id(&engine).connection_outcome_profile(&row.source, &row.counters),
        lookup,
    )?;
    Ok(read)
}

#[cfg(test)]
mod tests;
