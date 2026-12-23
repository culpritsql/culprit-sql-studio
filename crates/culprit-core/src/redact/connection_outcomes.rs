//! Sharing keeps native counter schemas and meanings while removing physical source identifiers.
use crate::ConnectionOutcomeSnapshot;
use culprit_model::error::Result;
#[cfg(test)]
use culprit_model::time::ResetMarker;

pub(super) fn redact(mut read: Box<ConnectionOutcomeSnapshot>) -> Result<Box<ConnectionOutcomeSnapshot>> {
    let engine = read.target.engine();
    culprit_protocol::redact::redact_connection_outcomes(
        &mut read.target,
        &mut read.context,
        &mut read.sources,
        &mut read.observations,
        crate::connection_outcomes::profiles(engine),
    )?;
    Ok(read)
}

#[cfg(test)]
mod tests;
