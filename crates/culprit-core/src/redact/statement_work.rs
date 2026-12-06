//! Sharing preserves valid counter relationships; it never repairs malformed native evidence.
use super::{redact_read_context, redact_resource_identity};
use crate::{Result, telemetry::*};
use culprit_model::{SensitiveKind, StampLookup};

pub(super) fn redact(
    mut read: Box<StatementCounterSnapshot>,
    lookup: &StampLookup<'_>,
) -> Result<Box<StatementCounterSnapshot>> {
    if !read.is_valid_read(false) {
        return Err(CollectionStop::InvalidPage.error());
    }
    if let Some(context) = &mut read.context {
        redact_read_context(context, lookup);
    }
    for row in &mut read.observations {
        let crate::ObservationBody::StatementCounters(sample) = &mut row.body else {
            return Err(CollectionStop::InvalidPage.error());
        };
        if let Some(member) = &mut sample.member {
            redact_resource_identity(member, lookup);
        }
        sample.identity.query_id = lookup.mask(SensitiveKind::QueryId, &sample.identity.query_id);
        for value in sample.identity.qualifiers.values_mut() {
            *value = lookup.mask(SensitiveKind::NativeQualifierValue, value);
        }
        row.key = sample.key()?;
    }
    read.is_valid_read(false).then_some(read).ok_or_else(|| CollectionStop::InvalidPage.error())
}

#[cfg(test)]
mod tests;
