//! Bind a collector control record to its authenticated native or configured source.
use super::{CollectionDescription, SourceObservation};
use culprit_model::Result;
use culprit_protocol::CollectionTarget;
use culprit_protocol::connection_control::{CollectorConnectionNativeLink, CollectorConnectionObservation};

impl CollectionDescription {
    pub fn native_connection_link(&self) -> Result<Option<CollectorConnectionNativeLink>> {
        if !self.partition_is_consistent()
            || !self.is_partition_qualified()
            || matches!(self.target, CollectionTarget::ConfiguredConnection(_))
            || self.target.database().is_some_and(|database| database.incarnation.as_deref().is_none_or(str::is_empty))
        {
            return Ok(None);
        }
        Ok(Some(CollectorConnectionNativeLink {
            resource_id: self.target.telemetry_id()?,
            source_scope_id: self.captured_range()?.scope_id,
        }))
    }

    pub fn accepts_connection_attempt(&self, row: &CollectorConnectionObservation) -> bool {
        SourceObservation::connection_attempt_header(self).is_some_and(|header| row.matches_attempt(header))
    }
}

#[cfg(test)]
mod tests;
