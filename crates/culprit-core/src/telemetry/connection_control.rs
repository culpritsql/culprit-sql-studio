//! Bind a collector control record to its authenticated native or configured source.
use super::{CollectionDescription, SourceObservation};
use culprit_model::{Result, time::SourceContinuity};
use culprit_protocol::connection_control::{
    COLLECTOR_CONNECTION_SOURCE, CollectorConnectionDescription, CollectorConnectionNativeLink,
    CollectorConnectionObservation,
};
use culprit_protocol::{CollectionTarget, SourcePartition};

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

    pub(super) fn connection_attempt_header(&self) -> Option<&CollectorConnectionDescription> {
        let SourceObservation::CollectorConnection(header) = &self.observation else { return None };
        (header.is_valid()
            && self.source == COLLECTOR_CONNECTION_SOURCE
            && matches!(&self.target, CollectionTarget::ConfiguredConnection(target) if target.is_valid())
            && self.partition == SourcePartition::Target
            && self.continuity == SourceContinuity::Unverified)
            .then_some(header)
    }

    pub fn accepts_connection_attempt(&self, row: &CollectorConnectionObservation) -> bool {
        self.connection_attempt_header().is_some_and(|header| row.matches_attempt(header))
    }
}

#[cfg(test)]
mod tests;
