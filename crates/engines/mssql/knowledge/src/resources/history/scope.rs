//! Match the complete source header before using a retained resource history.
//! A current reader cannot establish which replica supplied a historical point.
use super::super::{
    managed_instance::MssqlManagedInstanceResourceHistory, readable_history::MssqlReadableResourceHistory,
};
use crate::publication::PublishedHistory;
use culprit_model::{SourceContinuity, SourceState};
use culprit_protocol::{CollectionTarget, SampleHistoryHeader, SourcePartition, source_observation::SampleProof};

#[derive(Clone, Copy)]
pub enum ScopedHistory<'a> {
    Readable(&'a MssqlReadableResourceHistory),
    Managed(&'a MssqlManagedInstanceResourceHistory),
}

impl<'a> ScopedHistory<'a> {
    pub(crate) fn matches_header(self, header: &SampleHistoryHeader) -> bool {
        match (self, header) {
            (Self::Readable(history), SampleHistoryHeader::Retained(retained)) => retained == &history.history,
            (Self::Managed(history), SampleHistoryHeader::BoundedSource { from, until, observed_at, coverage }) => {
                from == &history.from
                    && until == &history.until
                    && observed_at == &history.observed_at
                    && **coverage == history.coverage
            }
            _ => false,
        }
    }

    pub(crate) fn published(self) -> PublishedHistory<'a> {
        match self {
            Self::Readable(value) => PublishedHistory::MssqlReadableResourcesContext {
                history: &value.history,
                observed_role: value.observed_role,
                limitations: value.limitations(),
            },
            Self::Managed(history) => PublishedHistory::MssqlManagedInstanceResources {
                from: &history.from,
                until: &history.until,
                observed_at: &history.observed_at,
                native_engine_edition: history.native_engine_edition,
                coverage: &history.coverage,
                native_rows: history.native_rows,
                layout: &history.layout,
            },
        }
    }
}

impl SampleProof for MssqlReadableResourceHistory {
    fn capture_local(&self) -> bool {
        true
    }

    fn matches_source(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        continuity: &SourceContinuity,
        source: &str,
    ) -> bool {
        self.matches_source(target, partition, continuity, source)
    }

    fn is_valid(&self) -> bool {
        self.is_valid()
    }

    fn covers_request(&self) -> bool {
        self.is_valid() && self.history.covers_request()
    }

    fn coverage_state(&self) -> culprit_model::Result<SourceState> {
        self.coverage_state()
    }
}

impl SampleProof for MssqlManagedInstanceResourceHistory {
    fn capture_local(&self) -> bool {
        false
    }

    fn matches_source(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        _: &SourceContinuity,
        source: &str,
    ) -> bool {
        source == crate::read_sources::resources::MANAGED_INSTANCE_RESOURCES.id
            && *partition == SourcePartition::Target
            && self.matches_target(target)
    }

    fn is_valid(&self) -> bool {
        self.is_valid()
    }

    fn covers_request(&self) -> bool {
        self.is_valid()
    }

    fn coverage_state(&self) -> culprit_model::Result<SourceState> {
        Ok(self.coverage.state)
    }
}

#[cfg(test)]
mod tests;
