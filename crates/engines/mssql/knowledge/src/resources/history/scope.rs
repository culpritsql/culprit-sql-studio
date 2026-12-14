//! Match the complete source header before using a retained resource history.
//! A current reader cannot establish which replica supplied a historical point.
use super::super::{
    managed_instance::MssqlManagedInstanceResourceHistory, readable_history::MssqlReadableResourceHistory,
};
use crate::publication::PublishedHistory;
use culprit_model::SourceState;
use culprit_protocol::{SampleHistoryHeader, SourcePartition, source_observation::CollectionSource};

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
                    && coverage == &history.coverage
            }
            _ => false,
        }
    }

    pub fn capture_local(self) -> bool {
        matches!(self, Self::Readable(_))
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

impl culprit_protocol::source_observation::SampleProof for ScopedHistory<'_> {
    fn matches_source(&self, declared: &impl CollectionSource) -> bool {
        let (target, partition) = declared.target_partition();
        let source = declared.source_name();
        match self {
            Self::Readable(history) => history.matches_source(target, partition, declared.continuity(), source),
            Self::Managed(history) => {
                source == crate::read_sources::resources::MANAGED_INSTANCE_RESOURCES.id
                    && *partition == SourcePartition::Target
                    && history.matches_target(target)
            }
        }
    }

    fn is_valid(self) -> bool {
        match self {
            Self::Readable(history) => history.is_valid(),
            Self::Managed(history) => history.is_valid(),
        }
    }
    fn covers_request(self) -> bool {
        match self {
            Self::Readable(history) => history.is_valid() && history.history.covers_request(),
            Self::Managed(history) => history.is_valid(),
        }
    }
    fn coverage_state(self) -> culprit_model::Result<SourceState> {
        match self {
            Self::Readable(history) => history.coverage_state(),
            Self::Managed(history) => Ok(history.coverage.state),
        }
    }
}
