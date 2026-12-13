//! Cumulative statement totals are point observations, never fabricated native intervals.
#[cfg(test)]
export_bindings!(StatementCounterSnapshot,);

use super::{
    CollectionDescription, Deserialize, PagedCaptureHeader, Serialize, SnapshotDataset, SourceObservation, TS,
};
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop, time::ObservationBounds};
use culprit_protocol::{NativeReadContext, StatementCounterRead, StatementPoint};
use std::borrow::Cow;
#[cfg(test)]
use {
    culprit_model::identity::{NativeQueryIdentity, SharedResourceIdentity, SharedResourceKind},
    culprit_protocol::SourcePartition,
};
#[cfg(test)]
mod tests;

use culprit_protocol::StatementCounterSample;

pub trait StatementCounterEvidence {
    fn fits_source_scope(&self, source: &CollectionDescription) -> bool;
}
impl StatementCounterEvidence for StatementCounterSample {
    /// Storage admission binds typed membership and the native point clock to the original source header.
    fn fits_source_scope(&self, source: &CollectionDescription) -> bool {
        if !self.is_valid() || source.target.database().is_none() {
            return false;
        }
        if let SourceObservation::PagedSnapshot {
            snapshot: header,
            header: None | Some(PagedCaptureHeader::Acquisition { .. } | PagedCaptureHeader::SourceRead(_)),
            scope: None,
        } = &source.observation
        {
            // Staging has only its native lower bound. The same source owner's final header must admit the
            // original retained row again before the capture can become complete.
            return header.dataset == SnapshotDataset::StatementCounters
                && header.is_valid()
                && source.partition_is_consistent()
                && ObservationBounds::new(&header.observed_from, &self.observed_at).is_some()
                && self.matches_partition(&source.partition, source.partition.is_qualified());
        }
        source.snapshot_read_context().is_ok_and(|context| {
            source.observation.snapshot().is_some_and(|header| header.dataset == SnapshotDataset::StatementCounters)
                && ObservationBounds::new(&context.observed_from, &context.observed_until)
                    .is_some_and(|bounds| bounds.contains(&self.observed_at))
                && self.matches_population(&context)
        })
    }
}

/// One source's original counter roster. A missing native clock/owner is never replaced by a metadata probe epoch.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
pub struct StatementCounterSnapshot {
    pub source: String,
    pub context: Option<Box<NativeReadContext>>,
    pub coverage: StateSourceCoverage,
    pub observations: Vec<crate::Observation>,
}

impl StatementCounterSnapshot {
    pub fn unavailable(
        source: &str,
        error_code: culprit_model::error::ErrorCode,
        stopped: Option<CollectionStop>,
    ) -> Self {
        Self {
            source: source.into(),
            context: None,
            coverage: StateSourceCoverage::unavailable(source.into(), error_code, stopped),
            observations: vec![],
        }
    }
    pub fn from_source(
        source: &CollectionDescription,
        observations: Vec<crate::Observation>,
    ) -> culprit_model::error::Result<Self> {
        let read = Self::retained_read(source, observations.iter().map(crate::Observation::statement_point), false)?;
        Ok(Self {
            source: read.coverage().source.clone(),
            context: read.context().cloned().map(Box::new),
            coverage: read.coverage().clone(),
            observations,
        })
    }

    pub(crate) fn retained_read<'a>(
        source: &'a CollectionDescription,
        points: impl ExactSizeIterator<Item = Option<StatementPoint<'a>>>,
        read_complete: bool,
    ) -> culprit_model::Result<StatementCounterRead<'a>> {
        let invalid = || culprit_model::locate_error!(CollectionStop::InvalidPage.error());
        let header = source.observation.snapshot().ok_or_else(invalid)?;
        let [coverage] = header.sources.as_slice() else { return Err(invalid()) };
        if header.dataset != SnapshotDataset::StatementCounters
            || !header.is_valid()
            || !source.partition_is_consistent()
        {
            return Err(invalid());
        }
        let context = match source.observation.snapshot_acquisition_context() {
            Some(context) => Cow::Borrowed(context),
            None => Cow::Owned(source.snapshot_read_context()?),
        };
        StatementCounterRead::admit(&coverage.source, Some(context), coverage, points, read_complete)
    }

    pub(crate) fn read(&self, read_complete: bool) -> culprit_model::Result<StatementCounterRead<'_>> {
        StatementCounterRead::admit(
            &self.source,
            self.context.as_deref().map(Cow::Borrowed),
            &self.coverage,
            self.observations.iter().map(crate::Observation::statement_point),
            read_complete,
        )
    }

    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        self.read(read_complete).is_ok()
    }
}
