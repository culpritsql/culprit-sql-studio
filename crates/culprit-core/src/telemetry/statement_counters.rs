//! Cumulative statement totals are point observations, never fabricated native intervals.
#[cfg(test)]
export_bindings!(StatementCounterSnapshot,);

use super::{
    CollectionDescription, Deserialize, PagedCaptureHeader, Serialize, SnapshotDataset, SourceObservation, TS,
};
use crate::telemetry::valid_key;
use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey},
    time::ObservationBounds,
};
use culprit_protocol::{CollectionBudget, NativeReadContext};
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
    fn outcomes(&self) -> culprit_model::error::Result<crate::StatementOutcomeCounts>;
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

    /// Only source-declared semantic keys are interpreted. Native names and engine identity grant no meaning.
    fn outcomes(&self) -> culprit_model::error::Result<crate::StatementOutcomeCounts> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let total = |key: &RuntimeMetricKey| -> culprit_model::error::Result<Option<String>> {
            match self.totals.iter().find(|counter| &counter.key == key).map(|counter| &counter.total) {
                None => Ok(None),
                Some(MeasurementValue::Integer(value)) => Ok(Some(value.clone())),
                Some(MeasurementValue::Real(_)) => {
                    Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
                }
            }
        };
        Ok(crate::StatementOutcomeCounts {
            errors: total(&RuntimeMetricKey::Errors)?,
            warnings: total(&RuntimeMetricKey::Warnings)?,
            retries: None,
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
        let frame = source
            .observation
            .snapshot()
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        if frame.dataset != SnapshotDataset::StatementCounters
            || frame.sources.len() != 1
            || !source.partition_is_consistent()
        {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let snapshot = Self {
            source: frame.sources[0].source.clone(),
            context: Some(Box::new(match source.observation.snapshot_acquisition_context() {
                Some(context) => context.clone(),
                None => source.snapshot_read_context()?,
            })),
            coverage: frame.sources[0].clone(),
            observations,
        };
        snapshot
            .is_valid_read(false)
            .then_some(snapshot)
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        let limit = CollectionBudget::upper_limits().max_snapshot_rows as usize;
        if !valid_key(&self.source)
            || !self.coverage.is_valid()
            || self.coverage.source != self.source
            || self.coverage.records as usize > limit
            || self.observations.len() > self.coverage.records as usize
            || read_complete && self.observations.len() != self.coverage.records as usize
        {
            return false;
        }
        let Some(context) = self.context.as_deref() else {
            return self.observations.is_empty()
                && !self.coverage.complete_scope
                && matches!(
                    self.coverage.state,
                    culprit_model::coverage::SourceState::Partial
                        | culprit_model::coverage::SourceState::Unavailable
                        | culprit_model::coverage::SourceState::NotApplicable
                );
        };
        if !context.is_valid()
            || context.target.database().is_none()
            || self.coverage.complete_scope && !context.partition.is_qualified()
        {
            return false;
        }
        let Some(bounds) = ObservationBounds::new(&context.observed_from, &context.observed_until) else {
            return false;
        };
        let mut keys = std::collections::BTreeSet::new();
        self.observations.iter().all(|row| {
            if !row.is_valid()
                || row.source != self.source
                || !keys.insert(&row.key)
                || !matches!(
                    self.coverage.state,
                    culprit_model::coverage::SourceState::Collected | culprit_model::coverage::SourceState::Partial
                )
            {
                return false;
            }
            let crate::ObservationBody::StatementCounters(sample) = &row.body else { return false };
            bounds.contains(&sample.observed_at) && sample.matches_population(context)
        })
    }
}
