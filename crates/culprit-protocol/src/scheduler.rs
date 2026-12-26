//! One scheduler inventory carries the observed rows and original source populations.
//! The metadata owner verifies what constitutes a valid job, run or event for that inventory.
use crate::{
    CollectionTarget, DatasetFields, NativeReadContext, SourcePartition, StateSnapshotDescription,
    source_observation::CollectionSource,
};
use culprit_model::StateSourceCoverage;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Source coordinates lent to each scheduler owner without copying its rows.
pub struct SchedulerOriginal<'a> {
    pub source: &'a str,
    pub target: &'a CollectionTarget,
    pub partition: &'a SourcePartition,
    pub observed_from: &'a str,
    pub observed_until: &'a str,
    pub records: u32,
    pub coverage: &'a [StateSourceCoverage],
}

impl<'a> SchedulerOriginal<'a> {
    /// `None` if the capture isn't a sound list of jobs.
    pub fn of<D>(
        source: &'a impl CollectionSource,
        snapshot: &'a StateSnapshotDescription<DatasetFields<D>>,
    ) -> Option<Self> {
        if !matches!(snapshot.dataset, DatasetFields::Jobs) || !snapshot.is_valid() {
            return None;
        }
        let (target, partition) = source.target_partition();
        Some(Self {
            source: source.source_name(),
            target,
            partition,
            observed_from: &snapshot.observed_from,
            observed_until: &snapshot.observed_until,
            records: snapshot.records,
            coverage: &snapshot.sources,
        })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[serde(deny_unknown_fields)]
pub struct SchedulerSnapshot<Metadata, Row> {
    pub context: NativeReadContext,
    pub metadata: Metadata,
    pub sources: Vec<StateSourceCoverage>,
    pub observations: Vec<Row>,
}

pub trait SchedulerMetadata<Row>: Sized {
    fn accepts_snapshot(snapshot: &SchedulerSnapshot<Self, Row>, read_complete: bool) -> bool;
}

impl<M: SchedulerMetadata<Row>, Row> SchedulerSnapshot<M, Row> {
    /// Charge the complete published inventory, after its native metadata owner has checked every bound row.
    pub fn check_complete_wire(&self, budget: &crate::CollectionBudget) -> culprit_model::Result<()>
    where
        M: Serialize,
        Row: Serialize,
    {
        use culprit_model::serialization::{JsonSizeError, json_size};
        if !self.is_valid() {
            return Err(crate::invalid_page());
        }
        json_size(self, budget.total_bytes as usize).map(|_| ()).map_err(|error| match error {
            JsonSizeError::LimitExceeded => crate::CollectionStop::ByteLimit.error(),
            JsonSizeError::Serialization => crate::invalid_page(),
        })
    }

    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        M::accepts_snapshot(self, read_complete)
    }
}

/// A verified source supplies all coordinates together before its native scope binds the metadata.
pub struct SchedulerRows<Row> {
    pub context: NativeReadContext,
    pub sources: Vec<StateSourceCoverage>,
    pub observations: Vec<Row>,
}

impl<Row> SchedulerRows<Row> {
    pub fn with_metadata<M: SchedulerMetadata<Row>>(
        self,
        metadata: M,
        read_complete: bool,
    ) -> Option<Box<SchedulerSnapshot<M, Row>>> {
        let snapshot = SchedulerSnapshot {
            context: self.context,
            metadata,
            sources: self.sources,
            observations: self.observations,
        };
        snapshot.is_valid_read(read_complete).then(|| Box::new(snapshot))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::own_rows::test_support::SavedRead;
    use culprit_model::{DatabaseIdentity, EngineId, SourceContinuity};
    use std::convert::Infallible;

    #[test]
    fn only_a_valid_read_of_the_jobs_is_an_inventory_of_them() {
        let database = DatabaseIdentity::server(EngineId::from_static("made-up"), "orders", "db.invalid", 1000, None);
        let read = |dataset: DatasetFields<Infallible>, until: &str| SavedRead {
            target: database.clone().into(),
            partition: SourcePartition::Target,
            source: "jobs".into(),
            snapshot: StateSnapshotDescription {
                dataset,
                observed_from: "2026-01-02T03:04:00Z".into(),
                observed_until: until.into(),
                records: 0,
                sources: vec![StateSourceCoverage::observed("jobs".into(), 0, true)],
            },
            continuity: SourceContinuity::Unverified,
            bare: true,
        };
        let later = "2026-01-02T03:05:00Z";
        let accepted = |read: SavedRead<Infallible>| SchedulerOriginal::of(&read, &read.snapshot).is_some();
        assert!(accepted(read(DatasetFields::Jobs, later)));
        assert!(!accepted(read(DatasetFields::Settings, later)));
        assert!(!accepted(read(DatasetFields::Jobs, "2026-01-02T03:03:00Z")), "a clock that runs backwards");
    }
}
