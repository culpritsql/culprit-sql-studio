use super::{CollectionDescription, CounterHistorySource, SnapshotDataset};
use culprit_protocol::{
    StateSnapshotDescription,
    counter_history::{CounterHistoryCapture, CounterHistoryFamily},
};

impl CounterHistoryFamily for CounterHistorySource {
    fn depth(self) -> u32 {
        Self::depth(self)
    }
}

impl CounterHistoryCapture for CollectionDescription {
    type Dataset = SnapshotDataset;
    type Family = CounterHistorySource;

    fn counter_history_family(&self) -> Option<Self::Family> {
        CounterHistorySource::for_capture(self)
    }

    fn counter_history_database_series(&self) -> Option<Self::Family> {
        CounterHistorySource::database_series(self)
    }

    fn counter_history_snapshot(&self) -> Option<&StateSnapshotDescription<Self::Dataset>> {
        self.observation.snapshot()
    }

    fn same_counter_history_origin(&self, other: &Self) -> bool {
        self.target == other.target && self.source == other.source
    }

    fn same_counter_history_partition(&self, other: &Self) -> bool {
        self.partition == other.partition
    }
}
