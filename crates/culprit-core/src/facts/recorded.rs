//! Borrow one family of original readings without rebuilding its observations.
use super::EngineFact;
use crate::telemetry::{CapturedOperationalRead, RecordedOperationalRead};
use crate::{Observation, ObservationBody, SnapshotDraft};
use culprit_model::{MeasurementScope, Result};

/// Bind the snapshot source, measurement scope and one native variant together.
#[derive(Clone, Copy)]
pub struct RecordedReads {
    source: &'static str,
    scope: MeasurementScope,
    select: fn(&EngineFact) -> Option<&RecordedOperationalRead>,
    wrap: fn(RecordedOperationalRead) -> EngineFact,
}

impl RecordedReads {
    pub(super) const fn new(
        source: &'static str,
        scope: MeasurementScope,
        select: fn(&EngineFact) -> Option<&RecordedOperationalRead>,
        wrap: fn(RecordedOperationalRead) -> EngineFact,
    ) -> Self {
        Self { source, scope, select, wrap }
    }

    fn reading(self, observation: &Observation) -> Option<&RecordedOperationalRead> {
        match &observation.body {
            ObservationBody::Engine(fact) => (self.select)(fact),
            _ => None,
        }
    }

    pub fn iter(self, snapshot: &SnapshotDraft) -> impl Iterator<Item = &RecordedOperationalRead> {
        snapshot.observations.iter().filter_map(move |row| self.reading(row))
    }

    /// Only a new, admitted original may change the snapshot. All prior rows keep their position.
    pub fn append(self, snapshot: &mut SnapshotDraft, read: Box<CapturedOperationalRead>) -> Result<()> {
        if let Some(record) = RecordedOperationalRead::prepare_append(self.iter(snapshot), read)? {
            self.push(snapshot, record);
        }
        Ok(())
    }

    fn push(self, snapshot: &mut SnapshotDraft, record: RecordedOperationalRead) {
        let body = ObservationBody::Engine((self.wrap)(record));
        snapshot.observations.push(Observation::new(self.source, self.scope, body));
    }
}

// Replay fixtures deliberately include withdrawals, contradictory copies and over-limit data.
#[cfg(any(test, feature = "test-support"))]
impl RecordedReads {
    pub fn copies(self, snapshot: &SnapshotDraft) -> Vec<RecordedOperationalRead> {
        self.iter(snapshot).cloned().collect()
    }

    pub fn replace_for_test(self, snapshot: &mut SnapshotDraft, records: Vec<RecordedOperationalRead>) {
        snapshot.observations.retain(|row| self.reading(row).is_none());
        for record in records {
            self.push(snapshot, record);
        }
    }
}

// Derive both directions from the same variant so an append and its replay cannot disagree.
macro_rules! recorded_reads {
    ($owner:ident, $fact:ident::$variant:ident, $source:expr, $scope:ident) => {
        $crate::facts::recorded::RecordedReads::new(
            $source,
            culprit_model::MeasurementScope::$scope,
            |fact| match fact {
                $crate::facts::EngineFact::$owner($fact::$variant(read)) => Some(read),
                _ => None,
            },
            |read| $crate::facts::EngineFact::$owner($fact::$variant(read)),
        )
    };
}
pub(super) use recorded_reads;
