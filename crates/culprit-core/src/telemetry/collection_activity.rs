//! Closure of one immutable activity baseline. Selection and episode policy run only after its Ready commit.
use super::{ActivityObservation, TelemetryRecord};
use culprit_protocol::{ActivityReferenceCoverage, ActivitySnapshotDescription};

#[derive(Default)]
pub struct ActivityRecords {
    pub observations: Vec<ActivityObservation>,
}
impl ActivityRecords {
    pub fn record(&mut self, record: &TelemetryRecord) {
        if let TelemetryRecord::Activity(row) = record {
            self.observations.push(row.as_ref().clone());
        }
    }
    pub fn coverage(&self, snapshot: &ActivitySnapshotDescription) -> ActivityReferenceCoverage {
        ActivityReferenceCoverage::for_rows(snapshot, &self.observations)
    }
}
