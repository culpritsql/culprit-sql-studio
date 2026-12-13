//! Closure of one immutable activity baseline. Selection and episode policy run only after its Ready commit.
use super::{ActivityEvidence, ActivityObservation, TelemetryRecord};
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
        ActivityReferenceCoverage {
            observations: self.observations.len() as u32,
            complete: snapshot.is_valid()
                && self.observations.len() == snapshot.observations as usize
                && self.observations.iter().all(ActivityObservation::is_valid)
                && ActivityEvidence::validate(&self.observations).is_ok(),
        }
    }
}
