//! A replication-pressure episode retains its three source measurements unchanged.
use crate::{DiagnosticEvidenceRef, NativeRecordIdentity, valid_key};
use culprit_model::{Counter, NativeIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Only the recording source decides which rows and units qualify.
pub trait ReplicationMeasurement: Copy {
    fn accepts_identity(self, identity: &NativeRecordIdentity) -> bool;
    fn accepts_empty_subject(self) -> bool;
    fn minimum_growth(self) -> u64;

    fn observed_growth(self, earlier: u64, later: u64) -> bool {
        later.checked_sub(earlier).is_some_and(|increase| increase >= self.minimum_growth())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct ReplicationPressurePoint {
    pub reference: DiagnosticEvidenceRef,
    /// Decimal native gauge, including zero. Bytes can exceed JavaScript's safe integer range.
    pub value: Counter,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct ReplicationPressureTrigger<Gauge> {
    pub gauge: Gauge,
    pub binding: NativeIdentity,
    pub subject: String,
    pub database_writable: Option<bool>,
    pub baseline: ReplicationPressurePoint,
    pub increase: ReplicationPressurePoint,
    pub confirmation: ReplicationPressurePoint,
}

impl<Gauge: ReplicationMeasurement> ReplicationPressureTrigger<Gauge> {
    pub fn points(&self) -> [&ReplicationPressurePoint; 3] {
        [&self.baseline, &self.increase, &self.confirmation]
    }

    pub fn is_valid(&self) -> bool {
        let [first, second, third] = self.points();
        self.binding.is_valid()
            && (valid_key(&self.subject) || self.subject.is_empty() && self.gauge.accepts_empty_subject())
            && self.points().iter().all(|point| {
                point.reference.is_valid()
                    && self.gauge.accepts_identity(&point.reference.native_key)
                    && point.reference.source_scope_id == first.reference.source_scope_id
            })
            && first.reference.capture != second.reference.capture
            && first.reference.capture != third.reference.capture
            && second.reference.capture != third.reference.capture
            && self.elevated(second.value.get())
            && self.elevated(third.value.get())
    }

    pub fn elevated(&self, value: u64) -> bool {
        self.gauge.observed_growth(self.baseline.value.get(), value)
    }

    /// Smaller increases are inconclusive. Only a value back at or below baseline establishes recovery.
    fn returned_to_baseline(&self, value: u64) -> bool {
        value <= self.baseline.value.get()
    }

    pub fn accepts_recovery(&self, point: &ReplicationPressurePoint) -> bool {
        point.reference.is_valid()
            && self.gauge.accepts_identity(&point.reference.native_key)
            && point.reference.source_scope_id == self.baseline.reference.source_scope_id
            && self.points().iter().all(|prior| prior.reference.capture != point.reference.capture)
            && self.returned_to_baseline(point.value.get())
    }
}
