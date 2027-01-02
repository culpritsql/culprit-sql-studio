//! A replication-pressure episode retains its three source measurements unchanged.
use crate::derived_diagnosis::responsibility::{Named, Responsibility};
use crate::diagnostic_revision::{AfterRestart, IncidentRecovery, NativeIncident, TroubleOf};
use crate::recipes::{Asks, Trigger};
use crate::{DiagnosticEvidenceRef, NativeRecordIdentity, valid_key};
use culprit_model::{Counter, NativeIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod frame;
mod history;
mod members;
mod readings;
pub use frame::{ReplicationHistoryFrame, ReplicationMemberSource};
pub use history::{REPLICATION_PRESSURE_CAPTURE_COUNT, replication_history, replication_series};
pub use members::{MemberRow, OwnMembers};
pub use readings::{
    ReplicationGaugeKey, ReplicationGaugeReading, ReplicationGaugeSample, ReplicationPressureConfirmation,
    ReplicationReadings,
};

/// The observation namespace is available even when native coverage or the current owner is missing.
pub struct ReplicationHeader<'a, Dataset> {
    pub source: &'a str,
    pub target: &'a crate::CollectionTarget,
    pub partition: &'a crate::SourcePartition,
    pub snapshot: &'a crate::StateSnapshotDescription<Dataset>,
}

impl<Dataset: PartialEq> ReplicationHeader<'_, Dataset> {
    /// Two kinds of captures can have the same source, such as the counters and the texts of statements.
    fn same_series(&self, other: &Self) -> bool {
        self.source == other.source
            && self.target == other.target
            && self.partition == other.partition
            && self.snapshot.dataset == other.snapshot.dataset
    }
}

/// Native bindings qualify the owner and extract typed readings from a record in that scope.
pub trait ReplicationSource {
    type Dataset: PartialEq;
    type Record;
    type Gauge: ReplicationMeasurement + Ord;

    fn replication_header(&self) -> Option<ReplicationHeader<'_, Self::Dataset>>;
    fn replication_trend_context(&self) -> Option<crate::NativeReadContext>;
    fn replication_samples(&self, record: &Self::Record) -> Vec<ReplicationGaugeSample<Self::Gauge>>;
}

pub fn replication_scope_complete(source: &impl ReplicationSource) -> bool {
    source.replication_header().is_some_and(|header| {
        !header.snapshot.sources.is_empty()
            && header.snapshot.sources.iter().all(culprit_model::coverage::StateSourceCoverage::fully_observed)
    })
}

pub fn qualified_context(source: &impl ReplicationSource) -> Option<crate::NativeReadContext> {
    source.replication_trend_context().filter(|_| replication_scope_complete(source))
}

/// Only the recording source decides which rows and units qualify.
pub trait ReplicationMeasurement: Copy + Serialize {
    fn accepts_identity(self, identity: &NativeRecordIdentity) -> bool;
    fn accepts_empty_subject(self) -> bool;
    fn minimum_growth(self) -> u64;
    fn change(self, subject: &str, before: u64, after: u64) -> culprit_model::i18n::Message;
    fn verification(self) -> culprit_model::i18n::Message;
    /// What a reader is told about who holds up the replica. A reading measures how far behind it is, so it names nobody.
    fn missing(self) -> fn() -> culprit_model::i18n::Message;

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

impl<Gauge: ReplicationMeasurement> NativeIncident for ReplicationPressureTrigger<Gauge> {
    fn is_valid(&self) -> bool {
        ReplicationPressureTrigger::is_valid(self)
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        self.gauge.accepts_identity(identity)
    }

    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.confirmation.reference.is_of(identity)
    }

    fn recovery_policy(&self) -> IncidentRecovery {
        IncidentRecovery::CompleteScope(AfterRestart::GoesOn)
    }

    fn trouble_of(&self) -> TroubleOf {
        TroubleOf::Server
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        None
    }

    fn title(&self) -> culprit_model::i18n::Message {
        self.gauge.change(&self.subject, self.baseline.value.get(), self.confirmation.value.get())
    }

    fn responsible(&self) -> Responsibility {
        Responsibility::Unnamed { missing: self.gauge.missing() }
    }

    fn names(&self) -> Vec<Named> {
        Vec::new()
    }

    /// Its three readings are the whole evidence.
    fn trigger(&self) -> Trigger {
        Trigger::Own(("ReplicationPressure", Asks::OwnReport))
    }

    fn guidance(&self) -> culprit_model::i18n::Message {
        self.gauge.verification()
    }

    fn verification(&self) -> culprit_model::i18n::Message {
        self.gauge.verification()
    }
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

    /// The incident itself says from which captures the point can be.
    pub fn accepts_recovery(&self, point: &ReplicationPressurePoint) -> bool {
        point.reference.is_valid()
            && self.gauge.accepts_identity(&point.reference.native_key)
            && self.points().iter().all(|prior| prior.reference.capture != point.reference.capture)
            && self.returned_to_baseline(point.value.get())
    }
}

impl<Gauge: ReplicationMeasurement + Ord> ReplicationPressureTrigger<Gauge> {
    /// Reopened evidence must carry a single exact gauge on the original role.
    pub fn persists<Source: ReplicationSource<Gauge = Gauge>>(&self, source: &Source, record: &Source::Record) -> bool {
        if !qualified_context(source).is_some_and(|context| context.database_writable == self.database_writable) {
            return false;
        }
        let mut matches = source.replication_samples(record).into_iter().filter(|sample| {
            sample.gauge == self.gauge && sample.binding == self.binding && sample.subject == self.subject
        });
        matches.next().is_some_and(|sample| self.elevated(sample.value)) && matches.next().is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CollectionTarget, SourcePartition, StateSnapshotDescription,
        source_read::tests::{episode::Signal, incident},
    };

    /// The lag of two replicas, or of two sources of one, would look like a replica that suddenly falls behind.
    #[test]
    fn the_readings_of_a_trend_come_from_one_source_of_one_server() {
        let target = incident(Signal::Waits).scope.target;
        let CollectionTarget::Database(database) = &target else { panic!("a database") };
        let other = CollectionTarget::Database(culprit_model::DatabaseIdentity {
            database: "another".into(),
            ..database.clone()
        });
        let snapshot = |dataset| StateSnapshotDescription {
            dataset,
            observed_from: "2026-10-01T10:00:00Z".into(),
            observed_until: "2026-10-01T10:00:01Z".into(),
            records: 0,
            sources: vec![],
        };
        let (lag, texts) = (snapshot("lag"), snapshot("texts"));
        let member = SourcePartition::InstanceLocal { member: None, epoch: Some("run".into()) };
        let header = ReplicationHeader {
            source: "replicas",
            target: &target,
            partition: &SourcePartition::Target,
            snapshot: &lag,
        };
        let same = |other: ReplicationHeader<'_, &str>| header.same_series(&other);
        let (source, target, partition, snapshot) = (header.source, &target, header.partition, &lag);
        assert!(same(ReplicationHeader { source, target, partition, snapshot }));
        assert!(!same(ReplicationHeader { source: "slots", target, partition, snapshot }));
        assert!(!same(ReplicationHeader { source, target: &other, partition, snapshot }));
        assert!(!same(ReplicationHeader { source, target, partition: &member, snapshot }));
        assert!(!same(ReplicationHeader { source, target, partition, snapshot: &texts }));
    }
}
