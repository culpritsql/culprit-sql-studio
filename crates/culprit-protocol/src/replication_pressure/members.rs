//! A capture can be read on one member of a replication group. Only its engine knows which rows are about the member.
use super::{ReplicationGaugeSample, ReplicationMeasurement};
use crate::{DiagnosticEvidenceRef, NativeReadContext, ObservedSample, StateSnapshotDescription};

/// What an engine's own facts say about the members of its groups. `self` is what the capture recorded about itself. An
/// engine without such groups doesn't answer, and none of its captures has a member.
pub trait OwnMembers<Source, Dataset>: Sized {
    type Gauge: ReplicationMeasurement;
    type Readings;

    /// Where and when the member was read. `None` if the capture isn't one of a group, or doesn't hold together.
    fn member_read(&self, source: &Source, snapshot: &StateSnapshotDescription<Dataset>) -> Option<NativeReadContext>;

    /// The numbers of a row that grow while a member falls behind.
    fn member_gauges(
        &self,
        source: &Source,
        snapshot: &StateSnapshotDescription<Dataset>,
        sample: ObservedSample<'_>,
        row: &Self,
    ) -> Vec<ReplicationGaugeSample<Self::Gauge>>;

    /// The counters of a row, if it's about the very member that the capture was read on.
    fn member_readings(
        &self,
        source: &Source,
        snapshot: &StateSnapshotDescription<Dataset>,
        sample: ObservedSample<'_>,
        row: &Self,
        reference: &DiagnosticEvidenceRef,
    ) -> Option<Self::Readings>;
}
