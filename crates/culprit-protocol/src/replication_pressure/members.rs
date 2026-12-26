//! A capture can be read on one member of a replication group. Only its engine knows which rows are about the member.
use super::{ReplicationGaugeSample, ReplicationMeasurement};
use crate::{DiagnosticEvidenceRef, NativeReadContext, ObservedSample, StateSnapshotDescription};

/// One row of a capture that was read on a member. The host has checked its receipt.
pub struct MemberRow<'a, Fact> {
    pub reference: &'a DiagnosticEvidenceRef,
    pub sample: ObservedSample<'a>,
    pub fact: &'a Fact,
}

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

    /// What the rows say that only the next captures can judge: the counters of the very member that the capture was read
    /// on, and who else is in its group. `rows` can be a part of the capture, and then nobody is missing from it.
    fn member_readings(
        &self,
        source: &Source,
        snapshot: &StateSnapshotDescription<Dataset>,
        rows: &[MemberRow<'_, Self>],
    ) -> Option<Self::Readings>;
}
