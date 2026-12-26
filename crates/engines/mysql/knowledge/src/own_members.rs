//! The members of a group replication and the nodes of a Galera cluster, in the captures that were read on one of them.
use crate::{
    capture_dataset::MysqlCaptureDataset, facts::MysqlFact, own_histories::MysqlReadings,
    replication_trends::MysqlReplicationGauge,
};
use culprit_protocol::{
    DatasetFields, DiagnosticEvidenceRef, NativeReadContext, ObservedSample, StateSnapshotDescription,
    replication_pressure::{OwnMembers, ReplicationGaugeSample},
    source_observation::CollectionSource,
};

type Snapshot<D> = StateSnapshotDescription<DatasetFields<D>>;

impl<Source, D, Row, Read, Focus> OwnMembers<Source, DatasetFields<D>> for MysqlFact<Row, Read, Focus>
where
    Source: CollectionSource,
    D: From<MysqlCaptureDataset> + PartialEq,
{
    type Gauge = MysqlReplicationGauge;
    type Readings = MysqlReadings;

    fn member_read(&self, source: &Source, snapshot: &Snapshot<D>) -> Option<NativeReadContext> {
        self.replication_capture(source, snapshot).map(|(_, context)| context)
    }

    fn member_gauges(
        &self,
        source: &Source,
        snapshot: &Snapshot<D>,
        sample: ObservedSample<'_>,
        row: &Self,
    ) -> Vec<ReplicationGaugeSample<MysqlReplicationGauge>> {
        self.recorded_member(source, snapshot, sample, row).map_or_else(Vec::new, |member| member.gauges())
    }

    fn member_readings(
        &self,
        source: &Source,
        snapshot: &Snapshot<D>,
        sample: ObservedSample<'_>,
        row: &Self,
        reference: &DiagnosticEvidenceRef,
    ) -> Option<MysqlReadings> {
        let reading = self.recorded_member(source, snapshot, sample, row)?.reading(reference)?;
        Some(MysqlReadings::Member(Box::new(reading)))
    }
}
