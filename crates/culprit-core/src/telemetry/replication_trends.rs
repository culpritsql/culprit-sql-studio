//! Compare native queue gauges at two ordered observations. No rate, continuous ownership or query cause is inferred.
use super::{
    CollectionDescription, Deserialize, Serialize, SnapshotCaptureHeader, SnapshotDataset, SourceObservation, TS,
    TelemetryRecord,
};
use crate::facts::ask;
use crate::telemetry::{DiagnosticOriginalRow, ProviderIncidentSource, counter_history::CounterReadings};
#[cfg(engine_answers = "members")]
use culprit_protocol::own_rows::Lends;
#[cfg(engine_answers = "members")]
use culprit_protocol::replication_pressure::{MemberRow, OwnMembers};
use culprit_protocol::replication_pressure::{
    ReplicationGaugeSample, ReplicationHeader, ReplicationMemberSource, ReplicationSource,
};
use culprit_protocol::{NativeReadContext, TelemetryStream};
mod channels;
pub type ReplicationPressureTrigger =
    culprit_protocol::replication_pressure::ReplicationPressureTrigger<ReplicationGauge>;

culprit_knowledge_roster::engine_gauges! {
    #[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    #[ts(export)]
    #[serde(untagged)]
    #[derive(culprit_model::EngineOwners)]
    pub enum ReplicationGauge found in ProviderIncidentSource
}

#[cfg_attr(
    not(engine_answers = "members"),
    expect(unused_variables, reason = "Only selected engines consume these arguments.")
)]
impl ReplicationSource for CollectionDescription {
    type Dataset = SnapshotDataset;
    type Record = TelemetryRecord;
    type Gauge = ReplicationGauge;

    fn replication_header(&self) -> Option<ReplicationHeader<'_, SnapshotDataset>> {
        Some(ReplicationHeader {
            source: &self.source,
            target: &self.target,
            partition: &self.partition,
            snapshot: self.observation.snapshot()?,
        })
    }

    fn replication_trend_context(&self) -> Option<NativeReadContext> {
        if let Some((scope, snapshot)) = self.recorded_scope().zip(self.observation.snapshot()) {
            return ask!(members, scope, |own| own.member_read(self, snapshot), None);
        }
        match &self.observation {
            SourceObservation::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
                scope: None,
            } if snapshot.dataset == SnapshotDataset::Replication
                && crate::engines::replication::policy(&self.target.engine())
                    .and_then(|own| own.channel)
                    .is_some_and(|policy| policy.source == self.source.as_str())
                && self.target.database().is_some()
                && execution.target == self.target
                && execution.partition == self.partition
                && execution.has_qualified_local_owner()
                && execution.database_writable.is_some()
                && self.partition_is_consistent() =>
            {
                Some(*execution.clone())
            }
            _ => None,
        }
    }

    fn replication_samples(&self, record: &TelemetryRecord) -> Vec<ReplicationGaugeSample<ReplicationGauge>> {
        match record {
            TelemetryRecord::Replication(row)
                if row.fits_source(self)
                    && self
                        .observation
                        .snapshot()
                        .is_some_and(|header| header.accepts(TelemetryStream::ReplicationSamples, &row.source)) =>
            {
                channels::sample(self, row).into_iter().collect()
            }
            TelemetryRecord::Operational(row) => {
                let Some((scope, snapshot)) = self.recorded_scope().zip(self.observation.snapshot()) else {
                    return vec![];
                };
                ask!(
                    members,
                    scope,
                    |own| {
                        let gauges =
                            row.lend().map(|fact| own.member_gauges(self, snapshot, row.observed_sample(), fact));
                        gauges.into_iter().flatten().map(ReplicationGaugeSample::of_host).collect()
                    },
                    vec![]
                )
            }
            _ => vec![],
        }
    }
}

#[cfg_attr(
    not(engine_answers = "members"),
    expect(unused_variables, reason = "Only selected engines consume these arguments.")
)]
impl ReplicationMemberSource for CollectionDescription {
    type MemberReadings = CounterReadings;

    fn member_readings(&self, rows: &[DiagnosticOriginalRow<'_>]) -> Option<CounterReadings> {
        let (scope, snapshot) = self.recorded_scope().zip(self.observation.snapshot())?;
        ask!(
            members,
            scope,
            |own| {
                let rows = rows.iter().filter_map(|row| {
                    let read = row.record.operational()?;
                    Some(MemberRow { reference: row.reference, sample: read.observed_sample(), fact: read.lend()? })
                });
                let rows: Vec<_> = rows.collect();
                own.member_readings(self, snapshot, &rows).map(Into::into)
            },
            None
        )
    }
}
