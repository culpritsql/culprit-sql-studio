//! Compare native queue gauges at two ordered observations. No rate, continuous ownership or query cause is inferred.
use super::{
    CollectionDescription, Deserialize, Serialize, SnapshotCaptureHeader, SnapshotDataset, SourceObservation, TS,
    TelemetryRecord,
};
use crate::telemetry::{ProviderIncidentSource, counter_history::CounterReadings};
use culprit_protocol::replication_pressure::{
    ReplicationGaugeSample, ReplicationHeader, ReplicationMemberSource, ReplicationSource,
};
use culprit_protocol::{NativeReadContext, TelemetryStream};
mod channels;
mod member_history;
pub(in crate::telemetry) use member_history::member_readings;
pub type ReplicationPressureTrigger =
    culprit_protocol::replication_pressure::ReplicationPressureTrigger<ReplicationGauge>;

culprit_knowledge_roster::engine_gauges! {
    #[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    #[ts(export)]
    #[serde(untagged)]
    #[derive(culprit_model::EngineOwners)]
    pub enum ReplicationGauge found in ProviderIncidentSource
}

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
        if let Some(original) = self.replication_original() {
            return Some(original.context);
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
            TelemetryRecord::Operational(row) => self
                .replication_original()
                .and_then(|original| original.recorded_member(row))
                .map_or_else(Vec::new, |member| {
                    member
                        .gauges()
                        .into_iter()
                        .map(|sample| ReplicationGaugeSample {
                            binding: sample.binding,
                            gauge: sample.gauge.into(),
                            subject: sample.subject,
                            value: sample.value,
                        })
                        .collect()
                }),
            _ => vec![],
        }
    }
}

impl ReplicationMemberSource for CollectionDescription {
    type LocalCounters = CounterReadings;

    fn local_member_counters(
        &self,
        rows: &[culprit_protocol::DiagnosticOriginalRow<'_, TelemetryRecord>],
    ) -> Option<Self::LocalCounters> {
        member_readings(self, rows)
    }
}
