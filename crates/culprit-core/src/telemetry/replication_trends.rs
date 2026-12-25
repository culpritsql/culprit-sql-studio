//! Compare native queue gauges at two ordered observations. No rate, continuous ownership or query cause is inferred.
use super::{
    CollectionDescription, Deserialize, Serialize, SnapshotCaptureHeader, SnapshotDataset, SourceObservation, TS,
    TelemetryRecord,
};
use crate::telemetry::ProviderIncidentSource;
use culprit_check_kit::incident_limit::IncidentLimit;
pub use culprit_mysql_knowledge::replication_trends::MysqlReplicationGauge;
use culprit_postgres_knowledge::incident_history::PostgresIncidentFamily;
pub use culprit_postgres_knowledge::replication::PostgresReplicationGauge;
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use culprit_protocol::replication_pressure::{
    ReplicationGaugeSample, ReplicationHeader, ReplicationMemberSource, ReplicationSource,
};
use culprit_protocol::{
    NativeReadContext, NativeRecordIdentity, TelemetryStream, replication_pressure::ReplicationMeasurement,
};
mod channels;
mod member_history;
pub(in crate::telemetry) use member_history::{ReplicationMemberReceipt, member_reading_in_capture};
pub type ReplicationPressureTrigger =
    culprit_protocol::replication_pressure::ReplicationPressureTrigger<ReplicationGauge>;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[ts(export)]
#[serde(untagged)]
#[derive(culprit_model::EngineOwners)]
pub enum ReplicationGauge {
    Postgres(PostgresReplicationGauge),
    Mysql(MysqlReplicationGauge),
}
macro_rules! ask_its_owner {
    ($gauge:expr, $native:ident => $answer:expr) => {
        match $gauge {
            ReplicationGauge::Postgres($native) => $answer,
            ReplicationGauge::Mysql($native) => $answer,
        }
    };
}

impl ReplicationGauge {
    /// How far behind is worth an incident, as its owner says it.
    pub(in crate::telemetry) fn incident_limit(self) -> IncidentLimit {
        ask_its_owner!(self, gauge => gauge.incident_limit())
    }
}
impl ReplicationMeasurement for ReplicationGauge {
    fn accepts_identity(self, identity: &NativeRecordIdentity) -> bool {
        ask_its_owner!(self, gauge => gauge.accepts_identity(identity))
    }
    fn accepts_empty_subject(self) -> bool {
        matches!(self, Self::Mysql(gauge) if gauge.accepts_empty_subject())
    }
    fn minimum_growth(self) -> u64 {
        ask_its_owner!(self, gauge => gauge.minimum_growth())
    }
    fn verification(self) -> culprit_model::i18n::Message {
        ask_its_owner!(self, gauge => gauge.verification())
    }
    fn responsible(self) -> Responsibility {
        ask_its_owner!(self, gauge => gauge.responsible())
    }
    fn change(self, subject: &str, before: u64, after: u64) -> culprit_model::i18n::Message {
        ask_its_owner!(self, gauge => gauge.change(subject, before, after))
    }
}
impl ReplicationGauge {
    pub fn typed_value(self, value: u64) -> culprit_model::i18n::MessageValue {
        ask_its_owner!(self, gauge => gauge.typed_value(value))
    }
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
                && <dyn crate::NativeReplication>::for_engine(&self.target.engine())
                    .channel()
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
                            gauge: ReplicationGauge::Mysql(sample.gauge),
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
    type LocalCounters = Box<culprit_mysql_knowledge::member_history::ReplicationMemberReading>;

    fn local_member_counters(
        &self,
        rows: &[culprit_protocol::DiagnosticOriginalRow<'_, TelemetryRecord>],
    ) -> Option<Self::LocalCounters> {
        member_reading_in_capture(self, rows).map(Box::new)
    }
}

impl ReplicationGauge {
    pub fn incident_source(self) -> ProviderIncidentSource {
        match self {
            Self::Postgres(_) => ProviderIncidentSource::Postgres(PostgresIncidentFamily::Slots),
            Self::Mysql(gauge) => ProviderIncidentSource::Mysql(gauge.incident_family()),
        }
    }
}
