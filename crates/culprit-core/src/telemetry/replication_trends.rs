//! Compare native queue gauges at two ordered observations. No rate, continuous ownership or query cause is inferred.
use super::{
    CollectionDescription, Deserialize, Serialize, SnapshotCaptureHeader, SnapshotDataset, SourceObservation, TS,
    TelemetryRecord,
};
use culprit_model::identity::NativeIdentity;
pub use culprit_mysql_knowledge::replication_trends::MysqlReplicationGauge;
pub use culprit_postgres_knowledge::replication::PostgresReplicationGauge;
use culprit_protocol::{
    NativeReadContext, NativeRecordIdentity, TelemetryStream, replication_pressure::ReplicationMeasurement,
};
mod channels;
mod member_history;
pub(in crate::telemetry) use member_history::{ReplicationMemberReceipt, member_reading_in_capture};
mod history;
mod pressure;
mod readings;
pub use culprit_protocol::replication_pressure::ReplicationPressurePoint;
pub use history::{REPLICATION_PRESSURE_CAPTURE_COUNT, ReplicationHistory, ReplicationHistoryBoundary};
pub type ReplicationPressureTrigger =
    culprit_protocol::replication_pressure::ReplicationPressureTrigger<ReplicationGauge>;
pub use readings::{
    ReplicationGaugeKey, ReplicationGaugeReading, ReplicationPressureConfirmation, ReplicationReadings,
    replication_scope_complete,
};

pub fn replication_trend_context(source: &CollectionDescription) -> Option<NativeReadContext> {
    if let Some(original) = source.replication_original() {
        return Some(original.context);
    }
    match &source.observation {
        SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
            scope: None,
        } if snapshot.dataset == SnapshotDataset::Replication
            && crate::engines::native_spec_for_id(&source.target.engine())
                .replication_channel()
                .is_some_and(|policy| policy.source == source.source.as_str())
            && source.target.database().is_some()
            && execution.target == source.target
            && execution.partition == source.partition
            && execution.has_qualified_local_owner()
            && execution.database_writable.is_some()
            && source.partition_is_consistent() =>
        {
            Some(*execution.clone())
        }
        _ => None,
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[ts(export)]
#[serde(untagged)]
#[derive(culprit_model::EngineOwners)]
pub enum ReplicationGauge {
    Postgres(PostgresReplicationGauge),
    Mysql(MysqlReplicationGauge),
}
impl ReplicationMeasurement for ReplicationGauge {
    fn accepts_identity(self, identity: &NativeRecordIdentity) -> bool {
        match self {
            Self::Postgres(gauge) => gauge.accepts_identity(identity),
            Self::Mysql(gauge) => gauge.accepts_identity(identity),
        }
    }
    fn accepts_empty_subject(self) -> bool {
        matches!(self, Self::Mysql(gauge) if gauge.accepts_empty_subject())
    }
    fn minimum_growth(self) -> u64 {
        match self {
            Self::Postgres(gauge) => gauge.minimum_growth(),
            Self::Mysql(gauge) => gauge.minimum_growth(),
        }
    }
}

impl ReplicationGauge {
    pub fn verification(self) -> culprit_model::i18n::Message {
        match self {
            Self::Postgres(gauge) => gauge.verification(),
            Self::Mysql(gauge) => gauge.verification(),
        }
    }
    pub fn change(self, subject: &str, before: u64, after: u64) -> culprit_model::i18n::Message {
        match self {
            Self::Postgres(gauge) => gauge.change(subject, before, after),
            Self::Mysql(gauge) => gauge.change(subject, before, after),
        }
    }
    pub fn typed_value(self, value: u64) -> culprit_model::i18n::MessageValue {
        match self {
            Self::Postgres(gauge) => gauge.typed_value(value),
            Self::Mysql(gauge) => gauge.typed_value(value),
        }
    }
}

impl From<culprit_mysql_knowledge::replication_trends::GaugeSample> for ReplicationGaugeSample {
    fn from(sample: culprit_mysql_knowledge::replication_trends::GaugeSample) -> Self {
        Self {
            binding: sample.binding,
            gauge: ReplicationGauge::Mysql(sample.gauge),
            subject: sample.subject,
            value: sample.value,
        }
    }
}

/// The binding contains any source-specific qualifiers required to compare the named subject.
pub struct ReplicationGaugeSample {
    pub binding: NativeIdentity,
    pub gauge: ReplicationGauge,
    pub subject: String,
    pub value: u64,
}
impl ReplicationGaugeSample {
    pub fn from_record(source: &CollectionDescription, record: &TelemetryRecord) -> Vec<Self> {
        match record {
            TelemetryRecord::Replication(row)
                if row.fits_source(source)
                    && source
                        .observation
                        .snapshot()
                        .is_some_and(|header| header.accepts(TelemetryStream::ReplicationSamples, &row.source)) =>
            {
                channels::sample(source, row).into_iter().collect()
            }
            TelemetryRecord::Operational(row) => source
                .replication_original()
                .and_then(|original| original.recorded_member(row))
                .map_or_else(Vec::new, |member| member.gauges().into_iter().map(Self::from).collect()),
            _ => vec![],
        }
    }
}
