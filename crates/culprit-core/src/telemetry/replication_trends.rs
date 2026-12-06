//! Compare native queue gauges at two ordered observations. No rate, continuous ownership or query cause is inferred.
use super::{
    CollectionDescription, Deserialize, NativeIdentity, NativeReadContext, Serialize, SnapshotCaptureHeader,
    SnapshotDataset, SourceObservation, TS, TelemetryRecord, TelemetryStream,
};
mod channels;
mod member_history;
pub use member_history::{
    ReplicationMemberCondition, ReplicationMemberCounters, ReplicationMemberIdentity, ReplicationMemberInterval,
    ReplicationMemberReading,
};
pub(in crate::telemetry) use member_history::{ReplicationMemberReceipt, member_reading_in_capture};
mod history;
mod mysql;
mod pressure;
mod readings;
pub use history::{REPLICATION_PRESSURE_CAPTURE_COUNT, ReplicationHistory, ReplicationHistoryBoundary};
pub use pressure::{ReplicationPressurePoint, ReplicationPressureTrigger};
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
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
pub enum ReplicationGauge {
    RetainedWal,
    SenderReplayBytes,
    ChannelLag,
    CertificationQueue,
    ApplierQueue,
    GaleraReceiveQueue,
    GaleraSendQueue,
}
impl ReplicationGauge {
    fn mysql_gauge(self) -> Option<mysql::Gauge> {
        Some(match self {
            Self::ChannelLag => mysql::Gauge::ChannelLag,
            Self::CertificationQueue => mysql::Gauge::CertificationQueue,
            Self::ApplierQueue => mysql::Gauge::ApplierQueue,
            Self::GaleraReceiveQueue => mysql::Gauge::GaleraReceiveQueue,
            Self::GaleraSendQueue => mysql::Gauge::GaleraSendQueue,
            Self::RetainedWal | Self::SenderReplayBytes => return None,
        })
    }

    pub fn observed_growth(self, earlier: u64, later: u64) -> bool {
        const SIGNIFICANT_BYTES: u64 = 64 * 1024 * 1024;
        let threshold = self.mysql_gauge().map_or(SIGNIFICANT_BYTES, mysql::Gauge::minimum_growth);
        later.checked_sub(earlier).is_some_and(|growth| growth >= threshold)
    }

    pub fn verification(self) -> crate::i18n::Message {
        match self {
            Self::RetainedWal => crate::message!("incident.trend.slot.verify"),
            Self::SenderReplayBytes => crate::message!("incident.trend.sender.verify"),
            Self::ChannelLag => mysql::Gauge::ChannelLag.verification(),
            Self::CertificationQueue => mysql::Gauge::CertificationQueue.verification(),
            Self::ApplierQueue => mysql::Gauge::ApplierQueue.verification(),
            Self::GaleraReceiveQueue => mysql::Gauge::GaleraReceiveQueue.verification(),
            Self::GaleraSendQueue => mysql::Gauge::GaleraSendQueue.verification(),
        }
    }

    pub fn change(self, subject: &str, before: u64, after: u64) -> crate::i18n::Message {
        match self {
            Self::RetainedWal => crate::message!(
                "incident.trend.slot",
                name = subject,
                before = self.format_value(before),
                after = self.format_value(after)
            ),
            Self::SenderReplayBytes => crate::message!(
                "incident.trend.sender",
                name = subject,
                before = self.format_value(before),
                after = self.format_value(after)
            ),
            Self::ChannelLag => mysql::Gauge::ChannelLag.change(subject, before, after),
            Self::CertificationQueue => mysql::Gauge::CertificationQueue.change(subject, before, after),
            Self::ApplierQueue => mysql::Gauge::ApplierQueue.change(subject, before, after),
            Self::GaleraReceiveQueue => mysql::Gauge::GaleraReceiveQueue.change(subject, before, after),
            Self::GaleraSendQueue => mysql::Gauge::GaleraSendQueue.change(subject, before, after),
        }
    }

    pub fn format_value(self, value: u64) -> String {
        match self.mysql_gauge() {
            Some(gauge) => gauge.format_value(value),
            None => crate::format::bytes(value as f64),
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
    pub(super) fn new(gauge: ReplicationGauge, binding: &NativeIdentity, subject: &str, value: u64) -> Self {
        Self { gauge, binding: binding.clone(), subject: subject.to_owned(), value }
    }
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
