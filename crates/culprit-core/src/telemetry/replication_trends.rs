//! Compare native queue gauges at two ordered observations. No rate, continuous ownership or query cause is inferred.
use super::*;
mod channels;
mod member_history;
pub use member_history::*;
mod history;
mod membership;
mod pressure;
mod readings;
pub use history::{REPLICATION_PRESSURE_CAPTURE_COUNT, ReplicationHistory, ReplicationHistoryBoundary};
pub use pressure::*;
pub use readings::*;

pub const MAX_REPLICATION_COMPARISON_MINUTES: i64 = 60;

pub fn replication_trend_context(source: &CollectionDescription) -> Option<NativeReadContext> {
    match &source.observation {
        SourceObservation::EngineSnapshot {
            scope: crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GroupReplicationScope { .. }),
            ..
        } => group_replication_context(source).ok(),
        SourceObservation::EngineSnapshot {
            scope: crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GaleraScope { .. }),
            ..
        } => galera_context(source).ok(),
        SourceObservation::SnapshotAcquisition { snapshot, execution, .. }
            if snapshot.dataset == SnapshotDataset::Replication
                && matches!(
                    (source.target.engine(), source.source.as_str()),
                    (crate::Engine::Postgres, "postgres-replication")
                        | (crate::Engine::Mysql, "mysql-replication-channels")
                )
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
    fn minimum_growth(self) -> u64 {
        const SIGNIFICANT_BYTES: u64 = 64 * 1024 * 1024;
        const LAG_SECONDS: u64 = 30;
        const QUEUED_TRANSACTIONS: u64 = 100;
        match self {
            Self::RetainedWal | Self::SenderReplayBytes => SIGNIFICANT_BYTES,
            Self::ChannelLag => LAG_SECONDS,
            _ => QUEUED_TRANSACTIONS,
        }
    }
    pub fn observed_growth(self, earlier: u64, later: u64) -> bool {
        later.checked_sub(earlier).is_some_and(|growth| growth >= self.minimum_growth())
    }
    pub fn verification(self) -> crate::i18n::Message {
        match self {
            Self::RetainedWal => crate::message!("incident.trend.slot.verify"),
            Self::SenderReplayBytes => crate::message!("incident.trend.sender.verify"),
            Self::ChannelLag => crate::message!("incident.trend.channel.verify"),
            Self::CertificationQueue | Self::ApplierQueue => crate::message!("incident.trend.group.verify"),
            Self::GaleraReceiveQueue | Self::GaleraSendQueue => crate::message!("incident.trend.galera.verify"),
        }
    }
    pub fn change(self, subject: &str, before: u64, after: u64) -> crate::i18n::Message {
        let before = self.format_value(before);
        let after = self.format_value(after);
        match self {
            Self::RetainedWal => crate::message!("incident.trend.slot", name = subject, before = before, after = after),
            Self::SenderReplayBytes => {
                crate::message!("incident.trend.sender", name = subject, before = before, after = after)
            }
            Self::ChannelLag => {
                crate::message!("incident.trend.channel", name = subject, before = before, after = after)
            }
            Self::CertificationQueue => {
                crate::message!("incident.trend.certification", name = subject, before = before, after = after)
            }
            Self::ApplierQueue => {
                crate::message!("incident.trend.applier", name = subject, before = before, after = after)
            }
            Self::GaleraReceiveQueue => {
                crate::message!("incident.trend.galera_receive", name = subject, before = before, after = after)
            }
            Self::GaleraSendQueue => {
                crate::message!("incident.trend.galera_send", name = subject, before = before, after = after)
            }
        }
    }

    pub fn format_value(self, value: u64) -> String {
        match self {
            Self::RetainedWal | Self::SenderReplayBytes => crate::format::bytes(value as f64),
            Self::ChannelLag => crate::format::duration(value as f64 * 1000.),
            _ => crate::format::digits(value.to_string()),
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
    fn new(gauge: ReplicationGauge, binding: &NativeIdentity, subject: &str, value: u64) -> Self {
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
            TelemetryRecord::Operational(row) => membership::samples(source, row),
            _ => vec![],
        }
    }
}
