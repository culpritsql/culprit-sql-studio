//! An observed change in retained or unreplayed WAL is a byte gauge, not a rate.
use crate::incident_history::PostgresIncidentFamily;
use culprit_check_kit::{
    incident_limit::IncidentLimit,
    replication::{ChannelMeasurement, OwnGauge},
};
use culprit_model::i18n::{Message, MessageValue};
use culprit_protocol::{
    NativeRecordIdentity, derived_diagnosis::responsibility::Responsibility,
    replication_pressure::ReplicationMeasurement,
};

#[derive(
    serde::Serialize,
    serde::Deserialize,
    ts_rs::TS,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Debug,
    culprit_model::EngineOwners,
)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PostgresReplicationGauge {
    RetainedWal,
    SenderReplayBytes,
}

impl ReplicationMeasurement for PostgresReplicationGauge {
    fn accepts_identity(self, identity: &NativeRecordIdentity) -> bool {
        let NativeRecordIdentity::Replication { source, .. } = identity else { return false };
        match self {
            Self::RetainedWal => source == super::slot_source(),
            Self::SenderReplayBytes => source == super::PRIMARY,
        }
    }

    fn accepts_empty_subject(self) -> bool {
        false
    }

    fn minimum_growth(self) -> u64 {
        const SIGNIFICANT_BYTES: u64 = 64 * 1024 * 1024;
        SIGNIFICANT_BYTES
    }

    fn change(self, subject: &str, before: u64, after: u64) -> Message {
        let before = self.typed_value(before);
        let after = self.typed_value(after);
        match self {
            Self::RetainedWal => {
                culprit_model::message!("incident.trend.slot", name = subject, before = before, after = after)
            }
            Self::SenderReplayBytes => {
                culprit_model::message!("incident.trend.sender", name = subject, before = before, after = after)
            }
        }
    }

    fn verification(self) -> Message {
        match self {
            Self::RetainedWal => culprit_model::message!("incident.trend.slot.verify"),
            Self::SenderReplayBytes => culprit_model::message!("incident.trend.sender.verify"),
        }
    }

    /// Who or what can hold up the replica, and what shows that.
    fn responsible(self) -> Responsibility {
        match self {
            Self::RetainedWal => crate::who::SLOT_BEHIND,
            Self::SenderReplayBytes => culprit_check_kit::who::REPLICA,
        }
    }
}

impl OwnGauge for PostgresReplicationGauge {
    type Family = PostgresIncidentFamily;

    fn incident_family(self) -> PostgresIncidentFamily {
        PostgresIncidentFamily::Slots
    }

    /// It also has to grow, but every bulk load lets a replica fall behind for a moment.
    fn incident_limit(self) -> IncidentLimit {
        match self {
            Self::RetainedWal | Self::SenderReplayBytes => IncidentLimit::REPLICA_BEHIND,
        }
    }

    fn typed_value(self, value: u64) -> MessageValue {
        MessageValue::Bytes(value as f64)
    }

    fn of_channel(measurement: &ChannelMeasurement) -> Option<(Self, u64)> {
        match *measurement {
            ChannelMeasurement::RetainedWalBytes(bytes) => Some((Self::RetainedWal, bytes)),
            ChannelMeasurement::SenderReplayBytes(bytes) => Some((Self::SenderReplayBytes, bytes)),
            ChannelMeasurement::LagSeconds(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn growing_wal_counts_the_increase_in_bytes_from_a_nonzero_baseline() {
        let before = 1_u64 << 30;
        let threshold = before + 64 * 1024 * 1024;
        for gauge in [PostgresReplicationGauge::RetainedWal, PostgresReplicationGauge::SenderReplayBytes] {
            assert!(!gauge.observed_growth(before, threshold - 1));
            assert!(gauge.observed_growth(before, threshold));
            assert!(!gauge.observed_growth(threshold, before));
        }
    }

    /// A row that nobody claims would never show that its replica falls behind.
    #[test]
    fn both_numbers_of_a_channel_are_known_to_this_engine() {
        let of = |measurement| PostgresReplicationGauge::of_channel(&measurement);
        assert_eq!(of(ChannelMeasurement::RetainedWalBytes(5)), Some((PostgresReplicationGauge::RetainedWal, 5)));
        assert_eq!(
            of(ChannelMeasurement::SenderReplayBytes(7)),
            Some((PostgresReplicationGauge::SenderReplayBytes, 7))
        );
        assert_eq!(of(ChannelMeasurement::LagSeconds(9)), None);
    }
}
