//! An observed change in retained or unreplayed WAL is a byte gauge, not a rate.
use culprit_check_kit::incident_limit::IncidentLimit;
use culprit_model::i18n::{Message, MessageValue};
use culprit_protocol::{NativeRecordIdentity, derived_diagnosis::responsibility::Responsibility};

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

impl PostgresReplicationGauge {
    /// It also has to grow, but every bulk load lets a replica fall behind for a moment.
    pub fn incident_limit(self) -> IncidentLimit {
        match self {
            Self::RetainedWal | Self::SenderReplayBytes => IncidentLimit::REPLICA_BEHIND,
        }
    }

    pub fn minimum_growth(self) -> u64 {
        const SIGNIFICANT_BYTES: u64 = 64 * 1024 * 1024;
        SIGNIFICANT_BYTES
    }

    pub fn accepts_identity(self, identity: &NativeRecordIdentity) -> bool {
        let NativeRecordIdentity::Replication { source, .. } = identity else { return false };
        match self {
            Self::RetainedWal => source == super::slot_source(),
            Self::SenderReplayBytes => source == super::PRIMARY,
        }
    }

    pub fn verification(self) -> Message {
        match self {
            Self::RetainedWal => culprit_model::message!("incident.trend.slot.verify"),
            Self::SenderReplayBytes => culprit_model::message!("incident.trend.sender.verify"),
        }
    }

    /// Who or what can hold up the replica, and what shows that.
    pub fn responsible(self) -> Responsibility {
        match self {
            Self::RetainedWal => crate::who::LOST_SLOT,
            Self::SenderReplayBytes => culprit_check_kit::who::REPLICA,
        }
    }

    pub fn typed_value(self, value: u64) -> MessageValue {
        MessageValue::Bytes(value as f64)
    }

    pub fn change(self, subject: &str, before: u64, after: u64) -> Message {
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
}
