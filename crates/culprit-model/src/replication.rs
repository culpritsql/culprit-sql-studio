//! A sender or consumer sampled with its original counters and backend generation.
use crate::{
    MeasurementScope, NativeActivityIdentity, Result, error_detail::CollectionStop, i18n::ReportText,
    ids::valid_evidence_key as valid_key, native_counters::NativeCounterSet,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct NativeReplicationSample {
    pub key: String,
    pub measurements: NativeCounterSet,
    /// A native sender/consumer link observed with its backend generation. Not the application query causing lag.
    pub session: Option<NativeActivityIdentity>,
    pub unresolved_session_id: Option<String>,
    pub slot_name: Option<String>,
}
impl NativeReplicationSample {
    pub fn new(measurements: NativeCounterSet) -> Result<Self> {
        if !measurements.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(Self { key: measurements.key()?, measurements, session: None, unresolved_session_id: None, slot_name: None })
    }
    pub fn is_valid(&self) -> bool {
        self.measurements.is_valid()
            && self.measurements.key().is_ok_and(|key| key == self.key)
            && self.session.as_ref().is_none_or(NativeActivityIdentity::is_valid)
            && self.unresolved_session_id.as_deref().is_none_or(valid_key)
            && (self.session.is_none() || self.unresolved_session_id.is_none())
            && self.slot_name.as_deref().is_none_or(valid_key)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum ReplicationCondition {
    MovementSuspended,
    NotSynchronizing,
    Disconnected,
    ReceiverStopped,
    ApplyingStopped,
    ThreadsStopped,
    Connecting,
    SlotInvalid,
    WalUnreserved,
    ReplayPaused,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ReplicationField {
    pub key: String,
    pub label: String,
    /// Already formatted for the reader; the original exact native value remains in its referenced point.
    pub value: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ReplicationFieldGroup {
    pub title: String,
    pub fields: Vec<ReplicationField>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ReplicationReference {
    pub source: String,
    pub observation_key: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ReplicationEntry {
    pub reference: ReplicationReference,
    pub scope: MeasurementScope,
    pub conditions: Vec<ReplicationCondition>,
    #[ts(as = "String")]
    pub title: ReportText,
    pub explanation: ReportText,
    pub fields: Vec<ReplicationField>,
    pub groups: Vec<ReplicationFieldGroup>,
    pub session: Option<crate::NativeActivityIdentity>,
    pub unresolved_session_id: Option<String>,
    pub investigation: String,
    pub verify: String,
}
