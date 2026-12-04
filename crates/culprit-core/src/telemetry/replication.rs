//! Native replication observations retain direction, identity and unknown values before any UI projection.
use super::*;

mod mssql;
pub(in crate::telemetry) use mssql::mssql_fact_fits_snapshot_read;
pub use mssql::{
    AvailabilityGroupContext, AvailabilityReplicaContext, AvailabilityReplicaSample, GeoReplicationSample,
};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum ReplicationFact {
    Native(Box<NativeReplicationSample>),
    EngineId(crate::facts::EngineFact),
}
impl ReplicationFact {
    pub fn key(&self) -> String {
        match self {
            Self::Native(row) => row.key.clone(),
            Self::EngineId(fact) => mssql::engine_replication_key(fact),
        }
    }
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Native(row) => row.is_valid(),
            Self::EngineId(fact) => mssql::engine_replication_is_valid(fact),
        }
    }
}

pub(in crate::telemetry) fn native_name(value: &str) -> bool {
    value.len() <= 2048 && !value.chars().any(char::is_control)
}
pub(in crate::telemetry) fn log_position(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 25
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
}
pub(in crate::telemetry) fn local_time(value: &str) -> bool {
    use chrono::{Datelike, Timelike};
    value.len() <= 27
        && chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f")
            .is_ok_and(|at| (1753..=9999).contains(&at.year()) && at.nanosecond().is_multiple_of(100))
}
pub(in crate::telemetry) fn native_guid(id: &str) -> bool {
    id.len() == 36
        && id
            .bytes()
            .enumerate()
            .all(|(index, byte)| if [8, 13, 18, 23].contains(&index) { byte == b'-' } else { byte.is_ascii_hexdigit() })
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ReplicationObservation {
    pub source: String,
    pub fact: ReplicationFact,
}
impl ReplicationObservation {
    pub fn is_valid(&self) -> bool {
        valid_key(&self.source)
            && self.fact.is_valid()
            && mssql::observation_source_matches_fact(&self.source, &self.fact)
    }
    pub fn fits_source(&self, source: &CollectionDescription) -> bool {
        self.is_valid() && mssql::fact_fits_source(&self.fact, source)
    }
}
