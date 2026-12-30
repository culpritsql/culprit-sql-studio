use std::collections::BTreeSet;

use super::{AgentPoint, CONTEXT, HISTORY, JOBS, MssqlAgentJobsMetadata, MssqlAgentObject, STEPS};
use crate::reads::{ReadRow, Shared, Texts};
use culprit_model::{MeasurementScope, Result, UtcInstant, plan::digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::authority::{native_datetime, native_guid};
use culprit_protocol::{CollectionStop, NativeRecordIdentity};

pub const MAX_LABEL_BYTES: usize = 1024;
pub const MAX_SERVICES: usize = 3;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlAgentJobActivity {
    /// An msdb Agent startup-session ID. It is never a SQL session ID/SPID.
    pub agent_session_id: String,
    pub requested_without_offset: Option<String>,
    pub request_source: Option<String>,
    pub queued_without_offset: Option<String>,
    pub started_without_offset: Option<String>,
    pub stopped_without_offset: Option<String>,
    pub last_executed_step_id: Option<String>,
    pub last_executed_step_without_offset: Option<String>,
    pub next_scheduled_without_offset: Option<String>,
}
impl MssqlAgentJobActivity {
    fn is_valid(&self) -> bool {
        positive_i32(&self.agent_session_id)
            && self.request_source.as_ref().is_none_or(|value| native_text(value, 512))
            && self.last_executed_step_id.as_ref().is_none_or(|value| nonnegative_i32(value))
            && [
                &self.requested_without_offset,
                &self.queued_without_offset,
                &self.started_without_offset,
                &self.stopped_without_offset,
                &self.last_executed_step_without_offset,
                &self.next_scheduled_without_offset,
            ]
            .into_iter()
            .all(|value| value.as_ref().is_none_or(|value| native_local_time(value)))
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlAgentJob {
    pub observed_at: UtcInstant,
    pub job_id: String,
    pub name: String,
    pub enabled: bool,
    pub start_step_id: String,
    pub version_number: String,
    pub created_without_offset: Option<String>,
    pub modified_without_offset: Option<String>,
    pub activity: Option<MssqlAgentJobActivity>,
}
impl MssqlAgentJob {
    pub fn key(&self) -> Result<String> {
        self.is_valid()
            .then(|| digest(self.job_id.as_bytes()))
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn is_valid(&self) -> bool {
        agent_guid(&self.job_id)
            && native_label(&self.name, MAX_LABEL_BYTES)
            && nonnegative_i32(&self.start_step_id)
            && nonnegative_i32(&self.version_number)
            && [&self.created_without_offset, &self.modified_without_offset]
                .into_iter()
                .all(|value| value.as_ref().is_none_or(|value| native_local_time(value)))
            && self.activity.as_ref().is_none_or(MssqlAgentJobActivity::is_valid)
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlAgentStep {
    pub observed_at: UtcInstant,
    pub job_id: String,
    pub step_id: String,
    pub name: String,
    pub subsystem: String,
    /// Native stored field. Only TSQL gives it starting-database meaning; it never restricts command access.
    pub database_name: Option<String>,
}
impl MssqlAgentStep {
    pub fn key(&self) -> Result<String> {
        self.is_valid()
            .then(|| digest(format!("{}:{}", self.job_id, self.step_id).as_bytes()))
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn is_valid(&self) -> bool {
        agent_guid(&self.job_id)
            && positive_i32(&self.step_id)
            && native_label(&self.name, MAX_LABEL_BYTES)
            && native_label(&self.subsystem, 160)
            && self.database_name.as_ref().is_none_or(|value| native_text(value, MAX_LABEL_BYTES))
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlAgentHistory {
    pub observed_at: UtcInstant,
    pub job_id: String,
    pub instance_id: String,
    /// The record that the Agent wrote before this one for the same job, if it's among those that the read looked through.
    pub record_before: Option<String>,
    /// Zero is the native job-summary row. Positive values name the recorded step, not its current definition.
    pub step_id: String,
    pub stored_step_name: Option<String>,
    pub run_status: i32,
    /// Native integer date/time/duration encodings. Zero is preserved without interpreting it as missing or success.
    pub run_date: String,
    pub run_time: String,
    pub run_duration: String,
    pub sql_message_id: String,
    pub sql_severity: String,
    pub retries_attempted: String,
    pub reported_server: Option<String>,
}
impl MssqlAgentHistory {
    pub fn valid_run(job: &str, instance: &str) -> bool {
        agent_guid(job) && positive_i32(instance)
    }

    pub(crate) fn instance_key(instance: &str) -> String {
        digest(instance.as_bytes())
    }

    /// Whether a record of the history has this identity. Which run it was says the record itself.
    pub fn is_a_record(identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(HISTORY)
    }

    /// Whether it is the record of this run. The number of the run is what names a record.
    pub fn is_the_record_of(instance: &str, identity: &NativeRecordIdentity) -> bool {
        matches!(identity, NativeRecordIdentity::Operational { key, .. } if *key == Self::instance_key(instance))
            && Self::is_a_record(identity)
    }

    pub fn key(&self) -> Result<String> {
        self.is_valid()
            .then(|| Self::instance_key(&self.instance_id))
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn is_valid(&self) -> bool {
        Self::valid_run(&self.job_id, &self.instance_id)
            && self.record_before.as_ref().is_none_or(|before| {
                positive_i32(before) && before.parse::<i32>().ok() < self.instance_id.parse::<i32>().ok()
            })
            && nonnegative_i32(&self.step_id)
            && self.stored_step_name.as_ref().is_none_or(|value| native_text(value, MAX_LABEL_BYTES))
            && [self.run_date.as_str(), &self.run_time, &self.run_duration, &self.retries_attempted]
                .into_iter()
                .all(nonnegative_i32)
            && signed_i32(&self.sql_message_id)
            && signed_i32(&self.sql_severity)
            && self
                .run_time
                .parse::<u32>()
                .is_ok_and(|value| value / 10000 <= 23 && value / 100 % 100 <= 59 && value % 100 <= 59)
            && self.run_duration.parse::<u32>().is_ok_and(|value| value / 100 % 100 <= 59 && value % 100 <= 59)
            && self.reported_server.as_ref().is_none_or(|value| native_text(value, MAX_LABEL_BYTES))
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MssqlAgentContextBound {
    Before,
    After,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlAgentSession {
    pub session_id: String,
    pub started_without_offset: Option<String>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlAgentService {
    pub name: String,
    pub status: Option<i32>,
    pub started_with_offset: Option<String>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlAgentContext {
    pub observed_at: UtcInstant,
    pub bound: MssqlAgentContextBound,
    pub session: Option<MssqlAgentSession>,
    pub services: Vec<MssqlAgentService>,
    pub services_limited: bool,
}
impl MssqlAgentContext {
    pub fn key(&self) -> Result<String> {
        self.is_valid()
            .then(|| {
                digest(match self.bound {
                    MssqlAgentContextBound::Before => b"before",
                    MssqlAgentContextBound::After => b"after",
                })
            })
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn is_valid(&self) -> bool {
        let mut names = BTreeSet::new();
        self.services.len() <= MAX_SERVICES
            && self.services_limited == (self.services.len() == MAX_SERVICES)
            && self.session.as_ref().is_none_or(|session| {
                positive_i32(&session.session_id)
                    && session.started_without_offset.as_ref().is_none_or(|value| native_local_time(value))
            })
            && self.services.iter().all(|service| {
                native_label(&service.name, MAX_LABEL_BYTES)
                    && names.insert(&service.name)
                    && service
                        .started_with_offset
                        .as_ref()
                        .is_none_or(|value| value.len() <= 48 && UtcInstant::parse(value).is_ok())
            })
    }
}

fn native_label(value: &str, bytes: usize) -> bool {
    !value.is_empty() && native_text(value, bytes)
}

fn native_text(value: &str, bytes: usize) -> bool {
    value.len() <= bytes && !value.contains('\0')
}

fn nonnegative_i32(value: &str) -> bool {
    value.parse::<i32>().is_ok_and(|number| number >= 0 && number.to_string() == value)
}

fn signed_i32(value: &str) -> bool {
    value.parse::<i32>().is_ok_and(|number| number.to_string() == value)
}

fn positive_i32(value: &str) -> bool {
    nonnegative_i32(value) && value != "0"
}

fn native_local_time(value: &str) -> bool {
    native_datetime(value, "0001", 7)
}

macro_rules! rows_of_the_server {
    ($($row:ty),*) => {
        $(impl ReadRow for $row {
            const TEXTS: Texts<Self> = Texts::None;
            const SHARED: Shared = Shared::Never;
            const SCOPE: MeasurementScope = MeasurementScope::Server;
            fn key(&self) -> Result<String> {
                self.key()
            }
            fn is_valid(&self) -> bool {
                self.is_valid()
            }
        })*
    };
}
rows_of_the_server!(MssqlAgentJob, MssqlAgentStep, MssqlAgentHistory, MssqlAgentContext);

impl AgentPoint for MssqlAgentJob {
    fn source(&self) -> &'static str {
        JOBS
    }
    fn observed_at(&self) -> &UtcInstant {
        &self.observed_at
    }
    fn supported_by(&self, metadata: &MssqlAgentJobsMetadata) -> bool {
        self.is_valid()
            && (metadata.available(MssqlAgentObject::Jobs)
                && (self.activity.is_none()
                    || metadata.available(MssqlAgentObject::Activity)
                        && metadata.available(MssqlAgentObject::Sessions)))
    }
}

impl AgentPoint for MssqlAgentStep {
    fn source(&self) -> &'static str {
        STEPS
    }
    fn observed_at(&self) -> &UtcInstant {
        &self.observed_at
    }
    fn supported_by(&self, metadata: &MssqlAgentJobsMetadata) -> bool {
        self.is_valid() && metadata.available(MssqlAgentObject::Steps)
    }
}

impl AgentPoint for MssqlAgentHistory {
    fn source(&self) -> &'static str {
        HISTORY
    }
    fn observed_at(&self) -> &UtcInstant {
        &self.observed_at
    }
    fn supported_by(&self, metadata: &MssqlAgentJobsMetadata) -> bool {
        self.is_valid() && metadata.available(MssqlAgentObject::History)
    }
}

impl AgentPoint for MssqlAgentContext {
    fn source(&self) -> &'static str {
        CONTEXT
    }
    fn observed_at(&self) -> &UtcInstant {
        &self.observed_at
    }
    fn supported_by(&self, metadata: &MssqlAgentJobsMetadata) -> bool {
        self.is_valid()
            && ((self.session.is_none() || metadata.available(MssqlAgentObject::Sessions))
                && (self.services.is_empty() || metadata.available(MssqlAgentObject::Services)))
    }
}

fn agent_guid(value: &str) -> bool {
    native_guid(value) && !value.bytes().any(|byte| byte.is_ascii_uppercase())
}
