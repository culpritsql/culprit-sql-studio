//! A job record retains its typed native identity and the clock of the acquisition that supplied it.
use super::{
    JobAcquisitionReference, JobExecutionAssessment, JobExecutionKind, JobExecutionPlacement, valid_job_label as label,
};
use crate::{JobExecutionLabel, JobExecutionStatus, error_detail::CollectionStop, events::ChangeEvent, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The native identity decides which clock may appear on the shared timeline.
pub enum JobTimeline<'a> {
    RecordedStart(&'a str),
    ObservedActive,
    Unplaced,
}

/// Scheduler-owned interpretation of a validated native record.
pub struct JobSubject<'a> {
    pub id: std::borrow::Cow<'a, str>,
    pub kind: JobExecutionKind,
    pub timeline: JobTimeline<'a>,
}

pub trait NativeJobIdentity: Serialize {
    fn subject(&self) -> Option<JobSubject<'_>>;
}

impl NativeJobIdentity for () {
    fn subject(&self) -> Option<JobSubject<'_>> {
        None
    }
}

/// The clock of a scheduler that doesn't record its runs in UTC.
pub trait OwnRunTime {
    /// Between which two times Culprit itself saw the run active. A local start time alone is no such window.
    fn active_window(&self) -> Option<(&str, &str)>;
}

/// The clock of a scheduler that records in UTC when a run started and, once it's over, when it ended.
pub struct UtcRun {
    pub started_at: String,
    pub reported_until: Option<String>,
}

/// An engine supplies the verdict and clock while the host owns acquisition coordinates.
pub struct NativeExecution<Identity, Time, Diagnostics> {
    pub identity: Identity,
    pub time: Time,
    /// What the server itself said when the run ended. `None` if this record doesn't have it.
    pub diagnostics: Option<Diagnostics>,
    pub status: JobExecutionStatus,
    pub label: Option<JobExecutionLabel>,
    pub placement: super::JobExecutionPlacement,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct JobExecutionReference<Identity> {
    pub acquisition: JobAcquisitionReference,
    pub source: String,
    pub observation_key: String,
    pub native: Identity,
}
impl<Identity: NativeJobIdentity> JobExecutionReference<Identity> {
    /// Deterministic recorded reference, never a globally unique execution or current authority.
    /// Positional/error records without a native run identity are kept off the UTC timeline.
    pub fn key(&self) -> crate::error::Result<String> {
        self.verified().map(|(key, _)| key)
    }

    pub fn verified(&self) -> crate::error::Result<(String, JobSubject<'_>)> {
        if !self.acquisition.is_valid() || !label(&self.source) || !valid_digest(&self.observation_key) {
            return Err(CollectionStop::InvalidPage.error());
        }
        let subject = self.native.subject().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        crate::Digest::json(&(
            "job-execution-reference-v1",
            &self.acquisition.target_id,
            &self.acquisition.member_id,
            &self.acquisition.process_generation,
            &self.acquisition.namespace,
            &self.source,
            &self.native,
        ))
        .map(|digest| (digest.into_string(), subject))
        .map_err(|_| CollectionStop::InvalidPage.error())
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct JobExecution<Identity, Time, Diagnostics> {
    pub reference: JobExecutionReference<Identity>,
    pub status: JobExecutionStatus,
    pub label: Option<JobExecutionLabel>,
    pub time: Time,
    pub diagnostics: Diagnostics,
    pub placement: JobExecutionPlacement,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct JobExecutionProjection<Identity, Time, Diagnostics> {
    pub assessment: JobExecutionAssessment,
    pub entries: Vec<JobExecution<Identity, Time, Diagnostics>>,
    pub events: Vec<ChangeEvent<Identity>>,
}

/// Typed native verdict attached to one timeline record, independent of translated wording.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct JobExecutionEvent<Identity> {
    pub reference: JobExecutionReference<Identity>,
    pub status: JobExecutionStatus,
}
