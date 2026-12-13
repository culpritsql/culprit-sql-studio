//! A job record retains its typed native identity and the clock of the acquisition that supplied it.
use super::{
    JobAcquisitionReference, JobExecutionAssessment, JobExecutionKind, JobExecutionPlacement, valid_job_label as label,
};
use crate::{
    JobExecutionLabel, JobExecutionStatus, error_detail::CollectionStop, events::ChangeEvent, plan::digest,
    valid_digest,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The native identity decides which clock may appear on the shared timeline.
pub enum JobTimeline<'a> {
    RecordedStart(&'a str),
    ObservedActive,
    Unplaced,
}

pub trait NativeJobIdentity: Serialize {
    fn is_valid(&self) -> bool;
    fn kind(&self) -> JobExecutionKind;
    fn job_id(&self) -> String;
    fn timeline(&self) -> JobTimeline<'_>;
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
        if !self.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        serde_json::to_vec(&(
            "job-execution-reference-v1",
            &self.acquisition.target_id,
            &self.acquisition.member_id,
            &self.acquisition.process_generation,
            &self.acquisition.namespace,
            &self.source,
            &self.native,
        ))
        .map(|bytes| digest(&bytes))
        .map_err(|_| CollectionStop::InvalidPage.error())
    }
    pub fn is_valid(&self) -> bool {
        self.acquisition.is_valid()
            && label(&self.source)
            && valid_digest(&self.observation_key)
            && self.native.is_valid()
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
