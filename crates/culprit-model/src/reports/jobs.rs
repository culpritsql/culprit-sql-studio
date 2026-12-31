//! Portable job-execution report shapes and source-coverage validation.

mod entries;
mod executions;
pub use entries::{JobEntry, JobEntryKind};
pub use executions::{
    JobExecution, JobExecutionEvent, JobExecutionProjection, JobExecutionReference, JobSubject, JobTimeline,
    NativeExecution, NativeJobIdentity, OwnRunTime, UtcRun,
};

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::error_detail::CollectionStop;
use crate::{ErrorCode, ObservationBounds, SourceState, StateSourceCoverage, valid_digest};

pub const MAX_JOB_EXECUTION_ENTRIES: usize = 256;
pub const MAX_JOB_EXECUTION_RECORDS: usize = 1024;
pub const MAX_JOB_EXECUTION_SOURCES: usize = 8;
pub const MAX_JOB_EXECUTION_LABEL_BYTES: usize = 2048;

pub fn valid_job_label(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_JOB_EXECUTION_LABEL_BYTES && !value.contains('\0')
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct JobAcquisitionReference {
    pub target_id: String,
    pub member_id: Option<String>,
    /// Opaque original reader generation. This is not the historical job worker's epoch.
    pub process_generation: Option<String>,
    pub namespace: String,
    pub observed_from: String,
    pub observed_until: String,
}

impl JobAcquisitionReference {
    pub fn is_valid(&self) -> bool {
        valid_digest(&self.target_id)
            && self.member_id.as_deref().is_none_or(valid_digest)
            && self.process_generation.as_deref().is_none_or(valid_digest)
            && valid_digest(&self.namespace)
            && ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum JobExecutionKind {
    Run,
    Summary,
    Step,
    ErrorRecord,
    LastStart,
    ActiveWindow,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum JobExecutionPlacement {
    Utc,
    SourceQualifiedWindow,
    NativeLocal,
    NoNativeRunIdentity,
    AmbiguousNativeIdentity,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct JobExecutionSourceCoverage {
    pub source: String,
    pub state: SourceState,
    pub complete_scope: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub stopped: Option<CollectionStop>,
    pub error_code: Option<ErrorCode>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct JobExecutionAssessment {
    pub read_complete: bool,
    pub sources: Vec<JobExecutionSourceCoverage>,
    /// Native record categories, never unique lifetime executions or scheduler totals.
    pub run_records: u32,
    pub step_records: u32,
    pub error_records: u32,
    pub last_start_records: u32,
    pub active_window_records: u32,
    pub utc_placed_records: u32,
    pub unplaced_records: u32,
    pub omitted_entries: u32,
}

impl JobExecutionAssessment {
    pub fn record_count(&self) -> Option<u32> {
        self.run_records
            .checked_add(self.step_records)?
            .checked_add(self.error_records)?
            .checked_add(self.last_start_records)?
            .checked_add(self.active_window_records)
    }

    pub fn is_valid(&self) -> bool {
        let mut sources = std::collections::BTreeSet::new();
        !self.sources.is_empty()
            && self.sources.len() <= MAX_JOB_EXECUTION_SOURCES
            && self.sources.iter().all(|source| {
                StateSourceCoverage {
                    source: source.source.clone(),
                    state: source.state,
                    records: source.native_rows,
                    complete_scope: source.complete_scope,
                    stopped: source.stopped,
                    error_code: source.error_code,
                    missing_right: None,
                    unread_counts: Vec::new(),
                    costliest: None,
                    failure_kinds: None,
                    calls_without_entry: None,
                    refused: None,
                    unread_log: None,
                    unread_lock_waits: None,
                    unplaced: None,
                    unread_blockers: Vec::new(),
                    unread_transactions: None,
                    unread_client_waits: None,
                    query_memory: None,
                    unread_texts: None,
                    unread_use: None,
                    unproven_right: None,
                    unknown_rest: false,
                    why_partial: None,
                    server_started_at: None,
                    all_rows: None,
                    tables: None,
                    unopened_tables: None,
                    unmatched_tables: None,
                    other_members: None,
                    unread_values: None,
                    chosen_by: None,
                    time_limit_ms: None,
                    only_writer: false,
                    not_a_replica: false,
                    hidden_start: None,
                }
                .is_valid()
                    && sources.insert(&source.source)
                    && source.observed_rows <= source.native_rows
                    && (!self.read_complete || source.observed_rows == source.native_rows)
            })
            && self.record_count().is_some_and(|count| {
                count as usize <= MAX_JOB_EXECUTION_RECORDS
                    && self
                        .sources
                        .iter()
                        .try_fold(0u32, |sum, source| sum.checked_add(source.observed_rows))
                        .is_some_and(|observed| count <= observed && observed as usize <= MAX_JOB_EXECUTION_RECORDS)
                    && self.utc_placed_records.checked_add(self.unplaced_records) == Some(count)
                    && self.omitted_entries <= count
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{JobExecutionAssessment, JobExecutionSourceCoverage};
    use crate::{ErrorCode, SourceState};

    fn assessment() -> JobExecutionAssessment {
        JobExecutionAssessment {
            read_complete: true,
            sources: vec![JobExecutionSourceCoverage {
                source: "scheduler-job-runs".into(),
                state: SourceState::Partial,
                complete_scope: false,
                native_rows: 1,
                observed_rows: 1,
                stopped: None,
                error_code: None,
            }],
            run_records: 1,
            step_records: 0,
            error_records: 0,
            last_start_records: 0,
            active_window_records: 0,
            utc_placed_records: 1,
            unplaced_records: 0,
            omitted_entries: 0,
        }
    }

    #[test]
    fn coverage_and_record_categories_are_checked_without_promoting_zero_or_partial_to_complete_history() {
        let partial = assessment();
        assert!(partial.is_valid());
        assert!(!partial.sources[0].complete_scope);
        let mut unavailable = partial.clone();
        unavailable.sources[0].state = SourceState::Unavailable;
        unavailable.sources[0].native_rows = 0;
        unavailable.sources[0].observed_rows = 0;
        unavailable.sources[0].error_code = Some(ErrorCode::PermissionDenied);
        unavailable.run_records = 0;
        unavailable.utc_placed_records = 0;
        assert!(unavailable.is_valid());
        assert_eq!(unavailable.record_count(), Some(0));
        assert_eq!(unavailable.sources[0].state, SourceState::Unavailable);
        for mutation in [0, 1, 2, 3, 4] {
            let mut invalid = partial.clone();
            match mutation {
                0 => invalid.step_records = 1,
                1 => invalid.unplaced_records = 1,
                2 => invalid.sources[0].observed_rows = 0,
                3 => invalid.sources.push(invalid.sources[0].clone()),
                _ => invalid.sources[0].state = SourceState::Unavailable,
            }
            assert!(!invalid.is_valid(), "mutation {mutation}");
        }
        let mut unread = partial;
        unread.read_complete = false;
        unread.run_records = 0;
        unread.utc_placed_records = 0;
        unread.sources[0].observed_rows = 0;
        assert!(unread.is_valid());
    }
}
