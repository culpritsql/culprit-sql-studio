//! The plan that the cache has for a statement that an incident names.
use super::MssqlCachedPayload;
use crate::{plan_cache::runtime::CachedStatementLocator, source_read::statement_definitions::MAX_SELECTED_STATEMENTS};
use culprit_model::{Counter, Result, locate_error};
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Every run of the plan that has ended, as the server still counts them.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct FinishedRuns {
    pub runs: Counter,
    /// The most memory that one of them had reserved.
    pub most_reserved_kibibytes: Option<Counter>,
    /// The most that one of them used. That can be another run.
    pub most_used_kibibytes: Option<Counter>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlStatementPlan {
    /// Its place in the question. Without the handles, two statements of different batches can look the same.
    pub place: u32,
    pub locator: CachedStatementLocator,
    pub statement: MssqlCachedPayload,
    /// What the server estimated. It says nothing about the rows of a run.
    pub plan: MssqlCachedPayload,
    /// `None` if no run has ended since the plan was compiled. The server counts a run only then.
    pub finished_runs: Option<FinishedRuns>,
}

impl MssqlStatementPlan {
    pub fn is_valid(&self) -> bool {
        (self.place as usize) < MAX_SELECTED_STATEMENTS
            && self.locator.is_valid()
            && self.statement.is_valid()
            && self.plan.is_valid()
            && self.finished_runs.is_none_or(|finished| finished.runs.get() > 0)
    }

    /// Every reader gets the same one, so it says nothing about the handles.
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        culprit_protocol::capture_id(&("statement-plan-v1", self.place, &self.locator))
    }

    pub fn redact(&mut self) {
        self.statement.redact_sql(culprit_mssql_portable::PROFILE.grammar());
        self.plan.redact(crate::request_work::original::redact_showplan_payload);
    }
}
