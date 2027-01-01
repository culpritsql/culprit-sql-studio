//! The plan that the cache has for a statement that an incident names.
use super::MssqlCachedPayload;
use crate::{
    plan_cache::runtime::CachedStatementLocator,
    reads::{MaskedText, ReadRow, Shared, Texts},
    request_work::original::{MssqlRunsMissing, redact_showplan_payload},
    source_read::statement_definitions::MAX_SELECTED_STATEMENTS,
    sql_time::native_time,
};
use culprit_model::{Counter, MeasurementScope, Result, locate_error};
use culprit_protocol::{CollectionStop, DefinitionContentKind};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Every run of the plan that has ended, as the server still counts them.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct FinishedRuns {
    pub runs: Counter,
    /// The most memory that one of them had reserved.
    pub most_reserved_kibibytes: Option<Counter>,
    /// The most that one of them used. That can be another run.
    pub most_used_kibibytes: Option<Counter>,
    pub last: Option<LastRun>,
}

/// The run that began last among those that have ended. Every session can have run it, so its time has to say whose it is.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct LastRun {
    /// In the server's own time, like the start of a request.
    pub began_without_offset: String,
    pub elapsed_us: Counter,
    /// Of all its threads together, so it can be more than the time that passed.
    pub cpu_us: Option<Counter>,
    /// Pages, wherever they were.
    pub logical_reads: Option<Counter>,
    /// Those of them that had to come from the disk.
    pub reads: Option<Counter>,
    pub rows_returned: Option<Counter>,
}

impl FinishedRuns {
    pub fn is_valid(&self) -> bool {
        let began = self.last.as_ref().map(|last| last.began_without_offset.as_str());
        self.runs.get() > 0 && began.is_none_or(|began| native_time(began).is_ok_and(|exact| exact == began))
    }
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
    /// Why nobody knows whether one has. The text and the plan are complete without it.
    pub runs_missing: Option<MssqlRunsMissing>,
}

impl ReadRow for MssqlStatementPlan {
    const TEXTS: Texts<Self> = Texts::Masked(&[
        MaskedText {
            kind: DefinitionContentKind::Sql,
            at: "statement/payload",
            text: |row| Some(&row.statement.payload),
            mask: |row, grammar| row.statement.redact_sql(grammar),
        },
        MaskedText {
            kind: DefinitionContentKind::Plan,
            at: "plan/payload",
            text: |row| Some(&row.plan.payload),
            mask: |row, _| row.plan.redact(redact_showplan_payload),
        },
    ]);
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        self.key()
    }

    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

impl MssqlStatementPlan {
    pub fn is_valid(&self) -> bool {
        (self.place as usize) < MAX_SELECTED_STATEMENTS
            && self.locator.is_valid()
            && self.statement.is_valid()
            && self.plan.is_valid()
            && match (&self.finished_runs, &self.runs_missing) {
                (Some(_), Some(_)) => false,
                (Some(finished), None) => finished.is_valid(),
                (None, Some(missing)) => missing.is_valid(),
                (None, None) => true,
            }
    }

    /// Every reader gets the same one, so it says nothing about the handles.
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        culprit_protocol::capture_id(&("statement-plan-v1", self.place, &self.locator))
    }
}
