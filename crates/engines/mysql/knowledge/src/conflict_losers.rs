//! Whose changes a group or a cluster gave up.
//!
//! The members of a MySQL group and those of a Galera cluster change rows at the same time and compare their changes only
//! at the COMMIT. If two of them changed the same row, one change is given up. MySQL has an error of its own for that and
//! keeps for each account when it last got it. MariaDB only counts the COMMITs of an account that failed, so there the
//! account only likely lost a conflict. Neither records whose change won.
use crate::{
    invalid,
    member_history::{ReplicationMemberCondition, ReplicationMemberIdentity, ReplicationMemberInterval},
    reads::{Flavor, NativeEvidenceRow, ReadRow, Shared, Texts},
};
use culprit_model::{MeasurementScope, ObservationBounds, Result, ids::valid_evidence_key, locate_error, plan::digest};
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

mod answer;
pub use answer::ConflictLosersAnswer;

pub const CONFLICT_LOSERS_SOURCE: &str = "mysql-conflict-losers";
pub const MAX_LOSERS: usize = 8;

/// Bind the start of the time as whole seconds, because the server keeps no part of one, and the most rows. The server
/// finds the error of one account by its key. Without the list of accounts it would go over all errors of each.
/// https://dev.mysql.com/doc/mysql-errors/8.4/en/server-error-reference.html#error_er_transaction_rollback_during_commit
const REFUSED_SQL: &str = "SELECT a.USER AS login,a.HOST AS host FROM performance_schema.accounts a \
     JOIN performance_schema.events_errors_summary_by_account_by_error e \
     ON e.USER=a.USER AND e.HOST=a.HOST AND e.ERROR_NUMBER=3101 \
     WHERE UNIX_TIMESTAMP(e.LAST_SEEN)>=? ORDER BY e.LAST_SEEN DESC,a.USER,a.HOST LIMIT ?";
/// Bind the most rows. The threads that apply the changes of the others are called `system user`.
const FAILED_SQL: &str = "SELECT USER AS login,HOST AS host \
     FROM performance_schema.events_statements_summary_by_account_by_event_name \
     WHERE EVENT_NAME='statement/sql/commit' AND SUM_ERRORS>0 AND USER IS NOT NULL AND USER<>'system user' \
     ORDER BY SUM_ERRORS DESC,USER,HOST LIMIT ?";

/// What a server keeps of a change that was given up.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum ConflictTrace {
    /// The error that only a group gives, and when an account last got it.
    RefusedByTheGroup,
    /// How many COMMITs of an account have failed since the server started, whatever the reason was.
    FailedCommits,
}

impl ConflictTrace {
    pub fn of(flavor: Flavor) -> Self {
        match flavor {
            Flavor::Mysql => Self::RefusedByTheGroup,
            Flavor::Mariadb => Self::FailedCommits,
        }
    }

    pub fn query(self) -> &'static str {
        match self {
            Self::RefusedByTheGroup => REFUSED_SQL,
            Self::FailedCommits => FAILED_SQL,
        }
    }
}

/// The two reads between which the changes were given up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictRequest {
    pub trace: ConflictTrace,
    pub from: String,
    pub until: String,
}

impl ConflictRequest {
    pub fn about(interval: &ReplicationMemberInterval) -> Option<Self> {
        let trace = match interval.after.member {
            ReplicationMemberIdentity::MysqlGroup { .. } => ConflictTrace::RefusedByTheGroup,
            ReplicationMemberIdentity::Galera { .. } => ConflictTrace::FailedCommits,
        };
        let (from, until) = (interval.before.observed_from.clone(), interval.after.observed_until.clone());
        let is_conflict = interval.condition == ReplicationMemberCondition::WriteConflicts && interval.is_valid();
        is_conflict.then_some(Self { trace, from, until })
    }

    /// The start of the time as the server counts it.
    pub fn from_second(&self) -> Result<u64> {
        let between = ObservationBounds::new(&self.from, &self.until).ok_or_else(invalid)?;
        u64::try_from(between.start().timestamp()).map_err(|_| locate_error!(invalid()))
    }

    pub fn answer(self, observed_at: String, started_at: String, losers: Vec<ConflictLoser>) -> Result<ConflictLosers> {
        let Self { trace, from, until } = self;
        let found = ConflictLosers { trace, from, until, observed_at, started_at, losers };
        found.is_valid().then_some(found).ok_or_else(invalid)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ConflictLoser {
    pub login: String,
    pub host: String,
}

impl ConflictLoser {
    pub fn from_native(row: &impl NativeEvidenceRow) -> Result<Self> {
        let text = |name| row.native_text(name)?.ok_or_else(invalid);
        Ok(Self { login: text("login")?, host: text("host")? })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ConflictLosers {
    pub trace: ConflictTrace,
    pub from: String,
    pub until: String,
    pub observed_at: String,
    /// The counters begin when the server starts, or later if somebody has emptied them.
    pub started_at: String,
    /// MySQL has the one that lost last first, and MariaDB the one with the most failed COMMITs.
    pub losers: Vec<ConflictLoser>,
}

impl ConflictLosers {
    pub fn request(&self) -> ConflictRequest {
        ConflictRequest { trace: self.trace, from: self.from.clone(), until: self.until.clone() }
    }

    /// Whether this capture is the read that it says it is.
    pub fn matches_read(&self, execution: &NativeReadContext) -> bool {
        self.is_valid()
            && ObservationBounds::new(&execution.observed_from, &execution.observed_until)
                .is_some_and(|read| read.contains(&self.observed_at))
    }
}

impl ReadRow for ConflictLosers {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Server;

    fn key(&self) -> Result<String> {
        serde_json::to_vec(&("mysql-conflict-losers-v1", &self.from, &self.until, &self.observed_at))
            .map(|bytes| digest(&bytes))
            .map_err(|_| locate_error!(invalid()))
    }

    fn is_valid(&self) -> bool {
        let mut seen = BTreeSet::new();
        let named = |loser: &ConflictLoser| valid_evidence_key(&loser.login) && valid_evidence_key(&loser.host);
        ObservationBounds::new(&self.from, &self.until).is_some_and(|between| between.has_positive_duration())
            && ObservationBounds::new(&self.until, &self.observed_at).is_some()
            && ObservationBounds::new(&self.started_at, &self.observed_at).is_some()
            && self.losers.len() <= MAX_LOSERS
            && self.losers.iter().all(|loser| named(loser) && seen.insert(loser))
    }
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;
