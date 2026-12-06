//! A PostgreSQL error interval records how many native events occurred between two source reads.
use culprit_postgres_knowledge::replication_errors::interval;
use serde::{Deserialize, Serialize};
use ts_rs::TS;
mod accessors;
mod frame;
mod history;

// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_postgres_knowledge::replication_errors::{
    PostgresErrorReading, PostgresReplicationError, PostgresSubscriptionConflict,
};
pub use frame::PostgresErrorFrame;
pub use history::{postgres_error_history_source, postgres_error_predecessor};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PostgresErrorInterval {
    pub error: PostgresReplicationError,
    pub member: String,
    pub subject: String,
    pub reset_at: String,
    pub before: PostgresErrorReading,
    pub after: PostgresErrorReading,
}

impl PostgresErrorInterval {
    pub fn increase(&self) -> Option<u64> {
        interval::increase(self.error, &self.member, &self.subject, &self.reset_at, &self.before, &self.after)
    }

    pub fn title(&self) -> String {
        interval::title(self.error, &self.subject, self.increase())
    }

    pub fn guidance(&self) -> String {
        interval::guidance(self.error, &self.before.observed_at, &self.after.observed_at)
    }

    pub fn subscription_conflict_changes(&self) -> impl Iterator<Item = (PostgresSubscriptionConflict, u64)> + '_ {
        interval::subscription_conflict_changes(&self.before, &self.after)
    }

    pub fn conflict_details(&self) -> Vec<String> {
        interval::conflict_details(&self.before, &self.after)
    }
}
