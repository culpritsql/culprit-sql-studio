//! Which logins have changed rows on a replica itself.
//!
//! A replica stops with a duplicate key or a missing row if its data differs from the source's. Often a client has written
//! to the replica. The server counts for each login how many rows it has changed since the server started. It doesn't say
//! which rows, so such a login only likely had a part.
use crate::{
    incidents::MysqlChannelFailure,
    invalid,
    reads::{Flavor, NativeEvidenceRow, ReadRow, Shared, Texts},
};
use culprit_model::{MeasurementScope, ObservationBounds, Result, ids::valid_evidence_key, locate_error, plan::digest};
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

mod answer;
pub use answer::ReplicaWritersAnswer;

pub const REPLICA_WRITERS_SOURCE: &str = "mysql-replica-writers";
/// Those that changed the most rows.
pub const MAX_WRITERS: usize = 8;

/// The row that the source's change adds is there already.
pub const DUPLICATE_KEY: u32 = 1062;
/// The row that the source's change needs isn't there.
pub const MISSING_ROW: u32 = 1032;

/// Whether the channel stopped because the replica's rows aren't the source's.
pub fn differs_from_its_source(failure: &MysqlChannelFailure) -> bool {
    matches!(failure.applier, Some(DUPLICATE_KEY | MISSING_ROW))
}

/// Bind the most rows. The threads that apply the changes of the source have no login, or MariaDB calls it `system user`.
///
/// The list has a row for each login and each kind of statement, and the server adds up every one of them over all accounts
/// and sessions. With 1,000 logins that took MySQL 8.4 1.3 s. So MySQL is asked only for the kinds of statements that have
/// changed a row at all, which it finds with an index: 30 ms. MariaDB has no index there and would need three times as long.
/// It doesn't answer in time with about 1,000 logins.
pub fn logins_query(flavor: Flavor) -> &'static str {
    match flavor {
        Flavor::Mysql => {
            "SELECT e.USER AS login FROM (SELECT EVENT_NAME FROM \
             performance_schema.events_statements_summary_global_by_event_name WHERE SUM_ROWS_AFFECTED>0) AS did \
             STRAIGHT_JOIN performance_schema.users AS u \
             STRAIGHT_JOIN performance_schema.events_statements_summary_by_user_by_event_name AS e \
             ON e.USER=u.USER AND e.EVENT_NAME=did.EVENT_NAME \
             WHERE u.USER IS NOT NULL AND u.USER<>'system user' AND e.SUM_ROWS_AFFECTED>0 \
             GROUP BY e.USER ORDER BY SUM(e.SUM_ROWS_AFFECTED) DESC, e.USER LIMIT ?"
        }
        Flavor::Mariadb => {
            "SELECT USER AS login FROM performance_schema.events_statements_summary_by_user_by_event_name \
             WHERE USER IS NOT NULL AND USER<>'system user' AND SUM_ROWS_AFFECTED>0 \
             GROUP BY USER ORDER BY SUM(SUM_ROWS_AFFECTED) DESC, USER LIMIT ?"
        }
    }
}
/// MariaDB doesn't have the second one.
pub const WHO_MAY_WRITE_SQL: &str = "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('read_only','super_read_only')";

/// Whom the server lets change rows, if the login has the right on the table.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum ReplicaClientWrites {
    Everybody,
    /// Only logins that `read_only` doesn't stop.
    Administrators,
    Nobody,
}

impl ReplicaClientWrites {
    pub fn from_native(rows: &[impl NativeEvidenceRow]) -> Result<Self> {
        let (mut read_only, mut also_administrators) = (None, false);
        for row in rows {
            let text = |name| row.native_text(name)?.ok_or_else(invalid);
            let (name, value) = (text("variable_name")?, text("value")?.to_ascii_uppercase());
            match name.as_str() {
                // MariaDB 12 has two more words.
                "read_only" => read_only = Some(value),
                "super_read_only" => also_administrators = value == "ON",
                _ => return Err(locate_error!(invalid())),
            }
        }
        Ok(match read_only.ok_or_else(invalid)?.as_str() {
            _ if also_administrators => Self::Nobody,
            "OFF" => Self::Everybody,
            "NO_LOCK_NO_ADMIN" => Self::Nobody,
            "ON" | "NO_LOCK" => Self::Administrators,
            _ => return Err(locate_error!(invalid())),
        })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ReplicaWriters {
    pub observed_at: String,
    /// The counters begin when the server starts, or later if somebody has emptied them.
    pub started_at: String,
    /// The one that changed the most rows first.
    pub logins: Vec<String>,
    pub may_write: ReplicaClientWrites,
}

impl ReplicaWriters {
    /// Whether this capture is the read that it says it is.
    pub fn matches_read(&self, execution: &NativeReadContext) -> bool {
        self.is_valid()
            && ObservationBounds::new(&execution.observed_from, &execution.observed_until)
                .is_some_and(|read| read.contains(&self.observed_at))
    }
}

impl ReadRow for ReplicaWriters {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Server;

    fn key(&self) -> Result<String> {
        serde_json::to_vec(&("mysql-replica-writers-v1", &self.started_at, &self.observed_at))
            .map(|bytes| digest(&bytes))
            .map_err(|_| locate_error!(invalid()))
    }

    fn is_valid(&self) -> bool {
        let mut seen = BTreeSet::new();
        ObservationBounds::new(&self.started_at, &self.observed_at).is_some()
            && self.logins.len() <= MAX_WRITERS
            && self.logins.iter().all(|login| valid_evidence_key(login) && seen.insert(login))
    }
}

#[cfg(test)]
mod tests;
