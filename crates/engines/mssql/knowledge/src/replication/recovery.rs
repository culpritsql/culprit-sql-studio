//! SQL Server recovery rows and settled native endpoints. The host owns the original activity receipt.
use super::samples::AvailabilityReplicaSample;
use culprit_model::{NativeActivityIdentity, ObservationBounds, time::canonical_time};
use culprit_protocol::secondary_recovery::{
    RecoveryEndpoint, RecoveryReaderEvidence, RecoveryReaderRole, RecoveryWindow, SecondaryRecoveryPoint,
};
use culprit_protocol::{
    MAX_BLOCKING_PARTICIPANTS, NativeReadContext,
    activity::{ACTIVITY_SESSIONS_SOURCE, ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    request_work::NativeRequestOrigin,
    source_read::SourceReadExecutionScope,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlRedoRequest {
    pub session_id: u32,
    pub request_id: u32,
    pub session_generation_without_offset: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub started_without_offset: Option<String>,
    pub command: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub wait_type: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub wait_ms: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub wait_resource: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub blocking_session_id: Option<i32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub reader_session: Option<NativeActivityIdentity>,
}
/// Whether SQL Server itself runs this, to repeat on a replica what the primary has changed.
pub fn is_redo(command: &str) -> bool {
    matches!(command, "DB STARTUP" | "PARALLEL REDO TASK" | "PARALLEL REDO HELP TASK")
}
impl MssqlRedoRequest {
    fn is_valid(&self) -> bool {
        (1..=i16::MAX as u32).contains(&self.session_id)
            && self.request_id <= i32::MAX as u32
            && crate::replication::samples::local_time(&self.session_generation_without_offset)
            && self.started_without_offset.as_deref().is_none_or(crate::replication::samples::local_time)
            && is_redo(&self.command)
            && self
                .wait_type
                .as_deref()
                .is_none_or(|value| !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control))
            && self
                .wait_resource
                .as_deref()
                .is_none_or(|value| value.len() <= 1024 && !value.chars().any(char::is_control))
            && self
                .wait_ms
                .as_deref()
                .is_none_or(|value| value.parse::<u32>().is_ok_and(|number| number.to_string() == value))
            && self.reader_session.as_ref().is_none_or(|reader| {
                reader.is_valid()
                    && self.blocking_session_id.map(|id| id.to_string()).as_deref() == Some(reader.id.as_str())
            })
    }
    pub fn reader_is_native_blocker(&self, original: &NativeActivityIdentity) -> bool {
        self.is_valid()
            && self.started_without_offset.is_some()
            && self.wait_type.as_deref() == Some("LCK_M_SCH_M")
            && self.reader_session.as_ref() == Some(original)
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlRecoveryEndpoint {
    pub observed_at: String,
    pub replica_observed_at: String,
    pub database_id: u32,
    pub replica: Box<AvailabilityReplicaSample>,
    pub requests: Vec<MssqlRedoRequest>,
    pub requests_limited: bool,
}
impl MssqlRecoveryEndpoint {
    pub fn is_valid(&self) -> bool {
        canonical_time(&self.observed_at).is_ok()
            && ObservationBounds::new(&self.replica_observed_at, &self.observed_at).is_some()
            && self.database_id > 0
            && self.replica.is_valid()
            && self.replica.is_local == Some(true)
            && self.replica.database_id == Some(self.database_id)
            && self.replica.progress.is_primary == Some(false)
            && self.replica.replica.as_ref().is_some_and(|replica| replica.state_observed && replica.role == Some(2))
            && self.requests.len() <= MAX_BLOCKING_PARTICIPANTS as usize
            && self.requests.iter().all(MssqlRedoRequest::is_valid)
            && self
                .requests
                .iter()
                .map(|row| (row.session_id, row.request_id, &row.started_without_offset))
                .collect::<BTreeSet<_>>()
                .len()
                == self.requests.len()
    }
}

pub type RecoveryRead = SecondaryRecoveryPoint<NativeRequestOrigin, MssqlRecoveryEndpoint>;

/// What the server says about the replay in a database that takes no writes.
pub enum RecoveryAnswer {
    Secondary(Box<RecoveryRead>),
    /// The database is in no availability group of this server. Somebody set it to read-only, or it's a snapshot or the standby
    /// of a log shipping. `is_standby` is missing if the server doesn't show the login this database.
    NoSecondary {
        context: Box<NativeReadContext>,
        is_standby: Option<bool>,
    },
}
impl RecoveryAnswer {
    pub fn context(&self) -> &NativeReadContext {
        match self {
            Self::Secondary(read) => &read.context,
            Self::NoSecondary { context, .. } => context,
        }
    }
}

/// The answer to a question about the replay of a readable secondary, with the numbers that it lacks and why the names of
/// the group and the replica are missing.
pub struct RecoveryCapture {
    pub answer: RecoveryAnswer,
    pub unread_counts: Vec<culprit_model::coverage::UnreadCount>,
    pub hidden: Option<culprit_model::coverage::HiddenRows>,
}

impl RecoveryEndpoint for MssqlRecoveryEndpoint {
    /// The row of the replica has the number of the database and the role.
    const NAMES_ITS_ROLE: bool = true;

    fn observed_at(&self) -> &str {
        &self.observed_at
    }

    /// The original statement names the local database even when the reader
    /// disappeared before the first check. Two observed endpoints must also
    /// identify the same replica and availability group.
    fn accepts<Focus>(window: &RecoveryWindow<'_, Focus>, pair: Option<(&Self, &Self)>) -> bool {
        if window.context().target.engine() != crate::ID {
            return false;
        }
        let Some(statement) = crate::request_work::decode_statement_identity(window.statement()) else {
            return false;
        };
        let Some((first, last)) = pair else { return true };
        let fits = |endpoint: &Self| {
            endpoint.is_valid()
                && endpoint.database_id == statement.database
                && window.bounds().contains(&endpoint.replica_observed_at)
        };
        fits(first)
            && fits(last)
            && first.replica.group_id == last.replica.group_id
            && first.replica.group_database_id == last.replica.group_database_id
            && first.replica.replica_id == last.replica.replica_id
    }

    /// Several redo tasks may reference one reader. Require both observations
    /// to witness the same native edge for a single task generation.
    fn blocking_readers(&self, after: &Self, reader: &NativeActivityIdentity) -> Vec<RecoveryReaderEvidence> {
        if self.requests_limited || after.requests_limited {
            return vec![];
        }
        let same_task = self.requests.iter().any(|first| {
            first.reader_is_native_blocker(reader)
                && after.requests.iter().any(|last| {
                    last.session_id == first.session_id
                        && last.session_generation_without_offset == first.session_generation_without_offset
                        && last.request_id == first.request_id
                        && last.started_without_offset == first.started_without_offset
                        && last.reader_is_native_blocker(reader)
                })
        });
        if !same_task {
            return vec![];
        }
        vec![RecoveryReaderEvidence {
            session: reader.clone(),
            observed_from: self.observed_at.clone(),
            observed_until: after.observed_at.clone(),
            role: RecoveryReaderRole::NativeRedoBlocker,
        }]
    }
}

/// Only the originally selected session and statement can authorize a
/// recovery read on the same read-only member and process epoch.
pub fn recovery_origin<N: RequestSession, L: ActivityLock>(
    focus: &ActivityRequestFocus<RequestPoint<N, L>>,
    scope: &SourceReadExecutionScope,
) -> culprit_model::Result<NativeRequestOrigin> {
    let origin = focus.request_origin();
    // A whole server has no role. A database has to say that it's a copy.
    if scope.local().is_some_and(|scope| scope.database_writable != Some(false))
        || !origin.matches_execution(scope)
        || origin.target.engine() != crate::ID
        || origin.actor.request.is_none()
        || focus.source != ACTIVITY_SESSIONS_SOURCE
        || !focus.is_valid()
        || origin.statement_identity.and_then(crate::request_work::decode_statement_identity).is_none()
    {
        return Err(culprit_protocol::CollectionStop::InvalidPage.error());
    }
    Ok(origin.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::page_waits;
    use culprit_protocol::LocalResourceReadScope;

    /// Everybody whom this read shows is named as the one that repeats the changes of the primary, so it has to be true.
    #[test]
    fn only_sql_servers_own_redo_counts_as_redo() {
        let mut redo = MssqlRedoRequest {
            session_id: 31,
            request_id: 0,
            session_generation_without_offset: "2020-01-01T00:00:00.000".into(),
            started_without_offset: None,
            command: "PARALLEL REDO TASK".into(),
            wait_type: None,
            wait_ms: None,
            wait_resource: None,
            blocking_session_id: None,
            reader_session: None,
        };
        assert!(redo.is_valid());
        redo.command = "SELECT".into();
        assert!(!redo.is_valid());
        (redo.command, redo.session_id) = ("DB STARTUP".into(), 0);
        assert!(!redo.is_valid(), "no session has this number");
    }

    #[test]
    fn redo_is_looked_up_only_for_a_request_that_was_seen_among_the_sessions_of_a_replica() {
        let mut focus = page_waits::identified_request();
        focus.database_writable = Some(false);
        let scope = LocalResourceReadScope {
            target: focus.target.database().unwrap().clone(),
            partition: focus.partition.clone(),
            database_writable: Some(false),
            without_start: None,
        };
        let recovery_origin = |focus: &_, scope: &LocalResourceReadScope| recovery_origin(focus, &scope.clone().into());
        assert!(recovery_origin(&focus, &scope).is_ok());
        let elsewhere = ActivityRequestFocus { source: "another read".into(), ..focus.clone() };
        assert!(recovery_origin(&elsewhere, &scope).is_err());
        let primary = LocalResourceReadScope { database_writable: Some(true), ..scope };
        assert!(recovery_origin(&ActivityRequestFocus { database_writable: Some(true), ..focus }, &primary).is_err());
    }
}
