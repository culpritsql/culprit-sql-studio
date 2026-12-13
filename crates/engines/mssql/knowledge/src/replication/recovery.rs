//! SQL Server recovery rows and settled native endpoints. The host owns the original activity receipt.
use super::samples::AvailabilityReplicaSample;
use culprit_model::{
    NativeActivityIdentity, ObservationBounds,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    time::canonical_time,
};
use culprit_protocol::secondary_recovery::{
    RecoveryFocus, RecoveryReaderEvidence, RecoveryReaderRole, RecoverySelection, RecoveryWindow,
};
use culprit_protocol::{MAX_BLOCKING_PARTICIPANTS, NativeReadContext};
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
impl MssqlRedoRequest {
    fn is_valid(&self) -> bool {
        (1..=i16::MAX as u32).contains(&self.session_id)
            && self.request_id <= i32::MAX as u32
            && crate::replication::samples::local_time(&self.session_generation_without_offset)
            && self.started_without_offset.as_deref().is_none_or(crate::replication::samples::local_time)
            && matches!(self.command.as_str(), "DB STARTUP" | "PARALLEL REDO TASK" | "PARALLEL REDO HELP TASK")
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

/// Native redo evidence requires two endpoints on the selected database and the same replica.
/// A participant absent at the first check has no endpoints and can never identify a blocker.
pub struct RecoveryEndpoints<'a> {
    pair: Option<(&'a MssqlRecoveryEndpoint, &'a MssqlRecoveryEndpoint)>,
}

impl<'a> RecoveryEndpoints<'a> {
    pub fn bind(
        target: &culprit_protocol::CollectionTarget,
        statement: &culprit_model::NativeIdentity,
        observed: bool,
        checked: &ObservationBounds,
        before: Option<&'a MssqlRecoveryEndpoint>,
        after: Option<&'a MssqlRecoveryEndpoint>,
    ) -> Option<Self> {
        if target.engine() != crate::ID {
            return None;
        }
        let database = crate::request_work::decode_statement_identity(statement)?.database;
        let fits = |endpoint: &MssqlRecoveryEndpoint| {
            endpoint.is_valid()
                && endpoint.database_id == database
                && checked.contains(&endpoint.replica_observed_at)
                && checked.contains(&endpoint.observed_at)
        };
        match (observed, before, after) {
            (false, None, None) => Some(Self { pair: None }),
            (true, Some(first), Some(last))
                if fits(first)
                    && fits(last)
                    && first.replica.group_id == last.replica.group_id
                    && first.replica.group_database_id == last.replica.group_database_id
                    && first.replica.replica_id == last.replica.replica_id
                    && ObservationBounds::new(&first.observed_at, &last.observed_at).is_some() =>
            {
                Some(Self { pair: Some((first, last)) })
            }
            _ => None,
        }
    }

    /// The focused reader can appear against several redo tasks. Its identity and role remain
    /// the same. A matching native edge must be present at both checks of one task generation.
    pub fn native_blocking_window(
        &self,
        reader: &NativeActivityIdentity,
        request_end: BlockingRequestState,
    ) -> Option<(&'a str, &'a str)> {
        let (before, after) = self.pair?;
        if request_end != BlockingRequestState::SameStatement || before.requests_limited || after.requests_limited {
            return None;
        }
        before
            .requests
            .iter()
            .any(|first| {
                first.reader_is_native_blocker(reader)
                    && after.requests.iter().any(|last| {
                        last.session_id == first.session_id
                            && last.session_generation_without_offset == first.session_generation_without_offset
                            && last.request_id == first.request_id
                            && last.started_without_offset == first.started_without_offset
                            && last.reader_is_native_blocker(reader)
                    })
            })
            .then_some((before.observed_at.as_str(), after.observed_at.as_str()))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MssqlReadableSecondaryRecoveryPoint<Focus> {
    pub context: NativeReadContext,
    pub focus: Box<Focus>,
    pub observed_at: String,
    pub checked_until: String,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    pub request_end: BlockingRequestState,
    #[serde(deserialize_with = "Option::deserialize")]
    pub before: Option<Box<MssqlRecoveryEndpoint>>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub after: Option<Box<MssqlRecoveryEndpoint>>,
}

impl<Focus: RecoveryFocus> MssqlReadableSecondaryRecoveryPoint<Focus> {
    fn endpoints(&self) -> Option<(RecoveryWindow<'_, Focus>, RecoveryEndpoints<'_>)> {
        let window = RecoverySelection {
            context: &self.context,
            focus: self.focus.as_ref(),
            observed_at: &self.observed_at,
            checked_until: &self.checked_until,
            binding: self.binding,
            membership: self.membership,
            request_end: self.request_end,
        }
        .bind()?;
        let endpoints = RecoveryEndpoints::bind(
            &self.context.target,
            window.statement(),
            window.observed(),
            window.bounds(),
            self.before.as_deref(),
            self.after.as_deref(),
        )?;
        Some((window, endpoints))
    }

    pub fn verified_window(&self) -> Option<RecoveryWindow<'_, Focus>> {
        self.endpoints().map(|(window, _)| window)
    }

    pub fn is_valid(&self) -> bool {
        self.verified_window().is_some()
    }

    pub fn key(&self) -> culprit_model::Result<String> {
        self.verified_window().ok_or_else(|| culprit_protocol::CollectionStop::InvalidPage.error())?.key()
    }

    /// Both endpoints witness the same native blocking edge. Ownership between them remains unknown.
    pub fn native_blocking_readers(&self) -> Vec<RecoveryReaderEvidence> {
        let Some((window, endpoints)) = self.endpoints() else { return vec![] };
        let session = window.session();
        let Some((from, until)) = endpoints.native_blocking_window(session, self.request_end) else {
            return vec![];
        };
        vec![RecoveryReaderEvidence {
            session: session.clone(),
            observed_from: from.into(),
            observed_until: until.into(),
            role: RecoveryReaderRole::NativeRedoBlocker,
        }]
    }
}

pub struct RecoveryRead {
    pub context: NativeReadContext,
    pub observed_at: String,
    pub checked_until: String,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    pub request_end: BlockingRequestState,
    pub before: Option<Box<MssqlRecoveryEndpoint>>,
    pub after: Option<Box<MssqlRecoveryEndpoint>>,
}

/// Validate an admitted SQL Server activity focus for a readable-secondary recovery lookup.
pub fn validate_recovery_focus(
    is_recovery_focus: bool,
    target: &culprit_protocol::CollectionTarget,
    source: &str,
    statement_identity: &culprit_model::NativeIdentity,
) -> culprit_model::Result<()> {
    if !is_recovery_focus
        || target.engine() != crate::ID
        || source != culprit_protocol::activity::ACTIVITY_SESSIONS_SOURCE
        || crate::request_work::decode_statement_identity(statement_identity).is_none()
    {
        return Err(culprit_protocol::CollectionStop::InvalidPage.error());
    }
    Ok(())
}

/// Readable-secondary recovery checks require an accepted read-only local execution scope matching the focus target.
pub fn validate_recovery_execution(
    accepts_question: bool,
    database_writable: bool,
    matches_target: bool,
) -> culprit_model::Result<()> {
    if !accepts_question || database_writable || !matches_target {
        return Err(culprit_protocol::CollectionStop::InvalidPage.error());
    }
    Ok(())
}

#[cfg(test)]
mod focus_validation_tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, EngineId, NativeIdentity};
    use culprit_protocol::{CollectionStop, CollectionTarget, activity::ACTIVITY_SESSIONS_SOURCE};

    #[test]
    fn recovery_focus_and_execution_validate_mssql_sessions_statement_identity_and_read_only_scope() {
        let mssql_target =
            CollectionTarget::Database(DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None));
        let other_target = CollectionTarget::Database(DatabaseIdentity::server(
            EngineId::from_static("other-engine"),
            "app",
            "fixture.invalid",
            5432,
            None,
        ));
        let valid_statement = crate::request_work::mssql_request_statement_identity("aabbccdd", 0, 20, 5).unwrap();
        let invalid_statement = NativeIdentity::new("not-a-handle");

        assert!(validate_recovery_focus(true, &mssql_target, ACTIVITY_SESSIONS_SOURCE, &valid_statement).is_ok());
        for err in [
            validate_recovery_focus(false, &mssql_target, ACTIVITY_SESSIONS_SOURCE, &valid_statement),
            validate_recovery_focus(true, &other_target, ACTIVITY_SESSIONS_SOURCE, &valid_statement),
            validate_recovery_focus(true, &mssql_target, "other-source", &valid_statement),
            validate_recovery_focus(true, &mssql_target, ACTIVITY_SESSIONS_SOURCE, &invalid_statement),
        ] {
            assert_eq!(CollectionStop::from_error(&err.unwrap_err()), CollectionStop::InvalidPage);
        }

        assert!(validate_recovery_execution(true, false, true).is_ok());
        for err in [
            validate_recovery_execution(false, false, true),
            validate_recovery_execution(true, true, true),
            validate_recovery_execution(true, false, false),
        ] {
            assert_eq!(CollectionStop::from_error(&err.unwrap_err()), CollectionStop::InvalidPage);
        }
    }
}
