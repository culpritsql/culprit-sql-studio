//! Native coordinates selected from a blocking parent and the completed bounded follow-up.
use super::MssqlActivityPoint;
use culprit_model::{NativeActivityIdentity, Result, identity::BlockingRequestState};
use culprit_protocol::{
    CollectionStop, CollectionTarget, SourcePartition,
    activity::{ACTIVITY_SESSIONS_SOURCE, ActivityFrame, BlockingClosureDescription},
    request_work::{FocusedRequestOutcome, NativeRequestOrigin},
};

pub const SOURCE: &str = "mssql-blocking";

/// Blocking lookups require a qualified writable SQL Server sessions focus with session-generation authority.
pub fn validate_blocking_focus(
    is_blocking_focus: bool,
    source: &str,
    target: &CollectionTarget,
    has_session_generation_authority: bool,
    database_writable: Option<bool>,
    partition: &SourcePartition,
) -> Result<()> {
    if !is_blocking_focus
        || source != ACTIVITY_SESSIONS_SOURCE
        || target.engine() != crate::ID
        || !has_session_generation_authority
        || database_writable != Some(true)
        || !partition.is_qualified()
    {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(())
}

pub struct BlockingLookup {
    pub origin: NativeRequestOrigin,
    pub epoch: String,
    pub query_hash: Option<String>,
    pub owner_sessions: Vec<NativeActivityIdentity>,
}

pub struct BlockingRead {
    pub frame: ActivityFrame<MssqlActivityPoint>,
    pub outcome: FocusedRequestOutcome,
    pub request_end: BlockingRequestState,
    pub closure: BlockingClosureDescription,
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, EngineId, NativeIdentity, SharedResourceIdentity, SharedResourceKind};

    #[test]
    fn blocking_focus_requires_writable_qualified_mssql_sessions_with_generation_authority() {
        let mssql_target =
            CollectionTarget::Database(DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None));
        let other_target = CollectionTarget::Database(DatabaseIdentity::server(
            EngineId::from_static("other-engine"),
            "app",
            "fixture.invalid",
            5432,
            None,
        ));
        let member = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("fixture.invalid:1433"),
            native: NativeIdentity::new("srv"),
        };
        let qualified = SourcePartition::InstanceLocal { member: Some(member.clone()), epoch: Some("ep1".into()) };
        let missing_member = SourcePartition::InstanceLocal { member: None, epoch: Some("ep1".into()) };
        let missing_epoch = SourcePartition::InstanceLocal { member: Some(member), epoch: None };

        for partition in [&qualified, &SourcePartition::Target] {
            assert!(
                validate_blocking_focus(true, ACTIVITY_SESSIONS_SOURCE, &mssql_target, true, Some(true), partition)
                    .is_ok()
            );
        }
        for err in [
            validate_blocking_focus(false, ACTIVITY_SESSIONS_SOURCE, &mssql_target, true, Some(true), &qualified),
            validate_blocking_focus(true, "other-source", &mssql_target, true, Some(true), &qualified),
            validate_blocking_focus(true, ACTIVITY_SESSIONS_SOURCE, &other_target, true, Some(true), &qualified),
            validate_blocking_focus(true, ACTIVITY_SESSIONS_SOURCE, &mssql_target, false, Some(true), &qualified),
            validate_blocking_focus(true, ACTIVITY_SESSIONS_SOURCE, &mssql_target, true, Some(false), &qualified),
            validate_blocking_focus(true, ACTIVITY_SESSIONS_SOURCE, &mssql_target, true, None, &qualified),
            validate_blocking_focus(true, ACTIVITY_SESSIONS_SOURCE, &mssql_target, true, Some(true), &missing_member),
            validate_blocking_focus(true, ACTIVITY_SESSIONS_SOURCE, &mssql_target, true, Some(true), &missing_epoch),
        ] {
            assert_eq!(CollectionStop::from_error(&err.unwrap_err()), CollectionStop::InvalidPage);
        }
    }
}
