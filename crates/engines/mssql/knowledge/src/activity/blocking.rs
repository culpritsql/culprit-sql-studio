//! Native coordinates selected from a blocking parent and the completed bounded follow-up.
use super::MssqlActivityPoint;
use culprit_model::Result;
use culprit_protocol::collector_fleet::MissingIdentity;
use culprit_protocol::{CollectionStop, CollectionTarget, SourcePartition, activity::ACTIVITY_SESSIONS_SOURCE};

mod lookup;
pub mod statements;
pub use lookup::BlockingLookup;
pub(crate) use statements::{accepts, accepts_focus};

pub const SOURCE: &str = "mssql-blocking";

/// A chain needs a server that is known, and sessions that can be told apart. The poll was about one of its databases, or
/// about the whole server. A database can be on a copy that only can be read: there the queries hold up the thread that
/// applies the changes of the primary. A server that hides its start has the right that is missing named by the read.
pub fn validate_blocking_focus(
    has_others_to_ask_about: bool,
    source: &str,
    target: &CollectionTarget,
    has_session_generation_authority: bool,
    database_writable: Option<bool>,
    partition: &SourcePartition,
) -> Result<()> {
    if !has_others_to_ask_about
        || source != ACTIVITY_SESSIONS_SOURCE
        || target.engine() != crate::ID
        || !has_session_generation_authority
        || database_writable.is_some() != target.database().is_some()
        || matches!(target, CollectionTarget::ConfiguredConnection(_))
        || !(partition.is_qualified()
            || target.database().is_some() && partition.hidden_part() == Some(MissingIdentity::Epoch))
    {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(())
}

pub type BlockingRead = culprit_protocol::activity::NativeBlockingRead<MssqlActivityPoint>;

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, EngineId, NativeIdentity, SharedResourceIdentity, SharedResourceKind};

    #[test]
    fn a_chain_needs_a_known_server_and_says_whether_it_takes_writes() {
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

        // Without the start the read refuses the question itself, because only the read knows the missing right.
        for partition in [&qualified, &missing_epoch, &SourcePartition::Target] {
            for writable in [true, false] {
                let read = (ACTIVITY_SESSIONS_SOURCE, Some(writable), partition);
                assert!(
                    validate_blocking_focus(true, read.0, &mssql_target, true, read.1, read.2).is_ok(),
                    "{writable}"
                );
            }
        }
        for err in [
            validate_blocking_focus(false, ACTIVITY_SESSIONS_SOURCE, &mssql_target, true, Some(true), &qualified),
            validate_blocking_focus(true, "other-source", &mssql_target, true, Some(true), &qualified),
            validate_blocking_focus(true, ACTIVITY_SESSIONS_SOURCE, &other_target, true, Some(true), &qualified),
            validate_blocking_focus(true, ACTIVITY_SESSIONS_SOURCE, &mssql_target, false, Some(true), &qualified),
            validate_blocking_focus(true, ACTIVITY_SESSIONS_SOURCE, &mssql_target, true, None, &qualified),
            validate_blocking_focus(true, ACTIVITY_SESSIONS_SOURCE, &mssql_target, true, Some(true), &missing_member),
        ] {
            assert_eq!(CollectionStop::from_error(&err.unwrap_err()), CollectionStop::InvalidPage);
        }
    }
}
