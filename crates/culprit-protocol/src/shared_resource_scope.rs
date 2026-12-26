//! The place of a read about a whole server or a pool.

use crate::{CollectionTarget, NativeReadContext, SourcePartition, invalid_page};
use culprit_model::{EngineId, OwnerVisitor, OwnerWalkResult, Result, SharedResourceIdentity, SharedResourceKind};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A whole server or a pool that a read is about. The server that answers has to be the one of the original row, in the
/// same run since its start. Neither the name of a database nor a route says that.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, validate = Self::validate_admission)]
pub struct SharedResourceReadScope {
    pub target: SharedResourceIdentity,
    pub partition: SourcePartition,
}

impl SharedResourceReadScope {
    fn validate_admission(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }

    pub fn from_context(context: &NativeReadContext) -> Result<Self> {
        let CollectionTarget::Shared(target) = &context.target else {
            return Err(culprit_model::locate_error!(invalid_page()));
        };
        let scope = Self { target: target.clone(), partition: context.partition.clone() };
        // A server has no role. A pool's poll names the one of the database that it was read in, and that says nothing
        // about the pool.
        let has_role = context.database_writable.is_some() && target.kind != SharedResourceKind::Pool;
        if !context.has_qualified_local_owner() || has_role || !scope.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(scope)
    }

    pub fn is_valid(&self) -> bool {
        self.target.is_valid()
            && self.partition.is_valid_for(&CollectionTarget::Shared(self.target.clone()))
            && matches!(&self.partition,
                SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) } if member == &self.target)
    }

    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        self.is_valid() && Self::from_context(context).is_ok_and(|actual| actual == *self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::NativeIdentity;

    fn read(kind: SharedResourceKind, start: &str, database_writable: Option<bool>) -> NativeReadContext {
        let server = SharedResourceIdentity {
            engine: EngineId::from_static("primary"),
            kind,
            namespace: NativeIdentity::new("cluster"),
            native: NativeIdentity::new("member"),
        };
        NativeReadContext {
            target: CollectionTarget::Shared(server.clone()),
            partition: SourcePartition::InstanceLocal { member: Some(server), epoch: Some(start.into()) },
            observed_from: "2026-12-26T12:00:00Z".into(),
            observed_until: "2026-12-26T12:00:01Z".into(),
            database_writable,
        }
    }

    #[test]
    fn a_server_that_was_started_again_does_not_answer_for_the_run_before() {
        let asked = read(SharedResourceKind::Instance, "first start", None);
        let scope = SharedResourceReadScope::from_context(&asked).unwrap();
        assert!(scope.matches_context(&asked));
        let restarted = read(SharedResourceKind::Instance, "second start", None);
        assert!(SharedResourceReadScope::from_context(&restarted).is_ok() && !scope.matches_context(&restarted));
    }

    /// The role belongs to a database. A server that gets one was mixed up with it.
    #[test]
    fn a_server_has_no_role_and_that_of_a_database_says_nothing_about_its_pool() {
        for role in [Some(true), Some(false)] {
            assert!(SharedResourceReadScope::from_context(&read(SharedResourceKind::Instance, "start", role)).is_err());
            assert!(SharedResourceReadScope::from_context(&read(SharedResourceKind::Pool, "start", role)).is_ok());
        }
    }

    #[test]
    fn another_member_can_not_answer_for_the_server() {
        let mut other = read(SharedResourceKind::Instance, "start", None);
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut other.partition else { panic!() };
        member.native = NativeIdentity::new("another member");
        assert!(SharedResourceReadScope::from_context(&other).is_err());
    }
}
