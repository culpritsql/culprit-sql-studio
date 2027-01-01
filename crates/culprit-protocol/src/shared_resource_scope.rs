//! The place of a read about a whole server or a pool.

use crate::{
    CollectionTarget, NativeReadContext, SourcePartition, invalid_page,
    source_read::{SameAs, WithoutStart},
};
use culprit_model::{
    EngineId, OwnerVisitor, OwnerWalkResult, Result, SharedResourceIdentity, SharedResourceKind, coverage::HiddenStart,
};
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
    /// Only for a server that hides when it was started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub without_start: Option<WithoutStart>,
}

impl SharedResourceReadScope {
    fn validate_admission(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }

    /// The place of a read that says which run of the server answered.
    pub fn from_context(context: &NativeReadContext) -> Result<Self> {
        if !context.has_qualified_local_owner() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Self::for_question(SameAs::Run, context)
    }

    /// The place of a question. A server that hides its start has one too, and then the place says what an answer has to
    /// show instead.
    pub fn for_question(needs: SameAs, context: &NativeReadContext) -> Result<Self> {
        let CollectionTarget::Shared(target) = &context.target else {
            return Err(culprit_model::locate_error!(invalid_page()));
        };
        let without_start = WithoutStart::of(needs, context)?;
        let scope = Self { target: target.clone(), partition: context.partition.clone(), without_start };
        // A server has no role. A pool's poll names the one of the database that it was read in, and that says nothing
        // about the pool.
        let has_role = context.database_writable.is_some() && target.kind != SharedResourceKind::Pool;
        if !context.is_valid() || has_role || !scope.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(scope)
    }

    pub fn is_valid(&self) -> bool {
        self.target.is_valid()
            && self.partition.is_valid_for(&CollectionTarget::Shared(self.target.clone()))
            && self.partition.member() == Some(&self.target)
            && WithoutStart::completes(self.without_start.as_ref(), &self.partition)
    }

    /// Whether a read is at this place. If the server hides its start, that alone doesn't say that it's the same run, so an
    /// answer needs [`Self::accepts_answer`].
    pub fn is_place_of(&self, context: &NativeReadContext) -> bool {
        self.is_valid()
            && Self::for_question(SameAs::Run, context)
                .is_ok_and(|actual| actual.target == self.target && actual.partition == self.partition)
    }

    /// Whether this read, which said this about its start, can answer the question.
    pub fn accepts_answer(&self, context: &NativeReadContext, start: Option<&HiddenStart>) -> bool {
        self.check_answer(context, start).is_ok()
    }
    /// The same, and why it can't.
    pub fn check_answer(&self, context: &NativeReadContext, start: Option<&HiddenStart>) -> Result<()> {
        WithoutStart::check(self.without_start.as_ref(), self.is_place_of(context), start)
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
        assert!(scope.accepts_answer(&asked, None));
        let restarted = read(SharedResourceKind::Instance, "second start", None);
        assert!(SharedResourceReadScope::from_context(&restarted).is_ok() && !scope.accepts_answer(&restarted, None));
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
