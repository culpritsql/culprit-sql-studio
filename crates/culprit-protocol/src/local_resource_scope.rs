//! A qualified database resource execution scope, independent of global identity.

use crate::{
    CollectionTarget, NativeReadContext, SourcePartition,
    source_read::{SameAs, WithoutStart},
};
use culprit_model::{Result, SharedResourceKind, coverage::HiddenStart};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A local database/process epoch is sufficient for local resources. It does not become a globally
/// portable database incarnation, a historical Query Store executor or a shared tempdb owner.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct LocalResourceReadScope {
    pub target: culprit_model::DatabaseIdentity,
    pub partition: SourcePartition,
    /// `None` for a node of a cluster in which every node writes. Its engine has to declare that with the question.
    pub database_writable: Option<bool>,
    /// Only for a server that hides when it was started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub without_start: Option<WithoutStart>,
}
impl LocalResourceReadScope {
    /// The place of a read that says which run of the server answered.
    pub fn from_context(context: &NativeReadContext) -> Result<Self> {
        if !context.has_qualified_local_owner() {
            return Err(culprit_model::locate_error!(crate::invalid_page()));
        }
        Self::for_question(SameAs::Run, context)
    }
    /// The place of a question. A server that hides its start has one too, and then the place says what an answer has to
    /// show instead. The server has to say in which role it is: after a failover it can hold a copy that nobody may write to.
    pub fn for_question(needs: SameAs, context: &NativeReadContext) -> Result<Self> {
        Self::on_server(needs, context, context.database_writable.is_some())
    }
    /// A node of a cluster in which every node writes, so it has no role. The context alone can't tell that from a role
    /// that nobody recorded, so only a question whose engine declares it goes there.
    pub fn of_a_node(needs: SameAs, context: &NativeReadContext) -> Result<Self> {
        let is_node = matches!(&context.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
            if member.kind == SharedResourceKind::Node);
        Self::on_server(needs, context, is_node && context.database_writable.is_none())
    }
    fn on_server(needs: SameAs, context: &NativeReadContext, is_known: bool) -> Result<Self> {
        let CollectionTarget::Database(target) = &context.target else {
            return Err(culprit_model::locate_error!(crate::invalid_page()));
        };
        let value = Self {
            target: target.clone(),
            partition: context.partition.clone(),
            database_writable: context.database_writable,
            without_start: WithoutStart::of(needs, context)?,
        };
        if !is_known || !context.is_valid() || !value.is_valid() {
            return Err(culprit_model::locate_error!(crate::invalid_page()));
        }
        Ok(value)
    }
    pub fn is_valid(&self) -> bool {
        let target = CollectionTarget::Database(self.target.clone());
        target.is_valid()
            && self.partition.is_valid_for(&target)
            && WithoutStart::completes(self.without_start.as_ref(), &self.partition)
            && (self.partition != SourcePartition::Target
                || self.database_writable == Some(true) && self.target.incarnation.is_some())
    }
    /// Whether the original read only says which database it was. Then an answer says no more about its place either.
    pub fn names_only_its_database(&self) -> bool {
        self.partition == SourcePartition::Target
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(crate::invalid_page()));
        }
        let tag = crate::database_resource_id(&self.target)?;
        crate::capture_digest(&("local-resource-read-scope-v1", tag, &self.partition, self.database_writable))
    }
    /// Whether a read is at this place. If the server hides its start, that alone doesn't say that it's the same run, so an
    /// answer needs [`Self::accepts_answer`].
    pub fn is_place_of(&self, context: &NativeReadContext) -> bool {
        context.partition == self.partition
            && self.matches_original_context(context)
            && context.database_writable.is_some() == self.database_writable.is_some()
    }
    /// Whether this read, which said this about its start, can answer the question.
    pub fn accepts_answer(&self, context: &NativeReadContext, start: Option<&HiddenStart>) -> bool {
        self.check_answer(context, start).is_ok()
    }
    /// The same, and why it can't.
    pub fn check_answer(&self, context: &NativeReadContext, start: Option<&HiddenStart>) -> Result<()> {
        WithoutStart::check(self.without_start.as_ref(), self.is_place_of(context), start)
    }
    /// Whether a question about this earlier reading can be answered here. After a failover the same server can still
    /// be there, but its answer would be about another role. Not every reading records the role. Then nothing is known
    /// against the answer.
    pub fn matches_original_context(&self, context: &NativeReadContext) -> bool {
        self.is_valid()
            && context.is_valid()
            && context.target.same_resource(&CollectionTarget::Database(self.target.clone()))
            && (context.partition == self.partition || self.has_what_was_kept(context))
            && context.database_writable.is_none_or(|writable| Some(writable) == self.database_writable)
    }
    /// Whether the earlier reading only said that it had what the database keeps, and the server that takes its writes is
    /// here. One alone does that, so it has the same rows.
    fn has_what_was_kept(&self, earlier: &NativeReadContext) -> bool {
        self.without_start == Some(WithoutStart::SameDatabase)
            && self.database_writable == Some(true)
            && earlier.names_only_its_database()
            && earlier.database_writable == Some(true)
    }
}
