//! A qualified database resource execution scope, independent of global identity.

use crate::{CollectionTarget, NativeReadContext, SourcePartition};
use culprit_model::Result;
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
    pub database_writable: bool,
}
impl LocalResourceReadScope {
    pub fn from_context(context: &NativeReadContext) -> Result<Self> {
        let CollectionTarget::Database(target) = &context.target else {
            return Err(culprit_model::locate_error!(crate::invalid_page()));
        };
        let value = Self {
            target: target.clone(),
            partition: context.partition.clone(),
            database_writable: context
                .database_writable
                .ok_or_else(|| culprit_model::locate_error!(crate::invalid_page()))?,
        };
        if !context.has_qualified_local_owner() || !value.is_valid() {
            return Err(culprit_model::locate_error!(crate::invalid_page()));
        }
        Ok(value)
    }
    pub fn is_valid(&self) -> bool {
        qualified_database_partition(&self.target, &self.partition)
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(crate::invalid_page()));
        }
        let tag = crate::database_resource_id(&self.target)?;
        crate::capture_digest(&("local-resource-read-scope-v1", tag, &self.partition, self.database_writable))
    }
    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        self.matches_original_context(context) && context.database_writable == Some(self.database_writable)
    }
    /// Historical updateability stays independently recorded/unknown. Only the new source execution requires
    /// its own known current role; an earlier role never grants or denies that new execution by itself.
    pub fn matches_original_context(&self, context: &NativeReadContext) -> bool {
        self.is_valid()
            && context.has_qualified_local_owner()
            && context.target.same_resource(&CollectionTarget::Database(self.target.clone()))
            && context.partition == self.partition
    }
}

fn qualified_database_partition(database: &culprit_model::DatabaseIdentity, partition: &SourcePartition) -> bool {
    let target = CollectionTarget::Database(database.clone());
    target.is_valid()
        && partition.is_valid_for(&target)
        && matches!(partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
        && partition.is_qualified()
}
