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
        serde_json::to_vec(&("local-resource-read-scope-v1", tag, &self.partition, self.database_writable))
            .map(|wire| culprit_model::plan::digest(&wire))
            .map_err(|_| culprit_model::locate_error!(crate::invalid_page()))
    }
    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        self.matches_original_context(context) && context.database_writable == Some(self.database_writable)
    }
    /// Historical updateability stays independently recorded/unknown. Only the new source execution requires
    /// its own known current role; an earlier role never grants or denies that new execution by itself.
    pub fn matches_original_context(&self, context: &NativeReadContext) -> bool {
        self.is_valid()
            && context.has_qualified_local_owner()
            && context.target.database() == Some(&self.target)
            && context.partition == self.partition
    }
}

/// Native updateability qualifies this exact execution expectation. It names neither a replica role nor a
/// query/execution population, and cannot supply a member or process identity that the source did not report.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct NativeSourceReadScope {
    pub target: culprit_model::DatabaseIdentity,
    pub partition: SourcePartition,
    pub database_writable: bool,
}
impl NativeSourceReadScope {
    pub fn from_context(context: &NativeReadContext) -> Result<Self> {
        let local = LocalResourceReadScope::from_context(context)?;
        let value =
            Self { target: local.target, partition: local.partition, database_writable: local.database_writable };
        if !value.has_incarnation() {
            return Err(culprit_model::locate_error!(crate::invalid_page()));
        }
        Ok(value)
    }
    fn has_incarnation(&self) -> bool {
        self.target.incarnation.as_ref().is_some_and(|identity| !identity.is_empty())
    }
    pub fn is_valid(&self) -> bool {
        self.has_incarnation() && qualified_database_partition(&self.target, &self.partition)
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(crate::invalid_page()));
        }
        let target = crate::database_resource_id(&self.target)?;
        serde_json::to_vec(&("native-source-read-scope-v1", target, &self.partition, self.database_writable))
            .map(|wire| culprit_model::plan::digest(&wire))
            .map_err(|_| culprit_model::locate_error!(crate::invalid_page()))
    }
    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        Self::from_context(context).is_ok_and(|actual| {
            self.matches_target(&context.target)
                && self.partition == actual.partition
                && self.database_writable == actual.database_writable
        })
    }
    pub fn matches_target(&self, target: &CollectionTarget) -> bool {
        self.is_valid() && target.same_resource(&CollectionTarget::Database(self.target.clone()))
    }
}
fn qualified_database_partition(database: &culprit_model::DatabaseIdentity, partition: &SourcePartition) -> bool {
    let target = CollectionTarget::Database(database.clone());
    target.is_valid()
        && partition.is_valid_for(&target)
        && matches!(partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
        && partition.is_qualified()
}
