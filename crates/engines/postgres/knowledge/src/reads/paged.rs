//! Select and authenticate a native page read on the session provided by the caller.
mod rows;
#[cfg(test)]
mod tests;
use super::{
    native::{
        self,
        metadata::{self, Metadata},
    },
    statement_profile,
};
use crate::paged_capture::{PageHeader, PageRead as Recipe, PageRow};
use crate::settings::cohort::PostgresSettingsContext;
use culprit_model::{Error, ErrorCode, ResolvedEngine, Result, SharedResourceIdentity};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, CollectionTarget, NativeReadContext, SnapshotRecheck,
    SnapshotScope, SourcePartition,
    text_query::{ArrayParameter, QueryRead, ReadBinding, Row, check_declaration_limit},
};

pub struct PageRequest {
    pub owner: ResolvedEngine,
    pub subject: CollectionSubject,
    pub required_major: Option<u32>,
    pub budget: CollectionBudget,
    pub recipe: Recipe,
    pub host: String,
    pub port: u16,
}

/// A single-use query selected from the observed server layout and visibility.
pub struct PageStatement {
    pub sql: String,
    pub limit: usize,
    pub parameter: Option<ArrayParameter>,
}

pub struct PageObservation {
    request: PageRequest,
    metadata: Metadata,
    instance: Option<SharedResourceIdentity>,
    memory_access: native::memory::Access,
    acquisition: Option<native::local_context::Context>,
    rows_read: usize,
}
// Opening and closing identity checks around the ordinary four-statement snapshot.
const OWNER_BRACKETED_SNAPSHOT_QUERIES: u32 = 6;

impl PageRequest {
    pub async fn metadata(&self, io: &mut impl QueryRead) -> Result<Metadata> {
        self.require_owner()?;
        match self.recipe {
            Recipe::Replication => metadata::activity(io, &self.host, self.port).await,
            Recipe::Operational => metadata::operational(io, &self.host, self.port).await,
            _ => metadata::read(io, &self.host, self.port).await,
        }
    }
    fn require_owner(&self) -> Result<()> {
        if self.owner.id() != crate::ID {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        Ok(())
    }

    fn settings(&self, version: u32) -> Option<PostgresSettingsContext> {
        matches!(self.recipe, Recipe::Settings).then(|| PostgresSettingsContext::new(version.to_string()))
    }

    fn verify_profile_native(&self, metadata: &Metadata) -> Result<()> {
        if metadata.version / 10_000 != 18 {
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
        }
        match self.recipe {
            Recipe::Settings => (),
            Recipe::Statements | Recipe::Definitions => {
                native::statements::validate_guarded_counters(metadata, statement_profile::MAX_NATIVE_ENTRIES)?
            }
            _ => return Err(native::invalid()),
        }
        if self.required_major.is_some_and(|major| metadata.version / 10_000 != major) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }

    fn brackets_owner(&self, meta: &Metadata) -> bool {
        self.budget.max_queries >= OWNER_BRACKETED_SNAPSHOT_QUERIES
            && (matches!(self.recipe, Recipe::Replication)
                || matches!(self.recipe, Recipe::Statements | Recipe::Definitions)
                    && native::statements::validate_guarded_counters(meta, statement_profile::MAX_NATIVE_ENTRIES)
                        .is_ok())
    }

    async fn acquire(
        &self,
        io: &mut impl QueryRead,
        meta: &Metadata,
        profile: Option<&dyn ReadBinding>,
    ) -> Result<Option<native::local_context::Context>> {
        if let Some(binding) = profile {
            binding.ensure_active()?;
            self.verify_profile_native(meta)?;
        } else if !self.brackets_owner(meta) {
            return Ok(None);
        }
        let opening = io.connection_generation();
        if profile.is_some() && opening.is_none_or(|generation| generation == 0) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let observed = native::local_context::Context::observe(io, meta).await?;
        if io.connection_generation() != opening {
            return Err(CollectionStop::SourceChanged.error());
        }
        if let Some(binding) = profile {
            let owner = observed.as_ref().ok_or_else(|| CollectionStop::SourceChanged.error())?;
            binding.bind_native(&owner.read_context()?, opening)?;
        }
        Ok(observed)
    }

    async fn statistics_visible(&self, io: &mut impl QueryRead) -> Result<bool> {
        if matches!(self.recipe, Recipe::Catalog(native::catalog::Kind::Statistics)) {
            native::catalog::statistics_visible(move |sql, limit| async move { io.query(&sql, limit).await }).await
        } else {
            Ok(true)
        }
    }

    async fn memory_access(&self, io: &mut impl QueryRead, version: u32) -> Result<native::memory::Access> {
        if matches!(self.recipe, Recipe::InstanceOperational) {
            native::memory::access(io, version).await
        } else {
            Ok(native::memory::Access::Unsupported)
        }
    }

    fn header(
        &self,
        meta: &Metadata,
        target: CollectionTarget,
        execution: Option<NativeReadContext>,
    ) -> Result<PageHeader> {
        Ok(PageHeader {
            partition: if matches!(self.recipe, Recipe::Statements | Recipe::Definitions | Recipe::Replication) {
                execution.as_ref().map_or(SourcePartition::Target, |execution| execution.partition.clone())
            } else if let CollectionTarget::Shared(owner) = &target {
                SourcePartition::InstanceLocal { member: Some(owner.clone()), epoch: Some(meta.activity_epoch()) }
            } else {
                SourcePartition::Target
            },
            database_oid: meta.database_oid_string(),
            postmaster_started_at: culprit_model::time::canonical_time(&meta.started_at)?,
            target,
            read: self.recipe,
            settings: self.settings(meta.version),
            standby: meta.standby,
            sources: rows::sources(self.recipe, meta),
            execution,
            observed_from: meta.at.clone(),
            owner: self.owner,
            max_sql_bytes: self.budget.max_sql_bytes as usize,
        })
    }

    pub async fn describe(
        self,
        io: &mut impl QueryRead,
        meta: Metadata,
        profile: Option<&dyn ReadBinding>,
    ) -> Result<(PageHeader, PageStatement, PageObservation)> {
        self.require_owner()?;
        let acquisition = self.acquire(io, &meta, profile).await?;
        let instance = if matches!(self.recipe, Recipe::InstanceOperational) {
            Some(native::instance::read(io, meta.version).await?.identity)
        } else {
            None
        };
        let target = instance.clone().map(CollectionTarget::Shared).unwrap_or_else(|| meta.database.clone().into());
        if !self.subject.accepts(&target) {
            return Err(CollectionStop::SourceChanged.error());
        }

        let memory_access = self.memory_access(io, meta.version).await?;
        let limit = self.budget.max_snapshot_rows as usize + 1;
        let sql = rows::query(self.recipe, &meta, &self.budget, memory_access, self.owner.spec(), limit)?;
        if (matches!(self.recipe, Recipe::Replication | Recipe::Cleanup) && !meta.full_visibility)
            || !self.statistics_visible(io).await?
        {
            return Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")));
        }
        let statement = PageStatement {
            sql,
            limit,
            parameter: matches!(self.recipe, Recipe::Settings).then(native::settings::capture_parameter),
        };
        let execution = acquisition.as_ref().map(native::local_context::Context::read_context).transpose()?;
        let header = self.header(&meta, target, execution)?;

        let observation =
            PageObservation { request: self, metadata: meta, instance, memory_access, acquisition, rows_read: 0 };
        Ok((header, statement, observation))
    }
}

impl PageObservation {
    pub async fn metadata(&self, io: &mut impl QueryRead) -> Result<Metadata> {
        self.request.metadata(io).await
    }

    pub fn decode(&mut self, rows: &[Row]) -> Result<Vec<PageRow>> {
        let request = &self.request;
        if matches!(request.recipe, Recipe::Catalog(_) | Recipe::Replication) {
            self.rows_read += rows.len();
            check_declaration_limit(self.rows_read, request.budget.max_snapshot_rows as usize)?;
        }
        rows.iter()
            .map(|row| {
                rows::decode(
                    request.recipe,
                    row,
                    &self.metadata,
                    &request.budget,
                    request.owner.grammar(),
                    self.acquisition.is_some(),
                )
            })
            .collect()
    }

    pub async fn recheck(
        &self,
        io: &mut impl QueryRead,
        after: Metadata,
    ) -> Result<SnapshotRecheck<PostgresSettingsContext>> {
        let before = &self.metadata;
        let recipe = self.request.recipe;
        let same_metadata = if matches!(recipe, Recipe::Replication) {
            before.same_replication_source(&after)
        } else {
            before.same_source(&after)
        };
        if self.acquisition.is_some() && !same_metadata {
            return Err(CollectionStop::SourceChanged.error());
        }
        let same_instance = match &self.instance {
            Some(before) => native::instance::read(io, after.version).await?.identity == *before,
            None => true,
        };

        let complete_scope = self.request.statistics_visible(io).await?;
        let memory_after = self.request.memory_access(io, after.version).await?;
        let execution = if let Some(owner) = &self.acquisition {
            let context = native::local_context::complete_observed(io, before, Some(owner), &after)
                .await?
                .ok_or_else(|| CollectionStop::SourceChanged.error())?
                .context;
            Some(Box::new(context))
        } else {
            None
        };
        let observed_until = execution.as_ref().map_or(after.at.clone(), |context| context.observed_until.clone());
        Ok(SnapshotRecheck {
            settings_context: self.acquisition.as_ref().and_then(|_| self.request.settings(after.version)),
            execution,
            unchanged: same_metadata && same_instance,
            observed_until,
            scopes: rows::sources(recipe, before)
                .into_iter()
                .map(|source| {
                    if source == native::memory::SOURCE_NAME {
                        return match self.memory_access {
                            native::memory::Access::Available => SnapshotScope::Available {
                                source,
                                complete: memory_after == native::memory::Access::Available,
                                error_code: (memory_after != native::memory::Access::Available)
                                    .then_some(ErrorCode::PermissionDenied),
                            },
                            native::memory::Access::Restricted => {
                                SnapshotScope::Unavailable { source, error_code: ErrorCode::PermissionDenied }
                            }
                            native::memory::Access::Unsupported => SnapshotScope::NotApplicable { source },
                        };
                    }
                    let recovery_scope = !matches!(recipe, Recipe::Cleanup)
                        || crate::retention::read::scope_complete(&source, before.standby);
                    SnapshotScope::Available {
                        source,
                        complete: complete_scope && recovery_scope,
                        error_code: if !recovery_scope {
                            Some(ErrorCode::Unsupported)
                        } else {
                            (!complete_scope).then_some(ErrorCode::PermissionDenied)
                        },
                    }
                })
                .collect(),
        })
    }
}
