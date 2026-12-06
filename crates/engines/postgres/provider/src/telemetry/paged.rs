//! The native stream owns its session, connection generation, observed layout and paired source checks.
use super::{page_rows, snapshot_io::SnapshotIo, statement_profile};
use crate::native::{
    self,
    metadata::{self, Metadata},
};
use culprit_model::{Error, ErrorCode, Result, SharedResourceIdentity};
use culprit_pgwire_host::ReadSession;
use culprit_postgres_knowledge::paged_capture::{PageHeader, PageRead as Recipe, PageRow};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, CollectionTarget, SourcePartition, SourceShutdown,
};
use culprit_read::{
    ClientReadMetrics, NativePagedCapture, NativeProfileGuard, ReadBatch, SnapshotRecheck, SnapshotScope,
};
pub struct PostgresSnapshotReader<R = ReadSession> {
    pub(super) owner: culprit_model::ResolvedEngine,
    pub(super) io: R,
    pub(super) subject: CollectionSubject,
    pub(super) required_major: Option<u32>,
    pub(super) budget: CollectionBudget,
    pub(super) recipe: Recipe,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) metadata: Option<Metadata>,
    pub(super) instance: Option<SharedResourceIdentity>,
    pub(super) memory_access: native::memory::Access,
    pub(super) rows_read: usize,
    pub(super) acquisition: Option<native::local_context::Context>,
    pub(super) generation: Option<u64>,
    pub(super) profile: Option<NativeProfileGuard>,
}
// Opening and closing identity checks around the ordinary four-statement snapshot.
const OWNER_BRACKETED_SNAPSHOT_QUERIES: u32 = 6;

impl PostgresSnapshotReader {
    pub(crate) fn new(
        connector: culprit_pgwire_host::Connector,
        recipe: Recipe,
        subject: CollectionSubject,
        budget: CollectionBudget,
        profile: Option<NativeProfileGuard>,
        required_major: Option<u32>,
    ) -> Self {
        let io = ReadSession::new(connector.clone(), budget.clone());
        let io = match &profile {
            Some(profile) => io.with_profile(profile.clone()),
            None => io,
        };
        Self {
            owner: connector.owner(),
            host: connector.host.clone(),
            port: connector.port,
            io,
            budget,
            recipe,
            metadata: None,
            instance: None,
            memory_access: native::memory::Access::Unsupported,
            rows_read: 0,
            acquisition: None,
            generation: None,
            subject,
            required_major,
            profile,
        }
    }
}

#[cfg(any(test, feature = "native-test-support"))]
impl<R> PostgresSnapshotReader<R> {
    pub fn from_fixture(
        io: R,
        recipe: Recipe,
        subject: CollectionSubject,
        budget: CollectionBudget,
        profile: Option<NativeProfileGuard>,
    ) -> Self {
        Self {
            owner: crate::native_owner(),
            io,
            recipe,
            subject,
            budget,
            profile,
            host: "fixture.invalid".into(),
            port: 5432,
            metadata: None,
            instance: None,
            memory_access: native::memory::Access::Unsupported,
            rows_read: 0,
            acquisition: None,
            generation: None,
            required_major: None,
        }
    }
    pub fn fixture_io(&self) -> &R {
        &self.io
    }
    pub fn fixture_io_mut(&mut self) -> &mut R {
        &mut self.io
    }
    pub fn select_fixture(&mut self, recipe: Recipe, profile: Option<NativeProfileGuard>) {
        self.recipe = recipe;
        self.profile = profile;
    }
}
impl<R: SnapshotIo> PostgresSnapshotReader<R> {
    async fn snapshot_metadata(&mut self) -> Result<Metadata> {
        match self.recipe {
            Recipe::Replication => metadata::activity(&mut self.io, &self.host, self.port).await,
            Recipe::Operational => metadata::operational(&mut self.io, &self.host, self.port).await,
            _ => metadata::read(&mut self.io, &self.host, self.port).await,
        }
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
    fn check_profile(&self) -> Result<()> {
        let current = self.io.connection_generation();
        if let Some(profile) = &self.profile {
            profile.check_connection(current)?;
        }
        if self.generation.is_some_and(|original| current != Some(original)) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }
}
#[async_trait::async_trait]
impl<R: SnapshotIo> NativePagedCapture for PostgresSnapshotReader<R> {
    type Row = PageRow;
    type Header = PageHeader;
    type Settings = u32;
    type Work = ClientReadMetrics;
    fn check_lifetime(&self) -> Result<()> {
        self.check_profile()
    }
    async fn describe(&mut self) -> Result<PageHeader> {
        self.check_profile()?;
        let opening = self.io.connection_generation();
        let meta = self.snapshot_metadata().await?;
        let acquisition = if let Some(profile) = &self.profile {
            self.verify_profile_native(&meta)?;
            let generation = self
                .io
                .connection_generation()
                .filter(|generation| *generation > 0)
                .ok_or_else(|| CollectionStop::SourceChanged.error())?;
            if opening.is_some_and(|original| original != generation) {
                return Err(CollectionStop::SourceChanged.error());
            }
            self.generation = Some(generation);
            let owner = native::local_context::Context::observe(&mut self.io, &meta)
                .await?
                .ok_or_else(|| CollectionStop::SourceChanged.error())?;
            self.check_profile()?;
            profile.bind_native(&owner.read_context()?, self.io.connection_generation())?;
            Some(owner)
        } else if self.budget.max_queries >= OWNER_BRACKETED_SNAPSHOT_QUERIES
            && (matches!(self.recipe, Recipe::Replication)
                || matches!(self.recipe, Recipe::Statements | Recipe::Definitions)
                    && native::statements::validate_guarded_counters(&meta, statement_profile::MAX_NATIVE_ENTRIES)
                        .is_ok())
        {
            let generation = self.io.connection_generation().filter(|generation| *generation > 0);
            if let (Some(original), Some(current)) = (opening, generation)
                && original != current
            {
                return Err(CollectionStop::SourceChanged.error());
            }
            let observed = native::local_context::Context::observe(&mut self.io, &meta).await?;
            if observed.is_some() {
                self.generation = generation;
                self.check_profile()?;
            }
            observed
        } else {
            None
        };
        let instance = if matches!(self.recipe, Recipe::InstanceOperational) {
            Some(native::instance::read(&mut self.io, meta.version).await?.identity)
        } else {
            None
        };
        let target = instance.clone().map(CollectionTarget::Shared).unwrap_or_else(|| meta.database.clone().into());
        if !self.subject.accepts(&target) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let memory_access = if matches!(self.recipe, Recipe::InstanceOperational) {
            native::memory::access(&mut self.io, meta.version).await?
        } else {
            native::memory::Access::Unsupported
        };
        // Validate native support and permissions before admitting the statistics statement.
        page_rows::query(self.recipe, &meta, &self.budget, memory_access, self.owner.spec())?;
        if matches!(self.recipe, Recipe::Replication | Recipe::Cleanup) && !meta.full_visibility {
            return Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")));
        }
        let io = &mut self.io;
        if matches!(self.recipe, Recipe::Catalog(native::catalog::Kind::Statistics))
            && !native::catalog::statistics_visible(move |sql, limit| async move {
                crate::read::QueryRead::query(io, &sql, limit).await
            })
            .await?
        {
            return Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")));
        }
        let execution = acquisition.as_ref().map(native::local_context::Context::read_context).transpose()?;
        let header = PageHeader {
            partition: if matches!(self.recipe, Recipe::Statements | Recipe::Definitions | Recipe::Replication) {
                execution.as_ref().map_or(SourcePartition::Target, |execution| execution.partition.clone())
            } else if let Some(owner) = &instance {
                SourcePartition::InstanceLocal { member: Some(owner.clone()), epoch: Some(meta.activity_epoch()) }
            } else {
                SourcePartition::Target
            },
            target,
            read: self.recipe,
            database_oid: meta.database_oid_string(),
            version: meta.version,
            standby: meta.standby,
            sources: page_rows::sources(self.recipe, &meta),
            execution,
            observed_from: meta.at.clone(),
            owner: self.owner,
            max_sql_bytes: self.budget.max_sql_bytes as usize,
        };
        self.instance = instance;
        self.memory_access = memory_access;
        self.metadata = Some(meta);
        self.acquisition = acquisition;
        Ok(header)
    }
    async fn begin(&mut self) -> Result<()> {
        self.check_profile()?;
        let meta = self.metadata.as_ref().ok_or_else(native::invalid)?;
        let query = page_rows::query(self.recipe, meta, &self.budget, self.memory_access, self.owner.spec())?;
        let parameter = matches!(self.recipe, Recipe::Settings).then(native::settings::capture_parameter);
        self.io.begin_stream(&query, self.budget.max_snapshot_rows as usize + 1, parameter).await
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<PageRow>> {
        self.check_profile()?;
        let batch = self.io.next_batch().await?;
        self.check_profile()?;
        if matches!(self.recipe, Recipe::Catalog(_) | Recipe::Replication) {
            self.rows_read += batch.rows.len();
            culprit_pgwire_host::read::check_declaration_limit(self.rows_read, self.budget.max_snapshot_rows as usize)?;
        }
        let meta = self.metadata.as_ref().ok_or_else(native::invalid)?;
        let rows = batch
            .rows
            .iter()
            .map(|row| {
                page_rows::decode(
                    self.recipe,
                    row,
                    meta,
                    &self.budget,
                    self.owner.grammar(),
                    self.acquisition.is_some(),
                )
            })
            .collect::<Result<_>>()?;
        Ok(ReadBatch { rows, complete: batch.complete })
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<u32>> {
        self.check_profile()?;
        let after = self.snapshot_metadata().await?;
        let before = self.metadata.as_ref().ok_or_else(native::invalid)?;
        let same_metadata = if matches!(self.recipe, Recipe::Replication) {
            before.same_replication_source(&after)
        } else {
            before.same_source(&after)
        };
        if self.acquisition.is_some() && !same_metadata {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.check_profile()?;
        let same_instance = match &self.instance {
            Some(before) => native::instance::read(&mut self.io, after.version).await?.identity == *before,
            None => true,
        };
        let complete_scope = if matches!(self.recipe, Recipe::Catalog(native::catalog::Kind::Statistics)) {
            let io = &mut self.io;
            native::catalog::statistics_visible(move |sql, limit| async move {
                crate::read::QueryRead::query(io, &sql, limit).await
            })
            .await?
        } else {
            true
        };
        let memory_after = if matches!(self.recipe, Recipe::InstanceOperational) {
            native::memory::access(&mut self.io, after.version).await?
        } else {
            native::memory::Access::Unsupported
        };
        let execution = if let Some(owner) = &self.acquisition {
            let context = native::local_context::complete_observed(&mut self.io, before, Some(owner), &after)
                .await?
                .ok_or_else(|| CollectionStop::SourceChanged.error())?
                .context;
            if let Some(profile) = &self.profile {
                profile.verify_final(&context, self.io.connection_generation())?;
            }
            Some(Box::new(context))
        } else {
            None
        };
        let observed_until = execution.as_ref().map_or(after.at.clone(), |context| context.observed_until.clone());
        Ok(SnapshotRecheck {
            settings_context: self
                .acquisition
                .as_ref()
                .filter(|_| matches!(self.recipe, Recipe::Settings))
                .map(|_| after.version),
            execution,
            unchanged: same_metadata && same_instance,
            observed_until,
            scopes: page_rows::sources(self.recipe, before)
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
                    let recovery_scope = !matches!(self.recipe, Recipe::Cleanup)
                        || culprit_postgres_knowledge::retention::read::scope_complete(&source, before.standby);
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
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
