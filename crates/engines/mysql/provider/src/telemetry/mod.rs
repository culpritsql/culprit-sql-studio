//! Thin native recipes over the shared snapshot lifecycle. No archive, scheduler or destination ownership.
mod activity;
mod blocking;
#[cfg(feature = "native-test-support")]
pub use blocking::acquire_blocking_fixture;
mod events;
pub(crate) mod native_failures;
#[cfg(test)]
mod native_tests;
use culprit_mysql_knowledge::reads::capture::{
    paged::{Availability, PagedRead, Recipe},
    recipes,
};
mod resources;
mod runtime_distributions;
mod session_memory;
mod settings_profile;
mod snapshot_io;
mod thread_pool;
use crate::{
    connect::{Connector, Scope},
    native::{
        self,
        metadata::{self, Metadata},
    },
    read::ReadSession,
    rows::Rec,
};
use culprit_model::{Error, ErrorCode, Result};
use culprit_mysql_knowledge::paged_capture::{
    MysqlPagedHeader, MysqlSettingsFrame, MysqlSnapshotKind, MysqlSnapshotRow,
};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_read::{ClientReadMetrics, NativePagedCapture, ReadBatch, SnapshotRecheck, SnapshotRecord, SnapshotScope};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};

pub type FrozenReader = Box<
    dyn culprit_read::NativeFrozenCapture<
            Frame = culprit_mysql_knowledge::frozen_capture::FrozenCapture,
            Work = culprit_read::ClientReadMetrics,
        >,
>;

pub type PagedReader = Box<
    dyn NativePagedCapture<
            Header = MysqlPagedHeader,
            Row = SnapshotRecord<MysqlSnapshotRow>,
            Settings = MysqlSettingsFrame,
            Work = ClientReadMetrics,
        >,
>;

pub enum MysqlNativeSource {
    Frozen(FrozenReader),
    Paged(PagedReader),
}

pub(crate) fn open_capture(
    connector: Arc<Connector>,
    selection: culprit_mysql_knowledge::read_request::CaptureSelection,
    budget: &CollectionBudget,
) -> Result<MysqlNativeSource> {
    use culprit_mysql_knowledge::{read_request::CaptureSelection, resource_discovery::InstanceRead};

    let reader = match selection {
        CaptureSelection::Activity => activity::native_source(connector, budget),
        CaptureSelection::DeadlockHistory { from, until } => events::native_source(connector, budget, from, until),
        CaptureSelection::Blocking(request) => blocking::native_source(connector, *request, budget),
        CaptureSelection::CurrentRequestWork(request) => crate::progress::native_source(connector, *request, budget),
        CaptureSelection::RuntimeDistributions => runtime_distributions::source(connector, budget),
        CaptureSelection::Jobs => crate::jobs::source(connector, budget),
        CaptureSelection::Instance { identity, read } => match read {
            InstanceRead::NativeFailures => native_failures::source(connector, identity, budget),
            InstanceRead::SessionMemory => session_memory::source(connector, identity, budget),
            InstanceRead::GroupReplication => crate::group_replication::source(connector, identity, budget),
            InstanceRead::Galera => crate::galera::source(connector, identity, budget),
            InstanceRead::ThreadPool => thread_pool::source(connector, identity, budget)?,
        },
        CaptureSelection::Paged(kind) => {
            return Ok(MysqlNativeSource::Paged(paged_native_source(connector, kind, budget)));
        }
    };
    Ok(MysqlNativeSource::Frozen(reader))
}

pub(crate) fn recipes() -> Vec<culprit_mysql_knowledge::read_request::ReadDeclaration> {
    recipes::read_declarations()
}

fn paged_native_source(connector: Arc<Connector>, kind: MysqlSnapshotKind, budget: &CollectionBudget) -> PagedReader {
    Box::new(MysqlSnapshotReader {
        io: ReadSession::new(connector.clone(), budget.clone(), Scope::Server),
        connector,
        read: PagedRead::new(kind, budget),
        pending: VecDeque::new(),
        current: None,
        unavailable: BTreeMap::new(),
        not_applicable: BTreeSet::new(),
        generation: None,
    })
}

pub(crate) use resources::discover;
struct MysqlSnapshotReader<R = ReadSession> {
    io: R,
    connector: Arc<Connector>,
    read: PagedRead,
    pending: VecDeque<Recipe>,
    current: Option<Recipe>,
    unavailable: BTreeMap<String, ErrorCode>,
    not_applicable: BTreeSet<String>,
    generation: Option<u64>,
}
impl<R: snapshot_io::SnapshotIo> MysqlSnapshotReader<R> {
    fn check_held_profile(&self) -> Result<()> {
        self.connector.check_profile()?;
        let generation = self.io.snapshot_generation();
        if self.generation.is_some_and(|original| generation != Some(original)) {
            return Err(CollectionStop::SourceChanged.error());
        }
        if let Some(profile) = self.connector.profile() {
            profile.guard.check_connection(generation)?;
        }
        Ok(())
    }
}
#[async_trait::async_trait]
impl<R: snapshot_io::SnapshotIo> NativePagedCapture for MysqlSnapshotReader<R> {
    type Header = MysqlPagedHeader;
    type Row = SnapshotRecord<MysqlSnapshotRow>;
    type Settings = MysqlSettingsFrame;
    type Work = ClientReadMetrics;

    fn check_lifetime(&self) -> Result<()> {
        self.check_held_profile()
    }
    async fn describe(&mut self) -> Result<MysqlPagedHeader> {
        self.check_held_profile()?;
        let opening = self.io.connection_generation();
        let acquired = self.connector.profile().is_some();
        let meta = self.read.read_metadata(&mut self.io, self.connector.target(), acquired).await?;
        let execution = if acquired {
            if !matches!(self.read.recipes(), [Recipe::Settings]) {
                return Err(native::invalid());
            }
            settings_profile::verify_metadata(&meta, self.connector.profile())?;
            let generation = self
                .io
                .connection_generation()
                .filter(|generation| *generation > 0)
                .ok_or_else(|| CollectionStop::SourceChanged.error())?;
            if opening.is_some_and(|original| original != generation) {
                return Err(CollectionStop::SourceChanged.error());
            }
            let context = meta.activity_context(&meta)?;
            if !context.has_qualified_local_owner() {
                return Err(CollectionStop::SourceUnavailable.error());
            }
            self.connector.profile().ok_or_else(native::invalid)?.guard.bind_native(&context, Some(generation))?;
            self.generation = Some(generation);
            self.check_held_profile()?;
            Some(context)
        } else if self.read.binds_instance_owner() && meta.member.is_some() && self.io.connection_generation().is_some()
        {
            self.generation = self.io.connection_generation();
            if opening.is_some() && opening != self.generation {
                return Err(CollectionStop::SourceChanged.error());
            }
            Some(meta.activity_context(&meta)?)
        } else {
            None
        };
        self.read.describe(&mut self.io, meta, execution, acquired).await
    }
    async fn begin(&mut self) -> Result<()> {
        self.check_held_profile()?;
        let meta = self.read.metadata()?;
        for &recipe in self.read.recipes() {
            match recipe.availability(meta) {
                Availability::Available => self.pending.push_back(recipe),
                Availability::NotApplicable => {
                    self.not_applicable.insert(recipe.source().into());
                }
                Availability::Unavailable(code) => {
                    self.unavailable.insert(recipe.source().into(), code);
                }
            }
        }
        Ok(())
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<Self::Row>> {
        self.check_held_profile()?;
        loop {
            if self.current.is_none() {
                let recipe = self.pending.pop_front().ok_or_else(native::invalid)?;
                let statement = self.read.statement(recipe)?;
                self.io.begin_stream(&statement.sql, statement.parameters, statement.row_limit).await?;
                self.current = Some(recipe);
            }
            let recipe = self.current.ok_or_else(native::invalid)?;
            let mut batch = match self.io.next_batch().await {
                Ok(batch) => batch,
                Err(error) if recipe.accepts_partial(error.code) => {
                    self.unavailable.insert(recipe.source().into(), error.code);
                    self.current = None;
                    if self.pending.is_empty() {
                        return Ok(ReadBatch { rows: vec![], complete: true });
                    }
                    continue;
                }
                Err(error) => return Err(error),
            };
            if batch.complete {
                self.current = None;
                if !self.pending.is_empty() {
                    if batch.rows.is_empty() {
                        continue;
                    }
                    batch.complete = false;
                }
            }
            self.check_held_profile()?;
            let meta = self.read.metadata()?;
            let rows = batch
                .rows
                .iter()
                .map(|row| {
                    let record = self.read.decode(recipe, row, self.connector.owner.grammar())?;
                    Ok(SnapshotRecord {
                        source: recipe.source().into(),
                        record,
                        complete_scope: recipe.complete_scope(meta),
                    })
                })
                .collect::<Result<_>>()?;
            return Ok(ReadBatch { rows, complete: batch.complete });
        }
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Self::Settings>> {
        self.check_held_profile()?;
        let acquired = self.connector.profile().is_some();
        let after = self.read.read_metadata(&mut self.io, self.connector.target(), acquired).await?;
        self.check_held_profile()?;
        let before = self.read.metadata()?;
        let execution = if acquired {
            let context = before.activity_context(&after)?;
            self.connector
                .profile()
                .ok_or_else(native::invalid)?
                .guard
                .verify_final(&context, self.io.connection_generation())?;
            Some(Box::new(context))
        } else if self.read.binds_instance_owner() && self.generation.is_some() {
            Some(Box::new(before.activity_context(&after)?))
        } else {
            None
        };
        let recheck = self.read.recheck(&mut self.io, &after).await?;
        Ok(SnapshotRecheck {
            settings_context: acquired.then(|| MysqlSettingsFrame {
                flavor: after.connection.flavor,
                version: after.connection.version.clone(),
            }),
            execution,
            unchanged: recheck.unchanged,
            observed_until: after.connection.at,
            scopes: self
                .read
                .recipes()
                .iter()
                .map(|recipe| match self.unavailable.get(recipe.source()) {
                    Some(&error_code) => SnapshotScope::Unavailable { source: recipe.source().into(), error_code },
                    None if self.not_applicable.contains(recipe.source()) => {
                        SnapshotScope::NotApplicable { source: recipe.source().into() }
                    }
                    None => SnapshotScope::Available {
                        source: recipe.source().into(),
                        complete: recheck.complete && recipe.complete_scope(before),
                        error_code: None,
                    },
                })
                .collect(),
        })
    }
    fn query_count(&self) -> u32 {
        self.io.query_count()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.read_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
