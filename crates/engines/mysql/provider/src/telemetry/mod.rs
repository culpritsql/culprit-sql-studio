//! Thin native recipes over the shared snapshot lifecycle. No archive, scheduler or destination ownership.
mod activity;
mod blocking;
mod events;
pub(crate) mod native_failures;
#[cfg(test)]
mod native_tests;
mod recipes;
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
    vars::VariableSet,
};
use culprit_core::MeasurementScope;
use culprit_core::{Error, ErrorCode, Result, telemetry::*};
use culprit_mysql_knowledge::paged_capture::{
    MysqlPagedHeader, MysqlSettingsFrame, MysqlSnapshotKind, MysqlSnapshotRow,
};
use culprit_read::{ClientReadMetrics, NativePagedCapture, ReadBatch, SnapshotRecheck, SnapshotRecord, SnapshotScope};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};

#[derive(Clone, Copy)]
enum Recipe {
    Settings,
    Statements,
    Definitions,
    Replication,
    Catalog(native::catalog::Kind),
    Operational(native::operational::Kind),
}
impl Recipe {
    fn for_kind(kind: MysqlSnapshotKind) -> Self {
        match kind {
            MysqlSnapshotKind::Settings => Self::Settings,
            MysqlSnapshotKind::StatementCounters => Self::Statements,
            MysqlSnapshotKind::StatementDefinitions => Self::Definitions,
            MysqlSnapshotKind::Replication => Self::Replication,
            MysqlSnapshotKind::Catalog(kind) => Self::Catalog(kind),
            MysqlSnapshotKind::Cleanup => Self::Operational(native::operational::Kind::Transactions),
            MysqlSnapshotKind::Operational => Self::Operational(native::operational::Kind::Status),
        }
    }

    fn snapshot_kind(self) -> MysqlSnapshotKind {
        match self {
            Self::Settings => MysqlSnapshotKind::Settings,
            Self::Statements => MysqlSnapshotKind::StatementCounters,
            Self::Definitions => MysqlSnapshotKind::StatementDefinitions,
            Self::Replication => MysqlSnapshotKind::Replication,
            Self::Catalog(kind) => MysqlSnapshotKind::Catalog(kind),
            Self::Operational(native::operational::Kind::Transactions) => MysqlSnapshotKind::Cleanup,
            Self::Operational(_) => MysqlSnapshotKind::Operational,
        }
    }

    fn source(self) -> &'static str {
        match self {
            Self::Settings => VariableSet::Configuration.source(),
            Self::Replication => native::replication::SOURCE,
            Self::Statements | Self::Definitions => native::statements::SOURCE,
            Self::Catalog(kind) => kind.source(),
            Self::Operational(kind) => kind.source(),
        }
    }
    fn query(
        self,
        meta: &Metadata,
        layout: Option<&native::statements::Layout>,
        budget: &CollectionBudget,
    ) -> Result<String> {
        match self {
            Self::Settings => native::settings::query(meta.connection.flavor),
            Self::Replication => {
                Ok(native::replication::query(meta.connection.flavor, &meta.connection.version).into())
            }
            Self::Catalog(kind) => {
                Ok(kind.query(meta.connection.flavor, &meta.connection.version, budget.max_snapshot_rows as usize + 1))
            }
            Self::Operational(kind) => {
                Ok(kind.query(meta.connection.flavor, &meta.connection.version, budget.max_snapshot_rows as usize + 1))
            }
            Self::Statements | Self::Definitions => layout.ok_or_else(native::invalid)?.query(
                matches!(self, Self::Definitions),
                budget.max_snapshot_rows as usize + 1,
                budget.max_sql_bytes as usize,
            ),
        }
    }
    fn decode(
        self,
        row: &Rec,
        meta: &Metadata,
        layout: Option<&native::statements::Layout>,
        budget: &CollectionBudget,
        grammar: &culprit_model::GrammarProfile,
    ) -> Result<MysqlSnapshotRow> {
        let database = &meta.connection.database_name;
        let flavor = meta.connection.flavor;
        match self {
            Self::Catalog(kind) => native::catalog::retained(kind, row, database).map(MysqlSnapshotRow::Catalog),
            Self::Replication => native::replication::channel(row, flavor).map(MysqlSnapshotRow::Replication),
            Self::Operational(kind) => {
                kind.decode(row, database, flavor, meta.member.as_ref()).map(MysqlSnapshotRow::Operational)
            }
            Self::Statements => native::statements::counters(row, layout.ok_or_else(native::invalid)?, database)
                .map(MysqlSnapshotRow::StatementCounters),
            Self::Definitions => native::statements::definition(row, database, budget.max_sql_bytes as usize, grammar)
                .map(MysqlSnapshotRow::StatementDefinition),
            Self::Settings => native::settings::decode(row, flavor).map(MysqlSnapshotRow::Setting),
        }
    }
}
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

pub enum MysqlSource {
    Frozen { request: Box<CollectionRequest>, reader: FrozenReader },
    Paged { request: Box<CollectionRequest>, reader: PagedReader },
}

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

#[cfg(test)]
pub(crate) fn source(connector: Arc<Connector>, request: &CollectionRequest) -> Result<MysqlSource> {
    let (selected, request) = culprit_core::read_adapter::prepare_mysql_capture(request, &recipes(), || {
        crate::probe::database_of(&connector).map(drop)
    })?;
    Ok(MysqlSource::bind(open_capture(connector, selected, &request.budget)?, request))
}
pub(crate) fn profile_source(
    connector: Arc<Connector>,
    request: &CollectionRequest,
    selected: culprit_mysql_knowledge::read_request::ProfiledRead,
    profile: impl FnOnce() -> Result<crate::MysqlNativeProfile>,
) -> Result<MysqlSource> {
    use culprit_mysql_knowledge::read_request::ProfiledRead;
    match selected {
        ProfiledRead::Activity => activity::profile_source(connector, request, profile),
        ProfiledRead::DeadlockHistory => events::profile_source(connector, request, profile),
        ProfiledRead::Settings => settings_profile::source(connector, request, profile),
        ProfiledRead::Blocking => blocking::profile_source(connector, request, profile),
        ProfiledRead::MetadataLocks => blocking::metadata_profile_source(connector, request, profile),
        ProfiledRead::CurrentRequestWork => crate::progress::profile_source(connector, request, profile),
    }
}
pub(crate) fn recipes() -> Vec<culprit_mysql_knowledge::read_request::ReadDeclaration> {
    recipes::read_declarations()
}

fn snapshot_source(connector: Arc<Connector>, request: &CollectionRequest, recipe: Recipe) -> Result<MysqlSource> {
    request.subject.require_database()?;
    crate::probe::database_of(&connector)?;
    if !matches!(
        request.selection,
        CollectionSelection::Snapshot { source: None, focus: None, target: None, partition: None, .. }
    ) {
        return Err(culprit_read::invalid_source());
    }
    let reader = paged_native_source(connector, recipe.snapshot_kind(), &request.budget);
    Ok(MysqlSource::Paged { request: Box::new(request.clone()), reader })
}

fn paged_native_source(connector: Arc<Connector>, kind: MysqlSnapshotKind, budget: &CollectionBudget) -> PagedReader {
    let recipe = Recipe::for_kind(kind);
    Box::new(MysqlSnapshotReader {
        io: ReadSession::new(connector.clone(), budget.clone(), Scope::Server),
        connector,
        declared: if matches!(recipe, Recipe::Operational(native::operational::Kind::Status)) {
            native::operational::ALL.iter().copied().map(Recipe::Operational).collect()
        } else if matches!(recipe, Recipe::Catalog(native::catalog::Kind::Statistics)) {
            vec![recipe, Recipe::Catalog(native::catalog::Kind::Histograms)]
        } else {
            vec![recipe]
        },
        pending: VecDeque::new(),
        current: None,
        reading: false,
        unavailable: BTreeMap::new(),
        not_applicable: BTreeSet::new(),
        metadata: None,
        layout: None,
        budget: budget.clone(),
        generation: None,
    })
}

pub(crate) use resources::discover;
struct MysqlSnapshotReader<R = ReadSession> {
    io: R,
    connector: Arc<Connector>,
    declared: Vec<Recipe>,
    pending: VecDeque<Recipe>,
    current: Option<Recipe>,
    reading: bool,
    unavailable: BTreeMap<String, ErrorCode>,
    not_applicable: BTreeSet<String>,
    metadata: Option<Metadata>,
    layout: Option<native::statements::Layout>,
    budget: CollectionBudget,
    generation: Option<u64>,
}
impl<R: snapshot_io::SnapshotIo> MysqlSnapshotReader<R> {
    fn binds_instance_owner(&self) -> bool {
        // Setup, native metadata at both ends and the data read. Digest captures also recheck
        // their Performance Schema layout. Smaller budgets can still return raw observations.
        const CHANNEL_QUERIES: u32 = 17;
        const DIGEST_QUERIES: u32 = 24;
        let required = match self.declared.as_slice() {
            [Recipe::Replication] => CHANNEL_QUERIES,
            [Recipe::Statements | Recipe::Definitions] => DIGEST_QUERIES,
            _ => return false,
        };
        self.budget.max_queries >= required
    }
    async fn read_snapshot_metadata(&mut self) -> Result<Metadata> {
        if self.connector.profile().is_some() {
            metadata::settings(&mut self.io, &self.connector).await
        } else if self
            .declared
            .iter()
            .any(|recipe| matches!(recipe, Recipe::Operational(native::operational::Kind::Status)))
        {
            metadata::operational(&mut self.io, &self.connector).await
        } else if self.binds_instance_owner() && self.metadata.as_ref().is_none_or(|before| before.member.is_some()) {
            metadata::instance_snapshot(
                &mut self.io,
                &self.connector,
                self.metadata.as_ref().and_then(|before| before.started_second),
            )
            .await
        } else {
            metadata::read(&mut self.io, &self.connector).await
        }
    }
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
        let meta = self.read_snapshot_metadata().await?;
        let execution = if acquired {
            if !matches!(self.declared.as_slice(), [Recipe::Settings]) {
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
        } else if self.binds_instance_owner() && meta.member.is_some() && self.io.connection_generation().is_some() {
            self.generation = self.io.connection_generation();
            if opening.is_some() && opening != self.generation {
                return Err(CollectionStop::SourceChanged.error());
            }
            Some(meta.activity_context(&meta)?)
        } else {
            None
        };
        if self.declared.iter().any(|recipe| matches!(recipe, Recipe::Statements | Recipe::Definitions)) {
            if !meta.connection.performance_schema {
                return Err(Error::new(ErrorCode::Unsupported, culprit_core::t!("collection.unsupported")));
            }
            let layout = native::statements::Layout::read(&mut self.io).await?;
            layout.require()?;
            self.layout = Some(layout);
        }
        let header = MysqlPagedHeader {
            kind: self.declared[0].snapshot_kind(),
            database: meta.connection.database.clone(),
            observed_from: meta.connection.at.clone(),
            sources: self.declared.iter().map(|recipe| recipe.source()).collect(),
            execution: execution.map(Box::new),
            settings: acquired.then(|| MysqlSettingsFrame {
                flavor: meta.connection.flavor,
                version: meta.connection.version.clone(),
            }),
        };
        self.metadata = Some(meta);
        Ok(header)
    }
    async fn begin(&mut self) -> Result<()> {
        self.check_held_profile()?;
        let meta = self.metadata.as_ref().ok_or_else(native::invalid)?;
        for &recipe in &self.declared {
            if matches!(recipe, Recipe::Catalog(native::catalog::Kind::Histograms))
                && meta.connection.flavor == crate::connect::Flavor::Mysql
                && !culprit_core::version_at_least(&meta.connection.version, [8, 0, 0])
            {
                self.not_applicable.insert(recipe.source().into());
            } else if matches!(recipe, Recipe::Operational(kind) if kind.requires_instrumentation() && !meta.connection.performance_schema)
            {
                self.unavailable.insert(recipe.source().into(), ErrorCode::Unsupported);
            } else {
                self.pending.push_back(recipe);
            }
        }
        Ok(())
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<Self::Row>> {
        self.check_held_profile()?;
        loop {
            if !self.reading {
                let recipe = self.pending.pop_front().ok_or_else(native::invalid)?;
                let meta = self.metadata.as_ref().ok_or_else(native::invalid)?;
                let scoped = matches!(recipe, Recipe::Statements | Recipe::Definitions | Recipe::Catalog(_))
                    || matches!(recipe, Recipe::Operational(kind) if kind.database_scoped());
                let parameters =
                    if scoped { native::statements::parameters(&meta.connection.database_name) } else { vec![] };
                self.io
                    .begin_stream(
                        &recipe.query(meta, self.layout.as_ref(), &self.budget)?,
                        parameters,
                        self.budget.max_snapshot_rows as usize + 1,
                    )
                    .await?;
                self.current = Some(recipe);
                self.reading = true;
            }
            let recipe = self.current.ok_or_else(native::invalid)?;
            let mut batch = match self.io.next_batch().await {
                Ok(batch) => batch,
                Err(error)
                    if matches!(
                        recipe,
                        Recipe::Operational(_) | Recipe::Catalog(native::catalog::Kind::Histograms)
                    ) && error.code == ErrorCode::PermissionDenied =>
                {
                    self.unavailable.insert(recipe.source().into(), error.code);
                    self.reading = false;
                    if self.pending.is_empty() {
                        return Ok(ReadBatch { rows: vec![], complete: true });
                    }
                    continue;
                }
                Err(error) => return Err(error),
            };
            if batch.complete {
                self.reading = false;
                if !self.pending.is_empty() {
                    if batch.rows.is_empty() {
                        continue;
                    }
                    batch.complete = false;
                }
            }
            self.check_held_profile()?;
            let meta = self.metadata.as_ref().ok_or_else(native::invalid)?;
            let rows = batch
                .rows
                .iter()
                .map(|row| {
                    let record =
                        recipe.decode(row, meta, self.layout.as_ref(), &self.budget, self.connector.owner.grammar())?;
                    Ok(SnapshotRecord {
                        source: recipe.source().into(),
                        record,
                        complete_scope: !matches!(recipe, Recipe::Catalog(_)) || meta.database_wide,
                    })
                })
                .collect::<Result<_>>()?;
            return Ok(ReadBatch { rows, complete: batch.complete });
        }
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Self::Settings>> {
        self.check_held_profile()?;
        let acquired = self.connector.profile().is_some();
        let after = self.read_snapshot_metadata().await?;
        self.check_held_profile()?;
        let before = self.metadata.as_ref().ok_or_else(native::invalid)?;
        let execution = if acquired {
            let context = before.activity_context(&after)?;
            self.connector
                .profile()
                .ok_or_else(native::invalid)?
                .guard
                .verify_final(&context, self.io.connection_generation())?;
            Some(Box::new(context))
        } else if self.binds_instance_owner() && self.generation.is_some() {
            Some(Box::new(before.activity_context(&after)?))
        } else {
            None
        };
        let layout_after =
            if self.layout.is_some() { Some(native::statements::Layout::read(&mut self.io).await?) } else { None };
        let compatible_layout = self.layout.as_ref().zip(layout_after.as_ref()).is_none_or(|(a, b)| {
            a.columns == b.columns && a.cpu_enabled == b.cpu_enabled && a.digest_enabled == b.digest_enabled
        });
        let complete = self.layout.as_ref().is_none_or(|layout| layout.overflow_calls == 0)
            && layout_after.as_ref().is_none_or(|layout| layout.overflow_calls == 0);
        Ok(SnapshotRecheck {
            settings_context: acquired.then(|| MysqlSettingsFrame {
                flavor: after.connection.flavor,
                version: after.connection.version.clone(),
            }),
            execution,
            unchanged: before.same_source(&after) && compatible_layout,
            observed_until: after.connection.at,
            scopes: self
                .declared
                .iter()
                .map(|recipe| match self.unavailable.get(recipe.source()) {
                    Some(&error_code) => SnapshotScope::Unavailable { source: recipe.source().into(), error_code },
                    None if self.not_applicable.contains(recipe.source()) => {
                        SnapshotScope::NotApplicable { source: recipe.source().into() }
                    }
                    None => SnapshotScope::Available {
                        source: recipe.source().into(),
                        complete: complete && (!matches!(recipe, Recipe::Catalog(_)) || before.database_wide),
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
