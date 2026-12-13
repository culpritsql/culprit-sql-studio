//! Stream one original SQL batch and recheck its database, native layout and visibility before publication.
use culprit_mssql_knowledge::database_identity::profile;
pub(in crate::telemetry) mod cache;
pub(in crate::telemetry) mod catalog;
use super::native_clock;
#[cfg(any(test, feature = "native-test-support"))]
use crate::read::Parameter;
use crate::{
    conn::Pool,
    local_source::Context,
    read::{NativeRead, NativeStreamRead, ReadError, ReadSession, invalid_data, qualification::QualificationRead},
};
pub use catalog::bounded_budget as catalog_budget;
use culprit_model::{DatabaseIdentity, ErrorCode, Result};
use culprit_mssql_knowledge::{
    query_store::reads::compilation::CompilationLayout, resources::hyperscale_log_components::read_layout,
    sql_parameter::limit_parameter,
};
use culprit_mssql_knowledge::{
    resources::hyperscale_log_components::{COMPONENTS, Layout},
    source_read::logical::{LogicalFocus, LogicalHeader, LogicalRead, LogicalRow},
};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeSourceReadScope, SourcePartition, SourceShutdown};
use culprit_protocol::{SnapshotRecheck, SnapshotScope};
use culprit_read::{NativePagedCapture, NativeProfileGuard, ReadBatch};
use std::{convert::Infallible, sync::Arc};

enum Authority {
    Azure { database: DatabaseIdentity, physical: String },
    Local(Box<Context>),
}
impl Authority {
    fn database(&self) -> &DatabaseIdentity {
        match self {
            Self::Azure { database, .. } => database,
            Self::Local(context) => &context.activity.database,
        }
    }
    async fn admit(&self, io: &mut impl NativeRead) -> Result<()> {
        match self {
            Self::Local(context) if context.activity.edition != crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE => {
                crate::resources::admit_instance_resources(io).await
            }
            _ => crate::resources::admit_resources(io).await,
        }
        .map_err(ReadError::into_error)
    }
}
enum NativeLayout {
    Compilation(CompilationLayout),
    LogComponents(Layout),
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum SnapshotPurpose {
    Dataset,
    NativeCostMeasurement,
}
pub type LogicalCapture = Box<
    dyn NativePagedCapture<
            Header = LogicalHeader,
            Row = LogicalRow,
            Settings = Infallible,
            Work = crate::SourceReadMetrics,
        >,
>;
pub(crate) fn open(
    pool: Arc<Pool>,
    read: LogicalRead,
    budget: &CollectionBudget,
    focus: Option<LogicalFocus>,
    profile: Option<NativeProfileGuard>,
    host: String,
    port: u16,
) -> Result<LogicalCapture> {
    if profile.is_some() && bounded_budget(read, budget) != *budget {
        return Err(invalid_data());
    }
    let mut io = ReadSession::collection(pool, budget.clone())?;
    if let Some(guard) = profile {
        io = io.with_profile(guard);
    }
    Ok(Box::new(LogicalReader::new(io, read, budget, focus, host, port, SnapshotPurpose::Dataset)))
}
fn bounded_budget(read: LogicalRead, budget: &CollectionBudget) -> CollectionBudget {
    match read {
        LogicalRead::QueryCompilation => {
            culprit_mssql_knowledge::query_store::reads::compilation::bounded_budget(budget)
        }
        LogicalRead::HyperscaleLogComponents => super::hyperscale_log_components::bounded_budget(budget),
    }
}
pub(crate) fn measure(
    pool: Arc<Pool>,
    budget: &CollectionBudget,
    focus: Option<LogicalFocus>,
    host: String,
    port: u16,
    admit: crate::AdmitQualificationPhase,
) -> Result<LogicalCapture> {
    let io = QualificationRead::new(pool, budget.clone(), host.clone(), port, admit)?;
    Ok(Box::new(LogicalReader::new(
        io,
        LogicalRead::QueryCompilation,
        budget,
        focus,
        host,
        port,
        SnapshotPurpose::NativeCostMeasurement,
    )))
}

struct LogicalReader<R> {
    io: R,
    read: LogicalRead,
    limit: usize,
    focus: Option<LogicalFocus>,
    host: String,
    port: u16,
    purpose: SnapshotPurpose,
    authority: Option<Authority>,
    layout: Option<NativeLayout>,
}
impl<R: NativeRead> LogicalReader<R> {
    fn new(
        io: R,
        read: LogicalRead,
        budget: &CollectionBudget,
        focus: Option<LogicalFocus>,
        host: String,
        port: u16,
        purpose: SnapshotPurpose,
    ) -> Self {
        Self {
            io,
            read,
            limit: budget.max_snapshot_rows as usize + 1,
            focus,
            host,
            port,
            purpose,
            authority: None,
            layout: None,
        }
    }
    fn needs_logical_authority(&self) -> bool {
        self.purpose == SnapshotPurpose::NativeCostMeasurement
            || self.focus.is_some() && self.read == LogicalRead::QueryCompilation
    }
    async fn original_authority(&mut self) -> Result<(Authority, LogicalHeader)> {
        let logical = self.needs_logical_authority();
        if !logical && self.read == LogicalRead::QueryCompilation {
            profile::ensure_supported(&mut self.io).await?;
            let (database, physical) = profile::identity(&mut self.io, &self.host, self.port).await?;
            let (observed_from, visible) = native_clock(&mut self.io).await?;
            if !visible {
                return Err(culprit_mssql_knowledge::catalog::visibility::unavailable());
            }
            let header = LogicalHeader {
                read: self.read,
                target: database.clone().into(),
                partition: SourcePartition::Target,
                observed_from,
                execution: None,
            };
            return Ok((Authority::Azure { database, physical }, header));
        }
        let context = if logical {
            profile::ensure_supported(&mut self.io).await?;
            crate::local_source::read_initial(
                &mut self.io,
                &self.host,
                self.port,
                crate::activity::IdentityDetail::AzureDatabase,
                crate::local_source::Detail::Authority,
            )
            .await?
            .0
        } else {
            let context = Context::read(&mut self.io, &self.host, self.port).await?;
            context.require_azure_primary()?;
            context
        };
        let actual = context.completed(&context)?;
        if let Some(focus) = &self.focus {
            if !focus.owner.matches_context(&actual) {
                return Err(CollectionStop::SourceChanged.error());
            }
        } else if logical {
            NativeSourceReadScope::from_context(&actual)?;
        }
        if logical && !native_clock(&mut self.io).await?.1 {
            return Err(culprit_mssql_knowledge::catalog::visibility::unavailable());
        }
        let partition =
            if logical || self.focus.is_some() { SourcePartition::Target } else { actual.partition.clone() };
        let header = LogicalHeader {
            read: self.read,
            target: actual.target.clone(),
            partition,
            observed_from: actual.observed_from.clone(),
            execution: self.focus.as_ref().map(|_| actual),
        };
        Ok((Authority::Local(Box::new(context)), header))
    }
}
#[async_trait::async_trait]
impl<R: NativeStreamRead> NativePagedCapture for LogicalReader<R> {
    type Header = LogicalHeader;
    type Row = LogicalRow;
    type Settings = Infallible;
    type Work = crate::SourceReadMetrics;
    async fn describe(&mut self) -> Result<LogicalHeader> {
        let (authority, header) = self.original_authority().await?;
        authority.admit(&mut self.io).await?;
        self.authority = Some(authority);
        self.layout = Some(match self.read {
            LogicalRead::QueryCompilation => NativeLayout::Compilation(CompilationLayout::new(
                self.focus.as_ref().and_then(|focus| focus.query_id.as_deref()),
            )?),
            LogicalRead::HyperscaleLogComponents => NativeLayout::LogComponents(read_layout(&mut self.io).await?),
        });
        Ok(header)
    }
    async fn begin(&mut self) -> Result<()> {
        self.authority.as_ref().ok_or_else(invalid_data)?.admit(&mut self.io).await?;
        let (sql, parameters) = match self.layout.as_ref().ok_or_else(invalid_data)? {
            NativeLayout::Compilation(layout) => layout.statement(self.limit)?,
            NativeLayout::LogComponents(_) => (COMPONENTS.into(), limit_parameter(self.limit)?),
        };
        self.io.begin_stream(&sql, parameters, self.limit).await.map_err(ReadError::into_error)
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<LogicalRow>> {
        let batch = self.io.next_batch().await.map_err(ReadError::into_error)?;
        let database = self.authority.as_ref().ok_or_else(invalid_data)?.database();
        let layout = self.layout.as_ref().ok_or_else(invalid_data)?;
        let rows = batch
            .rows
            .iter()
            .map(|row| match layout {
                NativeLayout::Compilation(layout) => Ok(LogicalRow::Compilation(Box::new(layout.decode(row)?))),
                NativeLayout::LogComponents(layout) => {
                    Ok(LogicalRow::LogComponent(Box::new(layout.component(row, database)?)))
                }
            })
            .collect::<Result<_>>()?;
        Ok(ReadBatch { rows, complete: batch.complete })
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Infallible>> {
        if let Some(NativeLayout::LogComponents(layout)) = &self.layout
            && &read_layout(&mut self.io).await? != layout
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let logical = self.needs_logical_authority();
        let (observed_until, visible, complete, execution) = match self.authority.as_ref().ok_or_else(invalid_data)? {
            Authority::Azure { database, physical } => {
                let current = profile::identity(&mut self.io, &self.host, self.port).await?;
                if database != &current.0 || physical != &current.1 {
                    return Ok(changed());
                }
                let (at, visible) = native_clock(&mut self.io).await?;
                (at, visible, visible, None)
            }
            Authority::Local(before) => {
                let visible = !logical || native_clock(&mut self.io).await?.1;
                let after = before.recheck(&mut self.io, &self.host, self.port).await?;
                let context = match before.completed(&after) {
                    Ok(context) => context,
                    Err(error) if CollectionStop::from_error(&error) == CollectionStop::SourceChanged => {
                        return Ok(changed());
                    }
                    Err(error) => return Err(error),
                };
                let original = before.completed(before)?;
                let matches = match &self.focus {
                    Some(focus) => {
                        focus.owner.matches_target(&original.target) && focus.owner.matches_context(&context)
                    }
                    None if logical => NativeSourceReadScope::from_context(&context)?.matches_target(&original.target),
                    None => original.target == context.target && original.partition == context.partition,
                };
                if !matches {
                    return Err(CollectionStop::SourceChanged.error());
                }
                let complete =
                    context.partition.is_qualified() && before.database_wide && after.database_wide && visible;
                self.io.finish_measurement().await.map_err(ReadError::into_error)?;
                (context.observed_until.clone(), visible, complete, self.focus.as_ref().map(|_| Box::new(context)))
            }
        };
        Ok(SnapshotRecheck {
            unchanged: true,
            observed_until,
            execution,
            settings_context: None,
            scopes: vec![SnapshotScope::Available {
                source: self.read.source().into(),
                complete,
                error_code: (!visible).then_some(ErrorCode::PermissionDenied),
            }],
        })
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<Self::Work> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
fn changed() -> SnapshotRecheck<Infallible> {
    SnapshotRecheck {
        unchanged: false,
        observed_until: String::new(),
        execution: None,
        settings_context: None,
        scopes: vec![],
    }
}
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub mod cache_script;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub mod catalog_script;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub use fixture_stream::script::{Reply as StreamReply, StreamScript};
#[cfg(any(test, feature = "native-test-support"))]
mod compilation_fixture;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub mod compilation_script;
#[cfg(any(test, feature = "native-test-support"))]
mod fixture_stream;
#[cfg(feature = "native-test-support")]
pub use compilation_fixture::{CompilationCostFixture, compilation_cost_fixture};
#[cfg(test)]
mod tests;
