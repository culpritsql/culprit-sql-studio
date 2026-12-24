//! Query compilation and log component observations use the original database and native layout.
use super::{LogicalFocus, LogicalHeader, LogicalRead, LogicalRow};
use crate::database_identity::profile;
use crate::local_source::Context;
use crate::query_store::reads::compilation::CompilationLayout;
use crate::resources::hyperscale_log_components::{COMPONENTS, Layout, read_layout};
use crate::row::{NativeRow, invalid_data};
use crate::session::{
    Opening, ReadError, SqlServerSession, StreamHolder, StreamQuery, StreamRequest, clock as native_clock,
};
use crate::sql_parameter::limit_parameter;
use culprit_model::{DatabaseIdentity, ErrorCode, Result};
use culprit_protocol::{
    CollectionBudget, CollectionStop, NativeSourceReadScope, SnapshotRecheck, SnapshotScope, SourcePartition,
};
use std::convert::Infallible;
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
    async fn admit(&self, io: &mut impl SqlServerSession) -> Result<()> {
        match self {
            Self::Local(context) if context.activity.edition != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE => {
                crate::resources::reads::instance_admission::admit_instance_resources(io).await
            }
            _ => crate::resources::reads::admission::admit_resources(io).await,
        }
        .map_err(ReadError::into_error)
    }
}
enum NativeLayout {
    Compilation(CompilationLayout),
    LogComponents(Layout),
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SnapshotPurpose {
    Dataset,
    NativeCostMeasurement,
}

struct ObservedLayout {
    authority: Authority,
    layout: NativeLayout,
}
pub struct LogicalCapture {
    read: LogicalRead,
    limit: usize,
    focus: Option<LogicalFocus>,
    host: String,
    port: u16,
    purpose: SnapshotPurpose,
    observed: Option<ObservedLayout>,
}
impl LogicalCapture {
    pub fn new(
        read: LogicalRead,
        budget: &CollectionBudget,
        focus: Option<LogicalFocus>,
        host: String,
        port: u16,
        purpose: SnapshotPurpose,
    ) -> Self {
        Self { read, limit: budget.max_snapshot_rows as usize + 1, focus, host, port, purpose, observed: None }
    }
    fn original(&self) -> Result<&ObservedLayout> {
        self.observed.as_ref().ok_or_else(invalid_data)
    }
    fn needs_logical_authority(&self) -> bool {
        self.purpose == SnapshotPurpose::NativeCostMeasurement
            || self.focus.is_some() && self.read == LogicalRead::QueryCompilation
    }
    async fn original_authority(&self, io: &mut impl SqlServerSession) -> Result<(Authority, LogicalHeader)> {
        // All logical captures require Azure SQL. Verify the edition before
        // acquiring native source identity or starting a session measurement.
        profile::ensure_supported(io).await?;
        let logical = self.needs_logical_authority();
        if !logical && self.read == LogicalRead::QueryCompilation {
            let (database, physical) = profile::identity(io, &self.host, self.port).await?;
            let (observed_from, visible) = native_clock(io).await?;
            if !visible {
                return Err(crate::catalog::visibility::unavailable());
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
        let (context, _) = crate::local_source::read_initial(
            io,
            &self.host,
            self.port,
            crate::activity::reads::IdentityDetail::AzureDatabase,
            crate::local_source::Detail::Authority,
        )
        .await?;
        if !logical {
            context.require_azure_primary()?;
        }
        let actual = context.completed(&context)?;
        if let Some(focus) = &self.focus {
            if !focus.owner.matches_context(&actual) {
                return Err(CollectionStop::SourceChanged.error());
            }
        } else if logical {
            NativeSourceReadScope::from_context(&actual)?;
        }
        if logical && !native_clock(io).await?.1 {
            return Err(crate::catalog::visibility::unavailable());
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
impl crate::session::StreamDeclaration for LogicalCapture {
    type Header = LogicalHeader;
    type Row = LogicalRow;
    async fn describe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<LogicalHeader> {
        self.observed = None;
        let (authority, header) = self.original_authority(io).await?;
        authority.admit(io).await?;
        let layout = match self.read {
            LogicalRead::QueryCompilation => NativeLayout::Compilation(CompilationLayout::new(
                self.focus.as_ref().and_then(|focus| focus.query_id.as_deref()),
            )?),
            LogicalRead::HyperscaleLogComponents => NativeLayout::LogComponents(read_layout(io).await?),
        };
        self.observed = Some(ObservedLayout { authority, layout });
        Ok(header)
    }
    async fn begin<S: SqlServerSession>(&self, io: &mut S) -> Result<Option<StreamQuery>> {
        let original = self.original()?;
        original.authority.admit(io).await?;
        let (sql, parameters) = match &original.layout {
            NativeLayout::Compilation(layout) => layout.statement(self.limit)?,
            NativeLayout::LogComponents(_) => (COMPONENTS.into(), limit_parameter(self.limit)?),
        };
        Ok(Some(StreamQuery { sql, parameters, row_limit: self.limit }))
    }
    fn decode(&mut self, rows: &[NativeRow]) -> Result<Vec<LogicalRow>> {
        let original = self.original()?;
        let database = original.authority.database();
        let layout = &original.layout;
        rows.iter()
            .map(|row| match layout {
                NativeLayout::Compilation(layout) => Ok(LogicalRow::Compilation(Box::new(layout.decode(row)?))),
                NativeLayout::LogComponents(layout) => {
                    Ok(LogicalRow::LogComponent(Box::new(layout.component(row, database)?)))
                }
            })
            .collect()
    }
    async fn recheck<S: SqlServerSession>(&self, io: &mut S) -> Result<SnapshotRecheck<Infallible>> {
        let original = self.original()?;
        if let NativeLayout::LogComponents(layout) = &original.layout
            && &read_layout(io).await? != layout
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let logical = self.needs_logical_authority();
        let (observed_until, visible, complete, execution) = match &original.authority {
            Authority::Azure { database, physical } => {
                let current = profile::identity(io, &self.host, self.port).await?;
                if database != &current.0 || physical != &current.1 {
                    return Ok(SnapshotRecheck::changed());
                }
                let (at, visible) = native_clock(io).await?;
                (at, visible, visible, None)
            }
            Authority::Local(before) => {
                let visible = !logical || native_clock(io).await?.1;
                let after = before.recheck(io, &self.host, self.port).await?;
                let context = match before.completed(&after) {
                    Ok(context) => context,
                    Err(error) if CollectionStop::from_error(&error) == CollectionStop::SourceChanged => {
                        return Ok(SnapshotRecheck::changed());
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
                unread_counts: Vec::new(),
                part: None,
            }],
        })
    }
}

/// A read of the logical database, and the context that it has to run in when another observation selected it.
pub struct LogicalRequest {
    pub read: LogicalRead,
    pub focus: Option<LogicalFocus>,
}
impl StreamRequest for LogicalRequest {
    type Header = LogicalHeader;
    type Row = LogicalRow;
    fn declare<H: StreamHolder<LogicalHeader, LogicalRow>>(self, opening: Opening, holder: H) -> H::Held {
        let Opening { budget, host, port, .. } = opening;
        holder.hold(LogicalCapture::new(self.read, &budget, self.focus, host, port, SnapshotPurpose::Dataset))
    }
}
