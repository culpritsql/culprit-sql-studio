//! Query compilation and log component observations use the original database and native layout. Every edition keeps the
//! compiles in Query Store. The log components exist on Azure SQL Database only.
use super::{LogicalFocus, LogicalHeader, LogicalRead, LogicalRow, RecordedQuery};
use crate::activity::reads::IdentityDetail;
use crate::database_identity::{GovernanceProjection, azure::AzureDatabase, profile};
use crate::local_source::{Context, HiddenServer};
use crate::query_store::identity::query_id_generation;
use crate::query_store::reads::compilation::{CompilationLayout, Recording, recording};
use crate::resources::hyperscale_log_components::{Layout, read_layout};
use crate::row::{NativeRow, decode_rows, invalid_data};
use crate::session::{
    Opening, ReadError, SqlServerSession, StreamHolder, StreamQuery, StreamRequest, clock as native_clock,
};
use crate::sql_parameter::limit_parameter;
use culprit_model::{
    DatabaseIdentity, Error, ErrorCode, Result, SourceFailure,
    coverage::{SourcePart, UnreadCount, WhyPartial},
    error::SourceRefusal,
    t,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, LocalResourceReadScope, NativeReadContext, QueryIdGeneration, SnapshotRecheck,
    SnapshotScope, SourcePartition,
};
use std::convert::Infallible;
enum Authority {
    /// An export from Azure SQL Database. Query Store is the same on every replica there, so the process doesn't count.
    Azure(AzureDatabase),
    Server(Box<Context>),
}
impl Authority {
    fn database(&self) -> &DatabaseIdentity {
        match self {
            Self::Azure(owner) => owner.database(),
            Self::Server(context) => &context.activity.database,
        }
    }
    fn query_ids(&self) -> Result<QueryIdGeneration> {
        match self {
            Self::Azure(_) => Ok(QueryIdGeneration::InTarget),
            Self::Server(context) => query_id_generation(context),
        }
    }
    async fn admit(&self, io: &mut impl SqlServerSession) -> Result<()> {
        match self {
            Self::Server(context) if context.activity.edition != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE => {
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
    unread_counts: Vec<UnreadCount>,
}
impl ObservedLayout {
    fn most_kept(&self, limit: usize) -> Option<usize> {
        let NativeLayout::Compilation(layout) = &self.layout else { return None };
        layout.most_kept().map(|most| most.min(limit - 1))
    }
}
pub struct LogicalCapture {
    read: LogicalRead,
    limit: usize,
    focus: Option<LogicalFocus>,
    host: String,
    port: u16,
    purpose: SnapshotPurpose,
    observed: Option<ObservedLayout>,
    /// The rows that the server sent.
    rows: usize,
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
        Self { read, limit: budget.max_snapshot_rows as usize + 1, focus, host, port, purpose, observed: None, rows: 0 }
    }
    fn original(&self) -> Result<&ObservedLayout> {
        self.observed.as_ref().ok_or_else(invalid_data)
    }
    /// An answer and a measurement both name the one server that they are from.
    fn needs_one_server(&self) -> bool {
        self.purpose == SnapshotPurpose::NativeCostMeasurement
            || self.focus.is_some() && self.read == LogicalRead::QueryCompilation
    }
    /// Where and when it was read, as whoever asked needs it.
    fn read_from(&self, before: &Context, after: &Context) -> Result<NativeReadContext> {
        match &self.focus {
            Some(focus) => before.answered(&focus.owner, after),
            None => before.completed(after),
        }
    }
    async fn original_authority(&self, io: &mut impl SqlServerSession) -> Result<(Authority, LogicalHeader)> {
        // The edition decides which identity the server has. Ask for it before that identity and before a measurement of
        // the session.
        let edition = profile::observed_profile(io, GovernanceProjection::Identity).await?.edition;
        let azure = edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE;
        let measured = self.purpose == SnapshotPurpose::NativeCostMeasurement;
        if !azure && self.read == LogicalRead::HyperscaleLogComponents {
            return Err(SourceRefusal::NOT_OFFERED.into_error());
        }
        if !azure && measured {
            return Err(Error::new(ErrorCode::Unsupported, t!("collection.azure_sql_only")));
        }
        let one_server = self.needs_one_server();
        if azure && !one_server && self.read == LogicalRead::QueryCompilation {
            let owner = AzureDatabase::read(io, &self.host, self.port).await?;
            let (observed_from, _) = native_clock(io).await?;
            let header = LogicalHeader {
                read: self.read,
                target: owner.database().clone().into(),
                partition: owner.partition()?,
                observed_from,
                execution: None,
            };
            return Ok((Authority::Azure(owner), header));
        }
        let (context, _) = crate::local_source::read_initial(
            io,
            &self.host,
            self.port,
            IdentityDetail::for_native_edition(edition),
            crate::local_source::Detail::Authority,
        )
        .await?;
        match &self.focus {
            Some(focus) => context.require_place(&focus.owner)?,
            None if one_server => context.require_shown_run()?,
            None => (),
        }
        let actual = self.read_from(&context, &context)?;
        if let Some(focus) = &self.focus {
            let has_query =
                |query: &RecordedQuery| -> Result<bool> { Ok(query_id_generation(&context)? == query.query_ids) };
            if !focus.query.as_ref().map_or(Ok(true), has_query)? {
                return Err(CollectionStop::SourceChanged.error());
            }
            context.tell_approval(io, &actual)?;
        } else if one_server {
            LocalResourceReadScope::from_context(&actual)?;
        }
        let partition =
            if one_server || self.focus.is_some() { SourcePartition::Target } else { actual.partition.clone() };
        let header = LogicalHeader {
            read: self.read,
            target: actual.target.clone(),
            partition,
            observed_from: actual.observed_from.clone(),
            execution: self.focus.as_ref().map(|_| actual),
        };
        Ok((Authority::Server(Box::new(context)), header))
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
            LogicalRead::QueryCompilation => NativeLayout::Compilation(CompilationLayout::of(self.focus.as_ref())?),
            LogicalRead::HyperscaleLogComponents => NativeLayout::LogComponents(read_layout(io).await?),
        };
        self.observed = Some(ObservedLayout { authority, layout, unread_counts: Vec::new() });
        Ok(header)
    }
    async fn begin<S: SqlServerSession>(&self, io: &mut S) -> Result<Option<StreamQuery>> {
        let original = self.original()?;
        original.authority.admit(io).await?;
        Ok(Some(match &original.layout {
            NativeLayout::Compilation(layout) => layout.statement(self.limit)?,
            NativeLayout::LogComponents(layout) => {
                StreamQuery { sql: layout.statement(), parameters: limit_parameter(self.limit)?, row_limit: self.limit }
            }
        }))
    }
    fn decode(&mut self, rows: &[NativeRow]) -> Result<Vec<LogicalRow>> {
        let original = self.observed.as_mut().ok_or_else(invalid_data)?;
        let database = original.authority.database();
        let layout = &original.layout;
        let query_ids = original.authority.query_ids()?;
        let kept = original.most_kept(self.limit).map_or(rows.len(), |most| most.saturating_sub(self.rows));
        let decoded = decode_rows(rows.iter().take(kept), &mut original.unread_counts, |row| match layout {
            NativeLayout::Compilation(layout) => Ok(LogicalRow::Compilation(Box::new(layout.decode(row, &query_ids)?))),
            NativeLayout::LogComponents(layout) => {
                Ok(LogicalRow::LogComponent(Box::new(layout.component(row, database)?)))
            }
        });
        self.rows += rows.len();
        decoded
    }
    async fn recheck<S: SqlServerSession>(&self, io: &mut S) -> Result<SnapshotRecheck<Infallible>> {
        let original = self.original()?;
        if let NativeLayout::LogComponents(layout) = &original.layout
            && &read_layout(io).await? != layout
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let recorded = match &original.layout {
            NativeLayout::Compilation(_) => match recording(io).await? {
                Recording::On => true,
                Recording::Off(Some(refusal)) if self.rows == 0 => return Err(refusal.into_error()),
                Recording::Off(_) => false,
            },
            NativeLayout::LogComponents(_) => true,
        };
        let all_kept = original.most_kept(self.limit).is_none_or(|most| self.rows <= most);
        let (observed_until, hidden, is_placed, shows_everybody, execution) = match &original.authority {
            Authority::Azure(owner) => {
                if *owner != owner.recheck(io, &self.host, self.port).await? {
                    return Ok(SnapshotRecheck::changed());
                }
                let unplaced = owner.unplaced();
                let is_placed = unplaced.is_none();
                (native_clock(io).await?.0, HiddenServer::of_unknown_run(unplaced), is_placed, true, None)
            }
            Authority::Server(before) => {
                let after = before.recheck(io, &self.host, self.port).await?;
                let context = match self.read_from(before, &after) {
                    Ok(context) => context,
                    Err(error) if CollectionStop::from_error(&error) == CollectionStop::SourceChanged => {
                        return Ok(SnapshotRecheck::changed());
                    }
                    Err(error) => return Err(error),
                };
                let original = self.read_from(before, before)?;
                let hidden = match &self.focus {
                    Some(focus) => {
                        let hidden = match context.partition {
                            // The database is all that such an answer names, so it lacks nothing.
                            SourcePartition::Target => HiddenServer::default(),
                            _ => before.hides(&after, &[], &context.partition)?,
                        };
                        focus.owner.check_answer(&context, hidden.start())?;
                        hidden
                    }
                    None if original.target != context.target || original.partition != context.partition => {
                        return Err(CollectionStop::SourceChanged.error());
                    }
                    // Nobody asked about an earlier read, so its rows count for their own time only.
                    None if context.partition.is_qualified() => HiddenServer::default(),
                    None => HiddenServer::of_unknown_run(before.unplaced()),
                };
                // The database keeps what a question asks for, or the answer has just shown whose it is.
                let is_placed = context.partition.is_qualified() || self.focus.is_some();
                let shows_everybody = before.database_wide && after.database_wide;
                let at = context.observed_until.clone();
                (at, hidden, is_placed, shows_everybody, self.focus.as_ref().map(|_| Box::new(context)))
            }
        };
        let (hidden_start, unplaced) = hidden.into_parts();
        let part = if !all_kept {
            Some(SourcePart::FirstRows { of: None })
        } else if !recorded {
            Some(SourcePart::Because(WhyPartial::NotRecording))
        } else {
            (!is_placed && unplaced.is_none()).then_some(SourcePart::Because(WhyPartial::UnknownServer))
        };
        let source = self.read.source().into();
        let scope = if self.rows == 0 && !recorded {
            SnapshotScope::Unavailable { source, failure: ErrorCode::Unsupported.into() }
        } else {
            SnapshotScope::Available {
                source,
                failure: (!shows_everybody).then(|| SourceFailure::missing(crate::rights::STATE.named)),
                unread_counts: original.unread_counts.clone(),
                part,
                unread_texts: None,
                unread_use: None,
                other_members: None,
                unproven_right: None,
                unplaced,
                hidden_start,
                server_started_at: None,
            }
        };
        Ok(SnapshotRecheck { unchanged: true, observed_until, execution, settings_context: None, scopes: vec![scope] })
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

#[cfg(test)]
mod tests;
