//! One selected lock point shares Activity/native lock decoders and the held read owner.
use super::*;
use crate::read::{OwnedRead, QueryRead, SameConnection};
use culprit_core::read_adapter::SourceProfileGuard;
use culprit_core::telemetry::MysqlQuestion;
use culprit_mysql_knowledge::{
    blocking_capture::{BlockingCapture, BlockingDetail as Detail, BlockingLocks, BlockingParticipant},
    frozen_capture::FrozenCapture,
};
use culprit_protocol::{
    LocalResourceReadScope,
    request_work::{NativeRequestOrigin, RequestOrigin},
};
use culprit_read::{ClientReadMetrics, NativeFrozenCapture};
use mysql_async::Value;
mod edges;
mod metadata_context;
mod participants;

// Seven owned setup phases, both metadata5 bounds, consumers+MDL2, exact root2,
// paired data/metadata edges8 and paired selected participants4. PREPARE is always charged.
const MAX_QUERIES: u32 = 33;
// Explicit deep ticket endpoints each pay PREPARE + execute. The builtin path remains 33.
const METADATA_MAX_QUERIES: u32 = 37;
const MAX_BYTES: u32 = 1024 * 1024;
const MAX_SQL_BYTES: u32 = 64 * 1024;
const STATEMENT_TIMEOUT_MS: u32 = 1000;
const TOTAL_TIMEOUT_MS: u32 = 5000;

pub(super) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded(requested, MAX_QUERIES)
}
pub(super) fn metadata_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded(requested, METADATA_MAX_QUERIES)
}
fn bounded(requested: &CollectionBudget, queries: u32) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_queries = budget.max_queries.min(queries);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_BLOCKING_PARTICIPANTS);
    budget.page_rows = budget.page_rows.min(MAX_BLOCKING_PARTICIPANTS);
    budget.total_bytes = budget.total_bytes.min(MAX_BYTES);
    budget.page_bytes = budget.page_bytes.min(budget.total_bytes);
    budget.max_sql_bytes = budget.max_sql_bytes.min(MAX_SQL_BYTES);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(STATEMENT_TIMEOUT_MS);
    budget.total_timeout_ms = budget.total_timeout_ms.min(TOTAL_TIMEOUT_MS);
    budget
}
struct SelectedFocus {
    original: NativeRequestOrigin,
    execution: Option<LocalResourceReadScope>,
}

fn focus(request: &CollectionRequest) -> Result<SelectedFocus> {
    request.validate()?;
    request.subject.require_database()?;
    let (focus, execution) = match &request.selection {
        CollectionSelection::Activity { focus: Some(focus) } => (focus.as_ref(), None),
        CollectionSelection::SourceRead { focus, execution } => match execution.as_ref() {
            SourceReadExecutionScope::Local(execution) => {
                (focus.metadata_lock_request().ok_or_else(native::invalid)?, Some(execution.clone()))
            }
            _ => return Err(native::invalid()),
        },
        _ => return Err(native::invalid()),
    };
    if focus.target.engine() != culprit_mysql_knowledge::ID
        || focus.source != native::activity::SOURCE
        || !focus.is_blocking_focus()
    {
        return Err(native::invalid());
    }
    let origin = focus.request_origin();
    participants::session_id(&origin.actor.session.id)?;
    native_thread(origin)?;
    let request = origin.actor.request.as_ref().ok_or_else(native::invalid)?;
    let canonical = |value: &str| value.parse::<u64>().is_ok_and(|number| number.to_string() == value);
    if !canonical(&request.id)
        || !canonical(&request.generation)
        || culprit_mysql_knowledge::activity::activity_statement_identity(&origin.actor.session, request).as_ref()
            != Some(origin.statement_identity)
    {
        return Err(native::invalid());
    }
    Ok(SelectedFocus { original: origin.into_owned(), execution })
}
fn native_thread(focus: RequestOrigin<'_>) -> Result<u64> {
    let generation = &focus.actor.session.generation;
    generation.parse::<u64>().ok().filter(|id| *id > 0 && id.to_string() == *generation).ok_or_else(native::invalid)
}
pub(super) fn source(connector: Arc<Connector>, request: &CollectionRequest) -> Result<MysqlSource> {
    open(connector, request, None, Detail::Blocking)
}
pub(super) fn profile_source(
    connector: Arc<Connector>,
    request: &CollectionRequest,
    admission: &SourceProfileAdmission,
) -> Result<MysqlSource> {
    if bounded_budget(&request.budget) != request.budget {
        return Err(native::invalid());
    }
    open(connector, request, Some(SourceProfileGuard::new(request, admission)?), Detail::Blocking)
}
pub(super) fn metadata_source(connector: Arc<Connector>, request: &CollectionRequest) -> Result<MysqlSource> {
    if !matches!(&request.selection,CollectionSelection::SourceRead {focus,..} if focus.question==SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext))
    {
        return Err(native::invalid());
    }
    open(connector, request, None, Detail::MetadataLocks)
}
pub(super) fn metadata_profile_source(
    connector: Arc<Connector>,
    request: &CollectionRequest,
    admission: &SourceProfileAdmission,
) -> Result<MysqlSource> {
    if metadata_budget(&request.budget) != request.budget
        || admission.selector() != SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext).selector()
    {
        return Err(native::invalid());
    }
    open(connector, request, Some(SourceProfileGuard::new(request, admission)?), Detail::MetadataLocks)
}
fn open(
    connector: Arc<Connector>,
    request: &CollectionRequest,
    profile: Option<SourceProfileGuard>,
    detail: Detail,
) -> Result<MysqlSource> {
    let focus = focus(request)?;
    crate::probe::database_of(&connector)?;
    let mut request = request.clone();
    request.budget = match detail {
        Detail::Blocking => bounded_budget(&request.budget),
        Detail::MetadataLocks => metadata_budget(&request.budget),
    };
    let connector = profile.map_or_else(
        || connector.clone(),
        |profile| Arc::new(connector.with_profile(crate::builtin_safety::native_profile(profile))),
    );
    let reader = Reader {
        io: ReadSession::new(connector.clone(), request.budget.clone(), Scope::Server),
        connector,
        focus,
        budget: request.budget.clone(),
        verified: None,
        generation: None,
        detail,
    };
    Ok(MysqlSource::Frozen { request: Box::new(request), reader: Box::new(reader) })
}
struct Reader<R = ReadSession> {
    io: R,
    connector: Arc<Connector>,
    focus: SelectedFocus,
    budget: CollectionBudget,
    verified: Option<NativeReadContext>,
    generation: Option<u64>,
    detail: Detail,
}
#[async_trait::async_trait]
impl<R: OwnedRead> NativeFrozenCapture for Reader<R> {
    type Frame = FrozenCapture;
    type Work = ClientReadMetrics;

    async fn observe(&mut self) -> Result<FrozenCapture> {
        let captured = Box::pin(capture(&mut self.io, &self.connector, &self.focus, &self.budget, self.detail)).await?;
        self.generation = self.io.connection_generation();
        self.verified = Some(captured.context.clone());
        Ok(FrozenCapture::Blocking(Box::new(captured)))
    }

    async fn verify(&mut self) -> Result<bool> {
        let Some(context) = &self.verified else { return Ok(false) };
        if let Some(profile) = self.connector.profile() {
            profile.guard.verify_final(context, self.io.connection_generation())?;
        }
        Ok(self.generation.is_some() && self.generation == self.io.connection_generation())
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
struct Observation {
    frame: participants::Frame,
    binding: FocusedRequestBinding,
    membership: FocusedRequestMembership,
    request_end: BlockingRequestState,
    status: BlockingClosureStatus,
}
async fn capture<R: QueryRead>(
    reader: &mut R,
    connector: &Connector,
    selection: &SelectedFocus,
    budget: &CollectionBudget,
    detail: Detail,
) -> Result<BlockingCapture> {
    let focus = selection.original.as_origin();
    connector.check_profile()?;
    let opening = reader.connection_generation();
    let before = Box::new(Box::pin(metadata::activity(reader, connector)).await?);
    if matches!(detail, Detail::MetadataLocks)
        && !crate::native_profile::supported(before.connection.flavor, &before.connection.version)
    {
        return Err(culprit_core::Error::new(
            culprit_core::ErrorCode::Unsupported,
            culprit_core::t!("collection.unsupported"),
        ));
    }
    if !before.connection.performance_schema || !before.process_wide {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    if let Some(profile) = connector.profile() {
        profile.verify_metadata(&before)?;
    }
    let generation =
        reader.connection_generation().filter(|id| *id > 0).ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
    if opening.is_some_and(|old| old != generation) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let mut held = SameConnection::new(reader, generation)?;
    let initial = before.activity_context(&before)?;
    if !focus.matches_scope(&initial) {
        return Err(CollectionStop::SourceChanged.error());
    }
    if let Some(profile) = connector.profile() {
        profile.guard.bind_native(&initial, held.connection_generation())?;
    }
    if !native::activity::instrumentation_enabled(&mut held).await?
        || !native::locks::selected::instrumented(&mut held).await?
    {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    if selection.execution.as_ref().is_some_and(|execution| !execution.matches_context(&initial)) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let grammar = connector.owner.grammar();
    let observed = match detail {
        Detail::Blocking => Box::pin(observe(&mut held, &before, focus, budget, grammar)).await?,
        Detail::MetadataLocks => {
            Box::pin(metadata_context::observe(&mut held, &before, focus, budget, grammar)).await?
        }
    };
    let after = Box::pin(metadata::activity(&mut held, connector)).await?;
    let context = before.activity_context(&after)?;
    if !after.process_wide
        || !focus.matches_scope(&context)
        || ObservationBounds::new(&observed.frame.at, &context.observed_until).is_none()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    if let Some(profile) = connector.profile() {
        profile.guard.verify_final(&context, held.connection_generation())?;
    }
    if selection.execution.as_ref().is_some_and(|execution| !execution.matches_context(&context)) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let limited = match detail {
        Detail::Blocking => observed.status.is_limited(),
        Detail::MetadataLocks => metadata_context::limited(&observed.frame),
    };
    Ok(BlockingCapture {
        detail,
        context,
        at: observed.frame.at,
        participants: observed.frame.rows,
        binding: observed.binding,
        membership: observed.membership,
        request_end: observed.request_end,
        status: observed.status,
        limited,
    })
}
async fn observe<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    focus: RequestOrigin<'_>,
    budget: &CollectionBudget,
    grammar: &culprit_core::dialect::GrammarProfile,
) -> Result<Observation> {
    let sql_bytes = (budget.max_sql_bytes as usize).min(budget.total_bytes as usize / 8);
    let root = participants::root(reader, meta, focus, true, sql_bytes, grammar).await?;
    let state = participants::request_state(&root, focus);
    if state != BlockingRequestState::SameStatement {
        return Ok(Observation {
            frame: participants::Frame { rows: vec![], at: root.at, limited: root.limited },
            binding: if state == BlockingRequestState::Missing {
                FocusedRequestBinding::ParticipantMissing
            } else {
                FocusedRequestBinding::ParticipantChanged
            },
            membership: FocusedRequestMembership::NotObserved,
            request_end: BlockingRequestState::NotRead,
            status: BlockingClosureStatus::NotRead,
        });
    }
    let before = edges::read(reader, meta, focus, budget.max_snapshot_rows).await?;
    let selection = before.participants(focus, budget.max_snapshot_rows)?;
    let first = participants::selected(reader, meta, &selection.ids, true, selection.ids.len()).await?;
    let after = edges::read(reader, meta, focus, budget.max_snapshot_rows).await?;
    let end = participants::selected(reader, meta, &selection.ids, true, selection.ids.len()).await?;
    ordered(&root.at, &first.at)?;
    ordered(&first.at, &end.at)?;
    let request_end = participants::request_state(&end, focus);
    let (frame, status) = edges::correlate(
        root,
        first,
        &end,
        edges::RosterPair { before, after },
        selection.limited,
        focus,
        budget.max_snapshot_rows,
    )?;
    Ok(Observation {
        frame,
        status,
        request_end,
        binding: FocusedRequestBinding::Matched,
        membership: FocusedRequestMembership::Observed,
    })
}
fn ordered(before: &str, after: &str) -> Result<()> {
    ObservationBounds::new(before, after).map(|_| ()).ok_or_else(|| CollectionStop::SourceChanged.error())
}
#[cfg(test)]
pub(super) mod tests;
