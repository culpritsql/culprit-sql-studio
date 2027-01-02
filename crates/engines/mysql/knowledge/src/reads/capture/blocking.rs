//! Who is in the way of one request, and who waits for the same metadata lock.
use crate::{
    activity::{MysqlActivityPoint, selected_participants_query, selected_request_query},
    blocking_capture::{self, BlockingCapture, BlockingDetail as Detail},
    capture_dataset::MysqlCaptureDataset,
    innodb_transactions::{gaps::ListGap, lists::InnodbLists},
    lock_capture::{
        LATEST_INNODB_STATUS_SQL, METADATA_INSTRUMENT_SQL, RowLockList, SelectedLockFamily, selected_lock_query,
        status_holder::LockingTransaction,
    },
    metadata_locks,
    own_scans::ServerAnalysis,
    read_request::{A_DATABASE, BlockingRequest, blocking_session_id as session_id, native_thread},
    reads::{
        Approval, DeclaredRecipe, OnStandby, OwnRead, ReadId, Recipe, Repeats, SharedRead,
        capture::{
            profile::{Approved, CaptureHost},
            recipes::{Server, instrumented_context, rights::EVERY_SESSION},
        },
        native::{
            self,
            activity::row_waits::{read_status, show_status},
            metadata::{self, Metadata},
        },
        server_lists,
        session::{QueryRead, Rec, SESSION_SETUP_QUERIES, SameConnection, Value, missing_reason},
    },
    source_question::MYSQL_METADATA_LOCK_CONTEXT_SOURCE,
};
use culprit_model::{
    Counter, ObservationBounds, Result,
    coverage::{SourcePart, WhyPartial},
    derived_diagnosis::EvidenceUse,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, DatasetFields, MAX_BLOCKING_PARTICIPANTS, RecipePurpose, TelemetryCollection,
    activity::{AnswerPart, BlockingClosureStatus, MissingPart, MissingReason},
    recipes::RecipeSubject,
    request_work::RequestOrigin,
    saved_scan::ScanUse,
};

mod edges;
mod metadata_context;
mod participants;
#[cfg(any(test, feature = "native-test-support"))]
mod test_support;
#[cfg(test)]
pub(super) mod tests;

pub struct WhoBlocks;

impl DeclaredRecipe for WhoBlocks {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.blocking"),
        version: 5,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::Measured(Approved::EVERY),
        on_standby: OnStandby::Answers,
        rights: EVERY_SESSION,
        limit: bounded_budget,
        statements: |server| {
            let mut statements = who_blocks_whom(bounded_budget, server)?;
            if RowLockList::of(server.flavor, server.version) == RowLockList::InnoDb {
                statements.push(LATEST_INNODB_STATUS_SQL.into());
            }
            Ok(statements)
        },
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        ["8.4.6", "11.8.9-MariaDB"].map(|version| test_support::a_queue_for_a_table(version, 300_000)).into()
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "transaction_age_ms": "300000",
            "previous": { "text": { "text": "UPDATE shop.items SET price = ? WHERE name = '?'" } },
        })
    }
}

impl OwnRead for WhoBlocks {
    const SUBJECTS: &'static [RecipeSubject] = A_DATABASE;
    const SOURCES: &'static [&'static str] = &[blocking_capture::SOURCE];
}

impl SharedRead for WhoBlocks {
    const COLLECTS: TelemetryCollection<DatasetFields<MysqlCaptureDataset>> = TelemetryCollection::Activity;
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
}

pub struct MetadataLocks;

impl DeclaredRecipe for MetadataLocks {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.metadata-lock-context"),
        version: 5,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::Measured(Approved::EVERY),
        on_standby: OnStandby::Answers,
        rights: EVERY_SESSION,
        limit: metadata_budget,
        statements: |server| {
            let mut statements = who_blocks_whom(metadata_budget, server)?;
            let limit = ticket_limit(&metadata_budget(&CollectionBudget::upper_limits()));
            statements.push(metadata_locks::ticket_query(limit));
            Ok(statements)
        },
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        ["8.4.6", "11.8.9-MariaDB"].map(|version| test_support::a_queue_for_a_table(version, 900_000)).into()
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "tickets": [{ "mode": "SHARED_WRITE", "status": "GRANTED", "owner_event_id": "8" }] })
    }
}

impl OwnRead for MetadataLocks {
    const SUBJECTS: &'static [RecipeSubject] = A_DATABASE;
    const SOURCES: &'static [&'static str] = &[MYSQL_METADATA_LOCK_CONTEXT_SOURCE];
}

impl SharedRead for MetadataLocks {
    const COLLECTS: TelemetryCollection<DatasetFields<MysqlCaptureDataset>> = TelemetryCollection::Activity;
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
}

fn who_blocks_whom(limit: fn(&CollectionBudget) -> CollectionBudget, server: Server<'_>) -> Result<Vec<String>> {
    let participants = limit(&CollectionBudget::upper_limits()).max_snapshot_rows;
    let edges = edge_limit(participants) + 1;
    let mut statements = instrumented_context(server);
    statements.push(selected_request_query(server.flavor, native::activity::payload::COLUMNS, 2));
    statements.push(METADATA_INSTRUMENT_SQL.into());
    for family in [SelectedLockFamily::Data, SelectedLockFamily::Metadata { waiters: participants as usize }] {
        statements.push(selected_lock_query(server.flavor, server.version, family, edges)?);
    }
    let participants = participants as usize;
    let lists = InnodbLists::of(server.flavor, server.version);
    statements.push(selected_participants_query(participants, participants + 1, lists)?);
    statements.push(native::activity::payload::texts_query(participants)?);
    statements.push(native::locks::prepared::list_sql(server.flavor).into());
    statements.push(crate::application_locks::in_front_query(participants)?);
    if server_lists::may_be_refused(server.flavor, server.version) {
        statements.push(LATEST_INNODB_STATUS_SQL.into());
    }
    Ok(statements)
}

// The setup and both bounds, consumers+MDL2, exact root2,
// paired data/metadata edges8, paired selected participants4 and their texts2. PREPARE is always charged.
// Only if somebody waits in front of the request, paired edges4 say who is at the head of that queue. A server without a
// list of metadata locks needs neither those nor the metadata edges4. A row can also belong to a transaction without a
// session. One query more says what that is called, and without room for it the whole question would fail. If the server
// refuses its own lists, a pair is sent for nothing, and one more asks for the times of the transactions.
pub const MAX_QUERIES: u32 =
    SESSION_SETUP_QUERIES + metadata::IDENTITY_QUERIES + metadata::CLOSING_IDENTITY_QUERIES + 23 + QUERIES_BY_NAME + 3;
/// Paired texts4 and owners4. They are sent only if somebody waits in `GET_LOCK()` and the list doesn't have whoever has
/// that lock, because somebody turned the list on after that, or because there is none. Then nothing else names the
/// session that everybody waits for. A question of 47 queries, which would be 44 today, took 0.2 to 1.5 seconds on MariaDB
/// 11.8 and MySQL 8.4 on a very busy machine. 1,000 other sessions that each had such a lock made no difference on 8.4.
pub const QUERIES_BY_NAME: u32 = 8;
/// PREPARE and execute.
const ONE_READ: u32 = 2;
/// What a question can't do without after its first look at the locks: the sessions, the second look at rows and at listed
/// locks, the sessions once more, and the closing bound. Whoever is in the way of the request itself stays in the answer
/// if there is no room for more.
const KEPT_AT_THE_FIRST_LOOK: u32 = 3 * ONE_READ + KEPT_AT_THE_SECOND_LOOK;
const KEPT_AT_THE_SECOND_LOOK: u32 = ONE_READ + metadata::CLOSING_IDENTITY_QUERIES;
/// The status text, the session in front, and what it ran.
const IN_A_LONG_QUEUE: u32 = 1 + 2 * ONE_READ;
// Explicit deep ticket endpoints each pay PREPARE + execute.
pub const METADATA_MAX_QUERIES: u32 = MAX_QUERIES + 4;
const MAX_BYTES: u32 = 1024 * 1024;
const MAX_SQL_BYTES: u32 = 64 * 1024;
const STATEMENT_TIMEOUT_MS: u32 = 1000;
const TOTAL_TIMEOUT_MS: u32 = 5000;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded(requested, MAX_QUERIES)
}
pub fn metadata_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded(requested, METADATA_MAX_QUERIES)
}
fn bounded(requested: &CollectionBudget, queries: u32) -> CollectionBudget {
    let mut budget = requested.intersection(&CollectionBudget::ordinary_read());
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
/// The selected root consumes one slot. Native edge reads use one extra lookahead.
pub(crate) fn edge_limit(cap: u32) -> usize {
    cap.saturating_sub(1) as usize
}

pub fn ticket_limit(budget: &CollectionBudget) -> u32 {
    budget.max_snapshot_rows.min(MAX_BLOCKING_PARTICIPANTS).saturating_sub(2)
}

struct Observation {
    frame: participants::Frame,
    binding: FocusedRequestBinding,
    membership: FocusedRequestMembership,
    request_end: BlockingRequestState,
    status: BlockingClosureStatus,
    /// Why somebody whom the answer doesn't name may have been in the way.
    unnamed: Option<MissingReason>,
    /// Whether the transactions of some sessions are missing, because the list of them isn't whole.
    gap: Option<ListGap>,
    /// Whether the locks were read without the whole list.
    gap_of_locks: Option<ListGap>,
    /// At least so many more transactions were in front, before and after the sessions were read.
    left_out: u64,
}
pub async fn capture<R: QueryRead>(
    reader: &mut R,
    host: &impl CaptureHost,
    selection: &BlockingRequest,
    budget: &CollectionBudget,
) -> Result<BlockingCapture> {
    let focus = selection.origin();
    let detail = selection.detail();
    host.check_profile()?;
    let opening = reader.connection_generation();
    let before = Box::new(Box::pin(metadata::activity(reader, host.target(), None)).await?);
    if matches!(detail, Detail::MetadataLocks) {
        let approved = selection.kind().declared().approved;
        super::profile::check_release(approved, before.connection.flavor, &before.connection.version)?;
    }
    if let Some(profile) = host.profile() {
        profile.verify_metadata(&before)?;
    }
    before.connection.require_performance_schema()?;
    before.require_every_session()?;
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
    if let Some(profile) = host.profile() {
        profile.bind_native(&initial, held.connection_generation())?;
    }
    if !native::activity::instrumentation_enabled(&mut held).await? {
        return Err(crate::activity::statements_not_recorded().into_error());
    }
    let metadata_locks = native::locks::selected::instrumented(&mut held).await?;
    if !metadata_locks && matches!(detail, Detail::MetadataLocks) {
        return Err(without_metadata_locks());
    }
    if selection.execution.as_ref().is_some_and(|execution| !execution.accepts_answer(&initial, None)) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let owner = host.owner();
    let grammar = owner.grammar();
    let mut observed = match detail {
        Detail::Blocking => Box::pin(observe(&mut held, &before, focus, budget, grammar, metadata_locks)).await?,
        Detail::MetadataLocks => {
            Box::pin(metadata_context::observe(&mut held, &before, focus, budget, grammar)).await?
        }
    };
    let after = Box::pin(metadata::activity(&mut held, host.target(), Some(&before))).await?;
    let context = before.activity_context(&after)?;
    if !focus.matches_scope(&context) || ObservationBounds::new(&observed.frame.at, &context.observed_until).is_none() {
        return Err(CollectionStop::SourceChanged.error());
    }
    if let Some(profile) = host.profile() {
        profile.verify_final(&context, held.connection_generation())?;
    }
    if selection.execution.as_ref().is_some_and(|execution| !execution.accepts_answer(&context, None)) {
        return Err(CollectionStop::SourceChanged.error());
    }
    // Who waits for whom is complete and checked from here on. What follows only adds to it.
    let mut failed =
        participants::add_texts(&mut held, &mut observed.frame, focus, budget, grammar, before.connection.flavor)
            .await?;
    if failed.is_none() && matches!(observed.gap_of_locks, Some(ListGap::LeftOut { .. })) {
        failed = Box::pin(in_a_long_queue(&mut held, &before, focus, budget, grammar, &mut observed)).await?;
    }
    let mut missing = observed.missing(failed);
    if failed.is_none() && held.lists_are_refused() && observed.gap_of_locks.is_none() {
        missing.extend(add_times(&mut held, &mut observed.frame).await?);
    }
    // After a query that ran out of time, there can be no connection to ask on. After one that wasn't sent, there is.
    let can_ask = failed.is_none_or(|reason| reason == MissingReason::LimitReached);
    if can_ask && participants::waits_for_prepared(&observed.frame) {
        if held.queries_left() == 0 {
            missing.push(MissingPart { part: AnswerPart::TransactionName, reason: MissingReason::LimitReached });
        } else {
            let prepared = native::locks::prepared::read(&mut held, before.connection.flavor).await?;
            participants::name_prepared(&mut observed.frame, &prepared);
        }
    }
    observed.finish(detail, context, budget, missing)
}

impl Observation {
    /// What the answer can't say, and why.
    fn missing(&self, texts: Option<MissingReason>) -> Vec<MissingPart> {
        let texts = texts.map(|reason| MissingPart { part: AnswerPart::Statements, reason });
        let locks = self.unnamed.map(|reason| MissingPart { part: AnswerPart::Locks, reason });
        let transactions = self.gap.map(|gap| MissingPart { part: AnswerPart::Transactions, reason: reason(gap) });
        locks.into_iter().chain(transactions).chain(texts).collect()
    }

    /// Preserve the traversal limit and original process even when no
    /// participant was returned. A focused read never asserts a full census.
    fn finish(
        self,
        detail: Detail,
        context: culprit_protocol::NativeReadContext,
        budget: &CollectionBudget,
        missing: Vec<MissingPart>,
    ) -> Result<BlockingCapture> {
        use culprit_model::{MeasurementScope, StateSourceCoverage};
        use culprit_protocol::{
            ActivityPopulation, ActivitySnapshotDescription, MAX_BLOCKING_LOOKUPS,
            activity::{ActivityFrame, BlockingClosureDescription},
        };

        let closure = BlockingClosureDescription {
            status: self.status,
            max_lookups: MAX_BLOCKING_LOOKUPS,
            max_depth: crate::blocking_capture::MAX_NATIVE_DEPTH,
            max_participants: budget.max_snapshot_rows,
            missing: u32::try_from(self.left_out).ok().filter(|missing| *missing > 0 && self.status.is_limited()),
        };
        let count = u32::try_from(self.frame.rows.len()).map_err(|_| native::invalid())?;
        if !closure.is_valid() || count > closure.max_participants {
            return Err(native::invalid());
        }
        let limited = match detail {
            Detail::Blocking => self.status.is_limited(),
            Detail::MetadataLocks => metadata_context::limited(&self.frame),
        };
        let why = if limited { SourcePart::FirstRows { of: None } } else { SourcePart::Because(WhyPartial::OnlyAsked) };
        let coverage = StateSourceCoverage::collected(detail.source().into(), count).with_part(Some(why));
        let snapshot = ActivitySnapshotDescription {
            epoch: Some(context.partition.native_epoch().ok_or_else(native::invalid)?.to_owned()),
            database_writable: context.database_writable,
            observed_from: context.observed_from.clone(),
            observed_until: context.observed_until.clone(),
            at: self.frame.at,
            scope: MeasurementScope::Database,
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            native_rows: count,
            counted: Default::default(),
            observations: count,
            coverage,
        };
        if !snapshot.is_valid() {
            return Err(native::invalid());
        }
        Ok(BlockingCapture {
            answers: Vec::new(),
            missing,
            detail,
            frame: ActivityFrame { context, snapshot, rows: self.frame.rows },
            outcome: culprit_protocol::request_work::FocusedRequestOutcome {
                binding: self.binding,
                membership: self.membership,
            },
            request_end: self.request_end,
            closure,
        })
    }
}

fn without_metadata_locks() -> culprit_model::Error {
    crate::lock_capture::metadata_locks_not_listed().into_error()
}

fn waits_for_metadata(row: &MysqlActivityPoint) -> bool {
    crate::activity::waiting_on_lock(Some(&row.state), false) == Some(true)
}

fn reason(gap: ListGap) -> MissingReason {
    match gap {
        ListGap::Cut { listed, waiting } => MissingReason::CutList { listed, waiting },
        ListGap::LeftOut { waiting } => MissingReason::LongQueue { waiting },
    }
}

/// Why the locks were read without the whole list. If the queue isn't clearly short, the server says that it did without the
/// list, although it can have given it. Whoever stands in front of the request proves that it did.
fn gap_of_locks(rosters: [&edges::Roster; 2]) -> Option<ListGap> {
    rosters
        .into_iter()
        .find_map(|roster| roster.gap().filter(|gap| !matches!(gap, ListGap::LeftOut { .. }) || roster.lists_nobody()))
}

/// Why the answer may not name everybody who was in the way. Whoever is missing in InnoDB's list can have a row or wait for
/// one. It says nothing about the lock of a request that waits for a table.
fn missing_holder(
    rosters: [&edges::Roster; 2],
    looks: [&participants::Frame; 2],
    focus: RequestOrigin<'_>,
) -> Option<MissingReason> {
    let missing = unnamed(rosters, looks, focus);
    let lists_nobody = rosters.iter().all(|roster| roster.lists_nobody());
    let waits_for_a_table = looks.iter().any(|look| look.rows.iter().any(waits_for_metadata));
    let gap = gap_of_locks(rosters);
    gap.filter(|_| !waits_for_a_table && (missing.is_some() || lists_nobody)).map(reason).or(missing)
}

/// Whether somebody may be in the way whom the edges don't name, and why. If the request waits before and after they were
/// read and the list has nobody in front of it, somebody took a lock that the server didn't record. A lock whose owner the
/// server names in only one of the two readings is gone by the other.
fn unnamed(
    rosters: [&edges::Roster; 2],
    looks: [&participants::Frame; 2],
    focus: RequestOrigin<'_>,
) -> Option<MissingReason> {
    if rosters.iter().any(|roster| roster.cut_short()) {
        return Some(MissingReason::LimitReached);
    }
    let has_unnamed = rosters.iter().all(|roster| roster.unnamed());
    // Whoever only waits in front isn't the one that everybody waits for.
    if has_unnamed && !rosters.iter().any(|roster| roster.names_a_holder()) {
        return Some(MissingReason::UnlistedHolder);
    }
    if has_unnamed || rosters.iter().any(|roster| roster.unclear()) {
        return Some(MissingReason::UnclearLock);
    }
    let waits = |look: &&participants::Frame| {
        let same_statement = participants::request_state(look, focus) == BlockingRequestState::SameStatement;
        let mut asked = look.rows.iter().filter(|row| participants::same_request(row, focus));
        same_statement && asked.any(waits_for_metadata)
    };
    (rosters.iter().all(|roster| roster.lists_nobody()) && looks.iter().all(waits))
        .then_some(MissingReason::UnlistedHolder)
}

/// InnoDB says who holds a row without the server's record of `metadata_locks`, which MariaDB doesn't keep by default.
/// Only a request that waits for one of those locks can't be answered without it.
async fn observe<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    focus: RequestOrigin<'_>,
    budget: &CollectionBudget,
    grammar: &culprit_model::dialect::GrammarProfile,
    metadata_locks: bool,
) -> Result<Observation> {
    let sql_bytes = (budget.max_sql_bytes as usize).min(budget.total_bytes as usize / 8);
    let root = participants::root(reader, meta, focus, sql_bytes, grammar).await?;
    let state = participants::request_state(&root, focus);
    if state != BlockingRequestState::SameStatement {
        return Ok(Observation {
            frame: participants::Frame { rows: vec![], ..root },
            binding: if state == BlockingRequestState::Missing {
                FocusedRequestBinding::ParticipantMissing
            } else {
                FocusedRequestBinding::ParticipantChanged
            },
            membership: FocusedRequestMembership::NotObserved,
            request_end: BlockingRequestState::NotRead,
            status: BlockingClosureStatus::NotRead,
            unnamed: None,
            gap: None,
            gap_of_locks: None,
            left_out: 0,
        });
    }
    if !metadata_locks && root.rows.iter().any(waits_for_metadata) {
        return Err(without_metadata_locks());
    }
    let record = edges::Record::of(metadata_locks, &root, grammar);
    let before = edges::read(reader, meta, focus, budget.max_snapshot_rows, record, KEPT_AT_THE_FIRST_LOOK).await?;
    let selection = before.participants(focus, budget.max_snapshot_rows)?;
    let first = participants::selected(reader, meta, &selection.ids, &root.at).await?;
    let rosters =
        edges::read_again(reader, meta, focus, budget.max_snapshot_rows, record, before, KEPT_AT_THE_SECOND_LOOK)
            .await?;
    let end = participants::selected(reader, meta, &selection.ids, &first.at).await?;
    ordered(&root.at, &first.at)?;
    ordered(&first.at, &end.at)?;
    let request_end = participants::request_state(&end, focus);
    let unnamed = missing_holder([&rosters.before, &rosters.after], [&root, &end], focus);
    let gap_of_locks = gap_of_locks([&rosters.before, &rosters.after]);
    let left_out = rosters.before.left_out().min(rosters.after.left_out());
    let (frame, status) =
        edges::correlate(root, first.clone(), &end, rosters, selection.limited, focus, budget.max_snapshot_rows)?;
    let gap = participants::missing_transactions([&first, &end], &frame);
    Ok(Observation {
        frame,
        status,
        unnamed,
        gap,
        gap_of_locks,
        left_out,
        request_end,
        binding: FocusedRequestBinding::Matched,
        membership: FocusedRequestMembership::Observed,
    })
}

/// So many wait for a row that the server was told to do without its lists. Its status text says who can have it, and one
/// more look has what that session ran. It comes last, because on MySQL 5.7 nobody can limit its time on the server.
async fn in_a_long_queue<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    focus: RequestOrigin<'_>,
    budget: &CollectionBudget,
    grammar: &culprit_model::GrammarProfile,
    observed: &mut Observation,
) -> Result<Option<MissingReason>> {
    if reader.queries_left() < IN_A_LONG_QUEUE {
        return Ok(Some(MissingReason::LimitReached));
    }
    let status = match read_status(reader).await {
        Ok(Some(status)) => status,
        Ok(None) => return Ok(None),
        Err(error) => return missing_reason(error).map(Some),
    };
    let (root, frame) = (session_id(&focus.actor.session.id)?, &mut observed.frame);
    if !status.waiting.iter().any(|one| one.session == Some(root)) {
        return Ok(None);
    }
    let mut failed = None;
    let candidate = status.only_candidate();
    let ahead = candidate.and_then(|one| one.session).filter(|ahead| *ahead != root);
    if let Some(ahead) = ahead.filter(|ahead| !frame.rows.iter().any(|row| row.key.session.id == ahead.to_string())) {
        let mut holder = match participants::selected(reader, meta, &[ahead], &frame.at).await {
            Ok(holder) => holder,
            Err(error) => return missing_reason(error).map(Some),
        };
        failed = participants::add_texts(reader, &mut holder, focus, budget, grammar, meta.connection.flavor).await?;
        holder.rows.iter_mut().zip(candidate).for_each(|(row, one)| add_from_the_text(row, one));
        let room = (budget.max_snapshot_rows as usize).saturating_sub(frame.rows.len());
        frame.rows.extend(holder.rows.into_iter().take(room));
    }
    show_status(&status, &mut frame.rows);
    if candidate.is_some() {
        observed.unnamed = None;
    }
    Ok(failed)
}

/// While the server refuses its own list of the transactions, only its status text has their start as that list would, and
/// since when somebody waits.
async fn add_times<R: QueryRead>(reader: &mut R, frame: &mut participants::Frame) -> Result<Option<MissingPart>> {
    let missing = |reason| Some(MissingPart { part: AnswerPart::Transactions, reason });
    if reader.queries_left() == 0 {
        return Ok(missing(MissingReason::LimitReached));
    }
    match read_status(reader).await {
        Ok(status) => {
            native::activity::unshown::add_times(status.as_ref(), &mut frame.rows);
            Ok(None)
        }
        Err(error) => missing_reason(error).map(missing),
    }
}

/// What the text says about the transaction of the session in front. The server's list would say it as well.
fn add_from_the_text(row: &mut MysqlActivityPoint, transaction: &LockingTransaction) {
    if row.open_transactions.is_none() {
        row.open_transactions = Some(1);
        row.transaction_age_ms = transaction.age_seconds.map(|seconds| Counter::new(seconds.saturating_mul(1_000)));
        if row.idle {
            row.key.transaction = transaction.number.map(|number| number.to_string());
        }
    }
}

fn ordered(before: &str, after: &str) -> Result<()> {
    ObservationBounds::new(before, after).map(|_| ()).ok_or_else(|| CollectionStop::SourceChanged.error())
}
